local urlparse = require("socket.url")
local https = require("ssl.https")
local cjson = require("cjson")
local basexx = require("basexx")
local utf8 = require("utf8")

local item_dir = os.getenv("item_dir")
local warc_file_base = os.getenv("warc_file_base")
local item_map_raw = os.getenv("item_map") or "{}"
local ok_map, item_map = pcall(cjson.decode, item_map_raw)
if not ok_map or type(item_map) ~= "table" then
  item_map = {}
end

local item_type = nil
local item_value = nil
local item_name = nil

-- da_crawl.py (the standalone tool) has had a --waf-abort circuit breaker
-- since the start: after DA_WAF_ABORT consecutive 403s from deviantart.com,
-- the remaining sub-items in the batch are marked aborted (not attempted),
-- so the tracker re-issues them to another warrior instead of this IP
-- grinding through up to 1000 items against a WAF that has already made
-- its answer clear. wget can't stop requesting CLI start URLs from Lua,
-- so the breaker here marks the unfinished items aborted (their error-page
-- records are dropped from the WARC via the aborted_items checks and the
-- items are re-issued) and counts completions so it never marks an item
-- that made it into the WARC.
local REQUEST_DELAY = tonumber(os.getenv("DA_REQUEST_DELAY") or "0.25") or 0.25
local WAF_ABORT = tonumber(os.getenv("DA_WAF_ABORT") or "5") or 5

-- Base36 decoder for deviation ids in /d/<b36> seed URLs.
local function b36_to_number(s)
  local n = 0
  for i = 1, #s do
    local c = string.lower(string.sub(s, i, i))
    local d = string.byte(c)
    d = (d >= 48 and d <= 57) and (d - 48)
      or (d >= 97 and d <= 122) and (d - 97 + 10)
      or nil
    if not d then
      return nil
    end
    n = n * 36 + d
  end
  return n
end

-- Numeric deviation id -> exact seed item name, built from the item_map at
-- load time. A seed like "deviation:12345" seeds "https://www.deviantart.com/d/9ix";
-- the deviation's canonical URL is "https://www.deviantart.com/<user>/art/<slug>-12345".
-- The redirect means the URL fetched by wget is not the URL in item_map, so
-- find_item's regex fallback (without this table) would attribute the page to
-- a fresh "deviation:12345" instead of the actual seeded item.
local dev_id_to_raw = {}
for seed_url, raw in pairs(item_map) do
  local d = string.match(seed_url, "^https?://[%w%-%.]*deviantart%.com/d/([A-Za-z0-9]+)/?$")
  if d then
    local n = tonumber(d) or b36_to_number(d)
    if n then
      dev_id_to_raw[string.format("%.0f", n)] = raw
    end
  end
end

local downloaded = {}
local addedtolist = {}
local abortgrab = false
local killgrab = false
local bad_items = {}
local retry_url = false
local tries = 0
local last_status_code = 200

local download_fallback_meta = {}
local wb_snaps = {}
local wb_snap_idx = {}
local discovered_outlinks = {}
local url_item = {}
local aborted_items = {}
local url_tries = {}
local url_status = {}
local completed_items = {}
local waf_streak = 0
local waf_tripped = false

local function is_internal_host(host)
  if not host or host == "" then
    return true
  end
  host = string.lower(host)
  for _, d in ipairs({"deviantart.com", "deviantart.net", "wixmp.com", "sta.sh", "fav.me", "archive.org"}) do
    if host == d or string.match(host, "%." .. string.gsub(d, "%.", "%%.") .. "$") then
      return true
    end
  end
  return false
end

local function extract_outlinks(text)
  if not text or text == "" then
    return
  end
  for u in string.gmatch(text, [=[https?://[^%s<>'")%]]+]=]) do
    u = string.gsub(u, [=[[%)%.,;:!%?'" ]+$]=], "")
    local host = string.match(u, "^https?://([^/:]+)")
    if host and not is_internal_host(host) then
      discovered_outlinks[u] = true
    end
  end
end

-- Outlinks must be extracted from the *decoded* user-authored content
-- (TipTap journal/comment bodies, profile bio/website), not from the raw
-- HTML: the raw page is mostly boilerplate (nav, schema.org, tracking), and
-- the interesting parts are JSON string values inside __INITIAL_STATE__
-- (slash-escaped URLs decode to plain ones there). Walking the decoded
-- state catches exactly those strings.
local function extract_outlinks_deep(node, depth)
  depth = depth or 0
  if depth > 12 or type(node) ~= "table" then
    if type(node) == "string" then
      extract_outlinks(node)
    end
    return
  end
  for _, v in pairs(node) do
    extract_outlinks_deep(v, depth + 1)
  end
end

abort_item = function(item)
  if not item then
    item = item_name
  end
  if item then
    aborted_items[item] = true
    if item == item_name then
      abortgrab = true
    end
    if not bad_items[item] then
      io.stdout:write("Aborting item " .. tostring(item) .. ".\n")
      io.stdout:flush()
      bad_items[item] = true
    end
  end
end

read_file = function(file)
  if file then
    local f = io.open(file, "rb")
    if not f then
      return nil
    end
    local data = f:read("*all")
    f:close()
    return data
  end
  return nil
end

processed = function(url)
  return downloaded[url] or addedtolist[url] or false
end

local function decode_jwt_payload(tok)
  local p2 = string.match(tok, "^[^.]+%.([^.]+)%.[^.]+$")
  if not p2 then
    return nil
  end
  local pad = (4 - (#p2 % 4)) % 4
  if pad > 0 then
    p2 = p2 .. string.rep("=", pad)
  end
  local ok_b, raw = pcall(basexx.from_url64, p2)
  if not ok_b or not raw then
    return nil
  end
  local ok_j, obj = pcall(cjson.decode, raw)
  if not ok_j or type(obj) ~= "table" then
    return nil
  end
  return obj
end

local function js_string_literal(text, start_idx)
  local out = {}
  local i = start_idx + 1
  local n = #text
  local simple = {
    n = "\n", t = "\t", r = "\r", b = "\b", f = "\f",
    ["'"] = "'", ['"'] = '"', ["\\"] = "\\", ["/"] = "/",
  }
  while i <= n do
    local c = string.sub(text, i, i)
    if c == '"' then
      return table.concat(out)
    end
    if c ~= "\\" then
      out[#out + 1] = c
      i = i + 1
    else
      i = i + 1
      if i > n then
        return nil
      end
      local e = string.sub(text, i, i)
      if e == "u" then
        local hex4 = string.sub(text, i + 1, i + 4)
        local cp = (#hex4 == 4 and string.match(hex4, "^[0-9a-fA-F]+$")) and tonumber(hex4, 16) or nil
        if cp then
          out[#out + 1] = utf8.char(cp)
          i = i + 5
        else
          out[#out + 1] = e
          i = i + 1
        end
      elseif e == "x" then
        local hex2 = string.sub(text, i + 1, i + 2)
        local b = (#hex2 == 2 and string.match(hex2, "^[0-9a-fA-F]+$")) and tonumber(hex2, 16) or nil
        if b then
          out[#out + 1] = string.char(b)
          i = i + 3
        else
          out[#out + 1] = e
          i = i + 1
        end
      elseif simple[e] then
        out[#out + 1] = simple[e]
        i = i + 1
      elseif e == "\n" then
        i = i + 1
      else
        out[#out + 1] = e
        i = i + 1
      end
    end
  end
  return nil
end

local function json_object_slice(text, start_idx)
  local depth = 0
  local in_str = false
  local esc = false
  local n = #text
  for i = start_idx, n do
    local c = string.sub(text, i, i)
    if in_str then
      if esc then
        esc = false
      elseif c == "\\" then
        esc = true
      elseif c == '"' then
        in_str = false
      end
    else
      if c == '"' then
        in_str = true
      elseif c == "{" then
        depth = depth + 1
      elseif c == "}" then
        depth = depth - 1
        if depth == 0 then
          return string.sub(text, start_idx, i)
        end
      end
    end
  end
  return nil
end

extract_initial_state = function(html)
  local pos = string.find(html, "__INITIAL_STATE__", 1, true)
  if not pos then
    return nil
  end
  local win = string.sub(html, pos, pos + 4000000)
  local jp = string.find(win, "JSON.parse(", 1, true)
  local brace = string.find(win, "{", 1, true)
  if jp and (not brace or jp < brace) then
    local q = string.find(win, '"', jp, true)
    if q then
      local inner = js_string_literal(win, q)
      if inner then
        local ok, obj = pcall(cjson.decode, inner)
        if ok and type(obj) == "table" then
          return obj
        end
        local ok2, obj2 = pcall(cjson.decode, string.gsub(inner, "\\'", "'"))
        if ok2 and type(obj2) == "table" then
          return obj2
        end
      end
    end
  end
  if brace then
    local blob = json_object_slice(win, brace)
    if blob then
      local ok, obj = pcall(cjson.decode, blob)
      if ok and type(obj) == "table" then
        return obj
      end
    end
  end
  return nil
end

local function ends_with(s, suffix)
  if type(s) ~= "string" or type(suffix) ~= "string" then
    return false
  end
  return #s >= #suffix and string.sub(s, -#suffix) == suffix
end

native_size_from_state = function(state, path)
  if type(state) ~= "table" or not path then
    return nil, nil
  end
  local visited = {}
  local count = 0
  local function walk(node)
    if type(node) ~= "table" or visited[node] or count > 100000 then
      return nil, nil
    end
    visited[node] = true
    count = count + 1
    if ends_with(node["baseUri"], path) or node["path"] == path then
      local w = tonumber(node["width"])
      local h = tonumber(node["height"])
      if w and h and w > 0 and h > 0 and math.floor(w) == w and math.floor(h) == h then
        return w, h
      end
    end
    for _, v in pairs(node) do
      if type(v) == "table" then
        local w, h = walk(v)
        if w and h then
          return w, h
        end
      end
    end
    return nil, nil
  end
  return walk(state)
end

crop_url = function(meta, w, h, x, y)
  local name = string.format("%s-crop-%d-%d.%s", meta.pretty_name, x, y, meta.ext)
  return string.format("%s/v1/crop/w_%d,h_%d,x_%d,y_%d/%s?token=%s",
    meta.base, w, h, x, y, name, meta.ops_token)
end

compute_tile_offsets = function(total, tile)
  local offs = {}
  local seen = {}
  local y = 0
  while y + tile < total do
    if not seen[y] then
      seen[y] = true
      table.insert(offs, y)
    end
    y = y + tile
  end
  local last = total - tile
  if last < 0 then last = 0 end
  if not seen[last] then
    seen[last] = true
    table.insert(offs, last)
  end
  return offs
end

local function probe_ok(u)
  https.TIMEOUT = 15
  if REQUEST_DELAY > 0 then
    os.execute("sleep " .. REQUEST_DELAY)
  end
  local ok_req, _, code = pcall(https.request, {
    url = u,
    method = "GET",
    headers = {["Referer"] = "https://www.deviantart.com/"},
  })
  return ok_req and code == 200
end

probe_native = function(meta)
  if not meta.ops_token then
    return nil, nil
  end
  -- Sanity-check: a real WixMP endpoint returns 200 at (0,0) and 400 at (65536,0)
  if not probe_ok(crop_url(meta, 1, 1, 0, 0)) or probe_ok(crop_url(meta, 1, 1, 65536, 0)) then
    return nil, nil
  end
  local function bound(axis)
    local ok = 0
    local x = 1024
    while x <= 65536 do
      local u = (axis == "x") and crop_url(meta, 1, 1, x, 0) or crop_url(meta, 1, 1, 0, x)
      if not probe_ok(u) then
        break
      end
      ok = x
      x = x * 2
    end
    local lo, hi = ok, x
    while hi - lo > 1 do
      local mid = math.floor((lo + hi) / 2)
      local u = (axis == "x") and crop_url(meta, 1, 1, mid, 0) or crop_url(meta, 1, 1, 0, mid)
      if probe_ok(u) then
        lo = mid
      else
        hi = mid
      end
    end
    return lo + 1
  end
  return bound("x"), bound("y")
end

local function queue_crop_windows(meta, queue_url)
  if not meta.ops_token then
    return
  end
  local W, H = meta.width, meta.height
  if not W or not H then
    W, H = probe_native(meta)
    meta.width, meta.height = W, H
  end
  if not W or not H then
    W, H = meta.max_w, meta.max_h
  end
  local maxw = meta.max_w or W
  local maxh = meta.max_h or H
  if maxw >= W and maxh >= H then
    queue_url(crop_url(meta, W, H, 0, 0))
  else
    local tw = math.min(maxw, W)
    local th = math.min(maxh, H)
    local xs = compute_tile_offsets(W, tw)
    local ys = compute_tile_offsets(H, th)
    for _, y in ipairs(ys) do
      for _, x in ipairs(xs) do
        queue_url(crop_url(meta, tw, th, x, y))
      end
    end
  end
end

local function wayback_snapshots(orig_url)
  https.TIMEOUT = 15
  local key = string.gsub(orig_url, "^https?://", "")
  local q = "https://web.archive.org/cdx/search/cdx?url=" .. urlparse.escape(key)
    .. "&output=text&fl=timestamp,original,statuscode&filter=statuscode:200&collapse=digest&limit=8"
  local ok_req, body, code = pcall(https.request, q)
  if not ok_req or code ~= 200 or not body or body == "" then
    return {}
  end
  local out = {}
  for line in string.gmatch(body, "[^\r\n]+") do
    local ts, orig = string.match(line, "^(%d+)%s+(%S+)")
    if ts and orig then
      if not string.match(orig, "^https?://") then
        orig = "https://" .. orig
      end
      table.insert(out, {ts = ts, url = "https://web.archive.org/web/" .. ts .. "id_/" .. orig})
    end
  end
  table.sort(out, function(a, b) return a.ts > b.ts end)
  return out
end

-- Pop the next snapshot candidate for an original URL, querying the CDX
-- endpoint on first use. The original dacore.py walks up to 8 snapshots
-- newest-first because the newest capture is not necessarily the best one:
-- mature-gated deviations may carry an obj[].blur constraint in newer JWTs,
-- and a capture taken at the moment of a fallback redirect may not reference
-- the requested deviation at all. Callers skip a candidate once they know it
-- is unusable, so keep the cursor here.
local function queue_next_snapshot(orig, queue_url)
  local snaps = wb_snaps[orig]
  if snaps == nil then
    snaps = wayback_snapshots(orig)
    wb_snaps[orig] = snaps
    wb_snap_idx[orig] = 1
  end
  local idx = wb_snap_idx[orig]
  if idx <= #snaps then
    wb_snap_idx[orig] = idx + 1
    queue_url(snaps[idx].url)
    return true
  end
  return false
end

find_item = function(url)
  local raw = item_map[url]
  if not raw and string.sub(url, 1, 12) == "item-name://" then
    raw = string.sub(url, 13)
  end
  if raw then
    local itype, val = string.match(raw, "^([^:]+):(.+)$")
    if (itype == "deviation" or itype == "user" or itype == "url") and val then
      return {["type"] = itype, ["value"] = val, ["raw"] = raw}
    end
    return {["type"] = "deviation", ["value"] = raw, ["raw"] = raw}
  end
  -- Redirect attribution: deviantart.com 301/302s "/d/<b36>" to the canonical
  -- "/<user>/art/<slug>-<id>", and the canonical is never in item_map. Resolve
  -- the numeric deviation id back to the exact seed item name when possible.
  -- This must run for every URL, not just the first item's URLs: in a
  -- 1000-item batch every sub-item's page arrives at its redirected URL, and
  -- gating this on `not item_name` attributes items 2..N to item 1.
  local d = string.match(url, "^https?://[%w%-%.]*deviantart%.com/d/([A-Za-z0-9]+)")
  if d then
    local n = tonumber(d) or b36_to_number(d)
    local mapped = (n and dev_id_to_raw[string.format("%.0f", n)]) or ("deviation:" .. d)
    return {["type"] = "deviation", ["value"] = d, ["raw"] = mapped}
  end
  local did = string.match(url, "^https?://[%w%-%.]*deviantart%.com/[^/]+/art/[^/]+%-(%d+)")
  if did then
    return {["type"] = "deviation", ["value"] = did, ["raw"] = dev_id_to_raw[did] or ("deviation:" .. did)}
  end
  local u = string.match(url, "^https?://[%w%-%.]*deviantart%.com/([A-Za-z0-9_%-]+)/gallery")
  if u then
    return {["type"] = "user", ["value"] = u, ["raw"] = "user:" .. u}
  end
  return nil
end

set_item = function(url)
  if url_item[url] then
    local owner = url_item[url]
    if owner ~= item_name then
      item_name = owner
      abortgrab = (aborted_items[owner] == true)
    end
    return
  end
  local found = find_item(url)
  if found then
    item_type = found["type"]
    item_value = found["value"]
    url_item[url] = found["raw"]
    if found["raw"] ~= item_name then
      retry_url = false
      tries = 0
      item_name = found["raw"]
      abortgrab = (aborted_items[item_name] == true)
      print("Archiving item " .. item_name)
    end
  end
end

allowed = function(url, parenturl)
  if not url or string.match(url, "^mailto:") or string.match(url, "^javascript:") then
    return false
  end
  local host = string.match(url, "^https?://([^/:]+)")
  if not host then
    return false
  end
  host = string.lower(host)
  return host == "deviantart.com" or string.match(host, "%.deviantart%.com$") ~= nil
      or host == "deviantart.net" or string.match(host, "%.deviantart%.net$") ~= nil
      or host == "wixmp.com" or string.match(host, "%.wixmp%.com$") ~= nil
      or host == "web.archive.org"
end

wget.callbacks.download_child_p = function(urlpos, parent, depth, start_url_parsed, iri, verdict, reason)
  return false
end

wget.callbacks.get_urls = function(file, url, is_css, iri)
  local urls = {}
  downloaded[url] = true
  local owner = url_item[url] or item_name
  if owner and aborted_items[owner] then
    return urls
  end

  local seen = {}
  local function queue_url(u)
    if not u or u == "" or seen[u] or processed(u) then
      return
    end
    seen[u] = true
    addedtolist[u] = true
    url_item[u] = owner
    table.insert(urls, {url = u, headers = {["Referer"] = "https://www.deviantart.com/"}})
  end

  -- Fallback from failed file.download token to /v1/crop/ windows
  local code = url_status[url] or last_status_code
  local fb_meta = download_fallback_meta[url]
  if fb_meta and code ~= 200 then
    queue_crop_windows(fb_meta, queue_url)
    return urls
  end

  local is_da_page = string.match(url, "^https?://[^/]*deviantart%.com/") ~= nil
  local wb_orig = string.match(url, "^https?://web%.archive%.org/web/%d+id_/(https?://.+)$")

  -- Direct WixMP preview URL item (e.g. url:https://images-wixmp-.../v1/fill/...?token=...)
  if not fb_meta and string.find(url, "wixmp%.com") and not string.find(url, "/v1/crop/", 1, true) then
    local base = string.match(url, "(https://images%-wixmp%-[a-f0-9]+%.wixmp%.com/f/[0-9a-f%-]+/[A-Za-z0-9_%-]+%.[A-Za-z0-9]+)")
    local tok = string.match(url, "[?&]token=([^&%s]+)")
    if base and tok then
      local path = string.match(base, "wixmp%.com(/f/.+)$")
      local fname = string.match(path, "/([^/]+)$") or "deviantart"
      local dev_prefix = string.match(fname, "^([^%-]+)") or "deviantart"
      local ext = string.lower(string.match(base, "%.([A-Za-z0-9]+)$") or "jpg")
      if ext == "jpeg" then ext = "jpg" end
      local payload = decode_jwt_payload(tok)
      local is_ops = false
      local max_w, max_h = 1280, 1280
      if payload and type(payload["aud"]) == "table" and type(payload["obj"]) == "table" then
        for _, a in ipairs(payload["aud"]) do
          if string.find(a, "image.operations", 1, true) then
            is_ops = true
          end
        end
        local first = payload["obj"][1]
        local o = (type(first) == "table" and type(first[1]) == "table") and first[1] or first
        if type(o) == "table" then
          max_w = tonumber(string.match(tostring(o["width"] or ""), "(%d+)")) or max_w
          max_h = tonumber(string.match(tostring(o["height"] or ""), "(%d+)")) or max_h
        end
      end
      if is_ops then
        local pn = string.match(url, "/([A-Za-z0-9_]+)%-[cfp][A-Za-z0-9_%-]*%.[A-Za-z]+")
        queue_crop_windows({
          base = base,
          path = path,
          ext = ext,
          dev_prefix = dev_prefix,
          pretty_name = pn or ("deviantart-" .. dev_prefix),
          ops_token = tok,
          max_w = max_w,
          max_h = max_h,
          width = nil,
          height = nil,
        }, queue_url)
      end
    end
    return urls
  end

  -- Wayback CDX fallback when deviantart.com refuses (403 WAF) or 404s
  if is_da_page and (code == 403 or code == 404) then
    if queue_next_snapshot(url, queue_url) then
      return urls
    end
    if code == 403 then
      abort_item(owner)
    end
    return urls
  end

  local html = read_file(file)
  if not html or #html == 0 then
    return urls
  end

  if is_da_page or wb_orig then
    local target_url = wb_orig or url
    -- Guard against Wayback snapshots of DA fallback redirects when a numeric deviation id was requested
    if wb_orig then
      local dev_num = string.match(wb_orig, "%-(%d%d%d%d%d%d+)")
      if dev_num and not string.find(html, dev_num, 1, true) then
        -- This capture is unusable: walk to the next snapshot of the page.
        if queue_next_snapshot(wb_orig, queue_url) then
          return urls
        end
        abort_item(owner)
        return urls
      end
    end

    -- JSON-embedded content escapes "/" as "\/"; normalize once so the URL
    -- patterns below (avatars, WixMP base URIs, gallery links) match URLs
    -- that only appear inside JSON.parse blocks as well.
    html = string.gsub(html, "\\/", "/")

    local state = extract_initial_state(html)

    -- WixMP base URIs + JWT tokens (file.download or full-res /v1/crop/ tiling)
    local metas = {}
    for base in string.gmatch(html, "(https://images%-wixmp%-[a-f0-9]+%.wixmp%.com/f/[0-9a-f%-]+/[A-Za-z0-9_%-]+%.[A-Za-z0-9]+)") do
      if not metas[base] then
        local path = string.match(base, "wixmp%.com(/f/.+)$")
        local fname = string.match(path, "/([^/]+)$") or "deviantart"
        local dev_prefix = string.match(fname, "^([^%-]+)") or "deviantart"
        local ext = string.lower(string.match(base, "%.([A-Za-z0-9]+)$") or "jpg")
        if ext == "jpeg" then ext = "jpg" end
        metas[base] = {
          base = base,
          path = path,
          ext = ext,
          dev_prefix = dev_prefix,
          pretty_name = nil,
          download_token = nil,
          ops_token = nil,
          max_w = 1280,
          max_h = 1280,
          width = nil,
          height = nil,
        }
      end
    end

    for pn in string.gmatch(html, "/([A-Za-z0-9_]+)%-[cfp][A-Za-z0-9_%-]*%.[A-Za-z]+") do
      for _, m in pairs(metas) do
        if not m.pretty_name and string.find(pn, m.dev_prefix, 1, true) then
          m.pretty_name = pn
        end
      end
    end

    local seen_tok = {}
    for tok in string.gmatch(html, "(eyJ[A-Za-z0-9_%-]+%.eyJ[A-Za-z0-9_%-]+%.[A-Za-z0-9_%-]+)") do
      if not seen_tok[tok] then
        seen_tok[tok] = true
        local payload = decode_jwt_payload(tok)
        if payload and type(payload["aud"]) == "table" and type(payload["obj"]) == "table" then
          local first = payload["obj"][1]
          local o = (type(first) == "table" and type(first[1]) == "table") and first[1] or first
          if type(o) == "table" and o["path"] then
            for _, m in pairs(metas) do
              if m.path == o["path"] then
                for _, a in ipairs(payload["aud"]) do
                  if string.find(a, "file.download", 1, true) then
                    m.download_token = tok
                  elseif string.find(a, "image.operations", 1, true) then
                    m.ops_token = tok
                    -- DA cryptographically enforces a blurred crop when this is
                    -- set (mature/gated content); signed into the token itself.
                    if o["blur"] ~= nil then
                      m.ops_blur = true
                    end
                    local w = tonumber(string.match(tostring(o["width"] or ""), "(%d+)"))
                    local h = tonumber(string.match(tostring(o["height"] or ""), "(%d+)"))
                    if w then m.max_w = w end
                    if h then m.max_h = h end
                  end
                end
              end
            end
          end
        end
      end
    end

    -- Blur preference (dacore.py's meta_from_wayback policy): if every image
    -- on this Wayback snapshot would have to come from blur-constrained
    -- crop windows, try the next snapshot instead of settling for it.
    if wb_orig then
      local has_meta, has_dl, has_clean_ops = false, false, false
      for _, m in pairs(metas) do
        if m.download_token or m.ops_token then
          has_meta = true
          if m.download_token then
            has_dl = true
          elseif not m.ops_blur then
            has_clean_ops = true
          end
        end
      end
      if has_meta and not has_dl and not has_clean_ops then
        if queue_next_snapshot(wb_orig, queue_url) then
          return urls
        end
      end
    end

    if state then
      extract_outlinks_deep(state, 0)
    else
      extract_outlinks(html)
    end

    -- Avatars
    for av in string.gmatch(html, '(https://a%.deviantart%.net/avatars[^"%s\\]+)') do
      queue_url(av)
    end

    for _, m in pairs(metas) do
      if not m.pretty_name then
        m.pretty_name = "deviantart-" .. m.dev_prefix
      end
      if state then
        local w, h = native_size_from_state(state, m.path)
        if w and h then
          m.width, m.height = w, h
        end
      end
      if m.download_token then
        local dl_url = m.base .. "?token=" .. m.download_token
        download_fallback_meta[dl_url] = m
        queue_url(dl_url)
      elseif m.ops_token then
        queue_crop_windows(m, queue_url)
      end
    end

    -- Gallery deviation links + offset pagination when archiving a user gallery
    local guser = string.match(target_url, "^https?://[%w%-%.]*deviantart%.com/([A-Za-z0-9_%-]+)/gallery")
    if guser then
      local low_user = string.lower(guser)
      for full_dev in string.gmatch(html, "(https://[%w%-%.]*deviantart%.com/[A-Za-z0-9_%-]+/art/[A-Za-z0-9_%-]+%-%d+)") do
        local u_seg = string.match(full_dev, "^https://[%w%-%.]*deviantart%.com/([^/]+)/")
        if u_seg and string.lower(u_seg) == low_user then
          queue_url(full_dev)
        end
      end
      for off in string.gmatch(html, "[?&]offset=(%d+)") do
        local n = tonumber(off)
        if n and n > 0 and n <= 50000 then
          queue_url("https://www.deviantart.com/" .. guser .. "/gallery?offset=" .. tostring(n))
        end
      end
      for off in string.gmatch(html, '"nextOffset"%s*:%s*(%d+)') do
        local n = tonumber(off)
        if n and n > 0 and n <= 50000 then
          queue_url("https://www.deviantart.com/" .. guser .. "/gallery?offset=" .. tostring(n))
        end
      end
    end
  end

  return urls
end

wget.callbacks.write_to_warc = function(url, http_stat)
  local status_code = http_stat["statcode"]
  local url_str = url["url"]
  last_status_code = status_code
  url_status[url_str] = status_code
  set_item(url_str)
  local owner = url_item[url_str] or item_name
  if not owner then
    abort_item()
    return false
  end
  if aborted_items[owner] then
    return false
  end

  if status_code == 404 or status_code == 410 then
    retry_url = false
    return false
  end
  if status_code == 403 and string.match(url_str, "^https?://[^/]*deviantart%.com/") then
    -- Allow get_urls to try Wayback fallback before aborting
    retry_url = false
    return false
  end
  if status_code == 429 or status_code >= 500 or status_code == 0 then
    retry_url = true
    return false
  end
  if status_code ~= 200 then
    return false
  end

  retry_url = false
  url_tries[url_str] = 0
  return true
end

wget.callbacks.httploop_result = function(url, err, http_stat)
  local status_code = http_stat["statcode"]
  local url_str = url["url"]
  last_status_code = status_code
  url_status[url_str] = status_code
  if killgrab then
    return wget.actions.ABORT
  end
  if string.sub(url_str, 1, 12) == "item-name://" then
    set_item(url_str)
    return wget.actions.EXIT
  end
  set_item(url_str)
  local owner = url_item[url_str] or item_name
  if owner and aborted_items[owner] then
    abort_item(owner)
    return wget.actions.EXIT
  end
  -- WAF circuit breaker (dacore.py --waf-abort): count consecutive 403s
  -- from deviantart.com pages; at the limit, mark every unfinished item in
  -- the batch aborted so the tracker re-issues them elsewhere, and stop
  -- writing their (-error-page-) records to the WARC.
  local is_da_doc = string.match(url_str, "^https?://[%w%-%.]*deviantart%.com/") ~= nil
  local is_wb = string.match(url_str, "^https?://web%.archive%.org/web/") ~= nil
  if is_da_doc then
    if status_code == 403 then
      waf_streak = waf_streak + 1
    else
      waf_streak = 0
      if owner then
        completed_items[owner] = true
      end
    end
    if not waf_tripped and waf_streak >= WAF_ABORT then
      waf_tripped = true
      io.stdout:write(string.format("Aborted after %d consecutive deviantart.com 403 responses (WAF); marking the remaining unfinished items aborted.\n", waf_streak))
      io.stdout:flush()
      for _, raw in pairs(item_map) do
        if type(raw) == "string" and not completed_items[raw] and not aborted_items[raw] then
          abort_item(raw)
        end
      end
    end
  elseif is_wb and status_code == 200 and owner then
    completed_items[owner] = true
  end
  if download_fallback_meta[url_str] and (status_code == 401 or status_code == 403 or status_code == 404) then
    return wget.actions.EXIT
  end
  if (status_code == 403 or status_code == 404) and string.match(url_str, "^https?://[^/]*deviantart%.com/") then
    return wget.actions.EXIT
  end
  if retry_url or status_code == 0 or status_code == 429 or status_code >= 500 then
    retry_url = false
    local t = (url_tries[url_str] or 0) + 1
    url_tries[url_str] = t
    tries = t
    if t > 5 then
      url_tries[url_str] = 0
      tries = 0
      if download_fallback_meta[url_str] and download_fallback_meta[url_str].ops_token then
        return wget.actions.EXIT
      end
      abort_item(owner)
      return wget.actions.EXIT
    end
    local sleep_time = math.max(2, math.random(
      math.floor(math.pow(2, t - 0.5)),
      math.floor(math.pow(2, t))
    ))
    os.execute("sleep " .. sleep_time)
    return wget.actions.CONTINUE
  end
  downloaded[url_str] = true
  url_tries[url_str] = 0
  tries = 0
  return wget.actions.NOTHING
end

wget.callbacks.finish = function(start_time, end_time, wall_time, numurls, total_downloaded_bytes, total_multi_items)
  local bad_items_file = item_dir .. "/" .. warc_file_base .. "_bad-items.txt"
  local f = io.open(bad_items_file, "w")
  if f then
    for k, _ in pairs(bad_items) do
      f:write(k .. "\n")
    end
    f:close()
  end

  local urls_key = os.getenv("DA_URLS_BACKFEED_KEY")
  if urls_key and urls_key ~= "" then
    local payload = nil
    local count = 0
    for item, _ in pairs(discovered_outlinks) do
      payload = payload and (payload .. "\0" .. item) or item
      count = count + 1
      if count == 1000 then
        https.request("https://legacy-api.arpa.li/backfeed/legacy/" .. urls_key, payload .. "\0")
        payload = nil
        count = 0
      end
    end
    if payload then
      https.request("https://legacy-api.arpa.li/backfeed/legacy/" .. urls_key, payload .. "\0")
    end
  end
end

wget.callbacks.before_exit = function(exit_status, exit_status_string)
  if killgrab then
    return wget.exits.IO_FAIL
  end
  return exit_status
end
