local urlparse = require("socket.url")
local http = require("socket.http")
local https = require("ssl.https")
local cjson = require("cjson")
local basexx = require("basexx")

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

local downloaded = {}
local addedtolist = {}
local abortgrab = false
local killgrab = false
local bad_items = {}
local retry_url = false

abort_item = function(item)
  abortgrab = true
  if not item then
    item = item_name
  end
  if item and not bad_items[item] then
    io.stdout:write("Aborting item " .. tostring(item) .. ".\n")
    io.stdout:flush()
    bad_items[item] = true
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

find_item = function(url)
  if item_map[url] then
    local raw = item_map[url]
    local itype, val = string.match(raw, "^(deviation|user|url):(.+)$")
    if itype and val then
      return {["type"] = itype, ["value"] = val, ["raw"] = raw}
    end
    return {["type"] = "deviation", ["value"] = raw, ["raw"] = raw}
  end
  local d = string.match(url, "^https?://www%.deviantart%.com/d/([A-Za-z0-9]+)")
  if d then
    return {["type"] = "deviation", ["value"] = d, ["raw"] = "deviation:" .. d}
  end
  local u = string.match(url, "^https?://www%.deviantart%.com/([A-Za-z0-9_%-]+)/gallery")
  if u then
    return {["type"] = "user", ["value"] = u, ["raw"] = "user:" .. u}
  end
  return nil
end

set_item = function(url)
  local found = find_item(url)
  if found then
    item_type = found["type"]
    item_value = found["value"]
    if found["raw"] ~= item_name then
      abortgrab = false
      retry_url = false
      item_name = found["raw"]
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
end

wget.callbacks.download_child_p = function(urlpos, parent, depth, start_url_parsed, iri, verdict, reason)
  return false
end

wget.callbacks.get_urls = function(file, url, is_css, iri)
  local urls = {}
  downloaded[url] = true
  if abortgrab then
    return urls
  end

  local html = read_file(file)
  if not html or #html == 0 then
    return urls
  end

  local seen = {}
  local function queue_url(u)
    if not u or u == "" or seen[u] or processed(u) then
      return
    end
    seen[u] = true
    addedtolist[u] = true
    table.insert(urls, {url = u, headers = {["Referer"] = "https://www.deviantart.com/"}})
  end

  if string.match(url, "^https?://[^/]*deviantart%.com/") then
    -- Avatars
    for av in string.gmatch(html, '(https://a%.deviantart%.net/avatars[^"%s\\]+)') do
      queue_url(av)
    end

    -- WixMP base URIs + JWT tokens (fullres file.download or image.operations fill/crop)
    local metas = {}
    for base in string.gmatch(html, "(https://images%-wixmp%-[a-f0-9]+%.wixmp%.com/f/[0-9a-f%-]+/[A-Za-z0-9_%-]+%.[A-Za-z0-9]+)") do
      if not metas[base] then
        local path = string.match(base, "wixmp%.com(/f/.+)$")
        metas[base] = {base = base, path = path, download_token = nil, ops_token = nil, max_w = 1280, max_h = 1280}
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

    for _, m in pairs(metas) do
      if m.download_token then
        queue_url(m.base .. "?token=" .. m.download_token)
      elseif m.ops_token then
        local ext = string.match(m.base, "%.([A-Za-z0-9]+)$") or "jpg"
        queue_url(string.format("%s/v1/fill/w_%d,h_%d,q_100/image.%s?token=%s", m.base, m.max_w, m.max_h, ext, m.ops_token))
      end
    end

    -- Gallery deviation links when archiving a user gallery
    local guser = string.match(url, "^https?://www%.deviantart%.com/([A-Za-z0-9_%-]+)/gallery")
    if guser then
      for dev_url in string.gmatch(html, '(https://www%.deviantart%.com/' .. guser .. '/art/[A-Za-z0-9_%-]+%-%d+)') do
        queue_url(dev_url)
      end
    end
  end

  return urls
end

wget.callbacks.write_to_warc = function(url, http_stat)
  local status_code = http_stat["statcode"]
  local url_str = url["url"]
  set_item(url_str)
  if not item_name then
    abort_item()
    return false
  end

  if status_code == 404 or status_code == 410 then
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
  return true
end

wget.callbacks.httploop_result = function(url, err, http_stat)
  local status_code = http_stat["statcode"]
  local url_str = url["url"]
  if killgrab then
    return wget.actions.ABORT
  end
  set_item(url_str)
  if abortgrab then
    return wget.actions.ABORT
  end
  if retry_url or status_code == 0 or status_code == 429 or status_code >= 500 then
    retry_url = false
    os.execute("sleep 3")
    abort_item()
    return wget.actions.ABORT
  end
  downloaded[url_str] = true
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
end

wget.callbacks.before_exit = function(exit_status, exit_status_string)
  if killgrab then
    return wget.exits.IO_FAIL
  end
  return exit_status
end
