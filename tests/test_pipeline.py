import base64
import gzip
import hashlib
import os
import shutil
import subprocess
import sys
import tempfile
import unittest

REPO_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

for _p in ("/tmp/seesaw_deps", "/tmp/pydeps"):
    if os.path.isdir(_p) and _p not in sys.path:
        sys.path.insert(0, _p)


def _find_lua():
    for cand in ("/tmp/lua51/bin/lua", shutil.which("lua5.1"), shutil.which("lua")):
        if cand and os.path.exists(cand):
            return cand
    return None


def _make_fake_wget(tmpdir):
    path = os.path.join(tmpdir, "wget-at")
    with open(path, "w") as fh:
        fh.write("#!/bin/sh\necho 'GNU Wget 1.21.3-at.20260319.01'\n")
    os.chmod(path, 0o755)
    return path


def _load_pipeline(tmpdir):
    fake_wget = _make_fake_wget(tmpdir)
    os.environ["WGET_AT_OVERRIDE"] = fake_wget
    ns = {"downloader": "testnick"}
    orig_cwd = os.getcwd()
    try:
        os.chdir(REPO_DIR)
        code = open(os.path.join(REPO_DIR, "pipeline.py")).read()
        exec(compile(code, os.path.join(REPO_DIR, "pipeline.py"), "exec"), ns)
    finally:
        os.chdir(orig_cwd)
        os.environ.pop("WGET_AT_OVERRIDE", None)
    return ns


def _build_warc_record(wtype, uri, body_bytes, content_type="application/http; msgtype=response"):
    payload_sha1 = b"sha1:" + base64.b32encode(hashlib.sha1(body_bytes).digest())
    http_head = b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\r\n" if wtype == "response" else b""
    block = http_head + body_bytes
    block_sha1 = b"sha1:" + base64.b32encode(hashlib.sha1(block).digest())
    hdrs = [
        b"WARC/1.0",
        b"WARC-Type: " + wtype.encode("ascii"),
        b"WARC-Record-ID: <urn:uuid:00000000-0000-0000-0000-000000000001>",
        b"WARC-Date: 2026-12-04T00:00:00Z",
        b"Content-Type: " + content_type.encode("ascii"),
        b"Content-Length: " + str(len(block)).encode("ascii"),
        b"WARC-Block-Digest: " + block_sha1,
    ]
    if uri:
        hdrs.append(b"WARC-Target-URI: " + uri.encode("ascii"))
    if wtype == "response":
        hdrs.append(b"WARC-Payload-Digest: " + payload_sha1)
    return b"\r\n".join(hdrs) + b"\r\n\r\n" + block + b"\r\n\r\n"


class TestPipeline(unittest.TestCase):
    def test_load_without_file_and_wget_args(self):
        with tempfile.TemporaryDirectory() as tmp:
            ns = _load_pipeline(tmp)
            ns["ZstdDict"].created = 9e18
            ns["ZstdDict"].data = None
            class _Item(dict):
                def log_output(self, m): pass
            item = _Item({"item_name": 'deviation:586766169\x00user:testartist', "data_dir": tmp})
            ns["PrepareDirectories"](ns["TRACKER_ID"]).process(item)
            args = ns["WgetArgs"]().realize(item)
            self.assertIn("--lua-script", args)
            self.assertIn('deviantart.lua', args)
            self.assertIn("--reject-reserved-subnets", args)
            self.assertIn("item-name://" + 'deviation:586766169', args)
            for seed in ['https://www.deviantart.com/d/9pcfo9', 'https://www.deviantart.com/testartist/gallery']:
                self.assertIn(seed, args)
            from seesaw.config import realize
            env = realize(ns["_wget_env"](), item)
            self.assertIn("item_map", env)
            self.assertIn('deviation:586766169', env["item_map"])

    def test_check_integrity_and_set_bad_urls(self):
        with tempfile.TemporaryDirectory() as tmp:
            ns = _load_pipeline(tmp)
            ns["ZstdDict"].created = 9e18
            ns["ZstdDict"].data = None
            class _Item(dict):
                def log_output(self, m): pass
            item = _Item({"item_name": 'deviation:586766169\x00user:testartist', "data_dir": tmp})
            ns["PrepareDirectories"](ns["TRACKER_ID"]).process(item)
            warc_path = "%(item_dir)s/%(warc_file_base)s.warc.%(warc_ext)s" % item
            rec = _build_warc_record("response", "https://example.com/", b"hello world")
            with gzip.open(warc_path, "wb") as gz:
                gz.write(rec)
            ns["CheckIntegrity"]().process(item)

            bad_path = "%(item_dir)s/%(warc_file_base)s_bad-items.txt" % item
            with open(bad_path, "w") as fh:
                fh.write('deviation:586766169' + "\n")
            ns["SetBadUrls"]().process(item)
            self.assertEqual(item["item_name"], 'user:testartist')

            with gzip.open(warc_path, "wb") as gz:
                gz.write(rec.replace(b"hello world", b"corrupt!!!!"))
            with self.assertRaises(Exception):
                ns["CheckIntegrity"]().process(item)

            ns["MoveFiles"]().process(item)
            self.assertFalse(os.path.exists(item["item_dir"]))
            self.assertTrue(os.path.exists("%(data_dir)s/%(warc_upload_name)s" % item))


    def test_zstd_dict_path_and_wget_paths(self):
        with tempfile.TemporaryDirectory() as tmp:
            ns = _load_pipeline(tmp)
            self.assertIn("/usr/local/bin/wget-lua", open(os.path.join(REPO_DIR, "pipeline.py")).read())
            zstd_mod = ns.get("zstandard")
            if zstd_mod is None:
                self.skipTest("zstandard not installed")
            dict_bytes = zstd_mod.train_dictionary(
                65536, [b"WARC/1.0\r\nContent-Length: 5\r\n\r\nhello"] * 20
            ).as_bytes()
            dict_path = os.path.join(tmp, "item.zstdict")
            with open(dict_path, "wb") as dfh:
                dfh.write(dict_bytes)
            warc_path = os.path.join(tmp, "rot-0000.warc.zst")
            cctx = zstd_mod.ZstdCompressor(dict_data=zstd_mod.ZstdCompressionDict(dict_bytes))
            payload = b"WARC/1.0\r\nWARC-Type: response\r\n\r\nOK"
            with open(warc_path, "wb") as wfh:
                wfh.write(cctx.compress(payload))
            ns["ZstdDict"].data = b"ROTATED_WRONG_DICT"
            raw_f, reader = ns["_iter_warc_stream"]({
                "item_dir": tmp,
                "warc_file_base": "rot-0000",
                "warc_ext": "zst",
                "zstd_dict_path": dict_path,
            })
            try:
                self.assertEqual(reader.read(), payload)
            finally:
                if reader is not raw_f:
                    reader.close()
                raw_f.close()


    def test_wget_args_flags(self):
        with tempfile.TemporaryDirectory() as tmp:
            ns = _load_pipeline(tmp)
            ns["ZstdDict"].created = 9e18
            ns["ZstdDict"].data = None
            item = {"item_dir": tmp, "warc_file_base": "test-0000", "item_name": ""}
            args = ns["WgetArgs"]().realize(item)
            self.assertNotIn("--impersonate", args)
            joined = " ".join(args)
            if ns["TRACKER_ID"] == "tieba":
                self.assertIn("Content-Type: multipart/form-data; boundary=-*endfield-", joined)
                self.assertIn("x_bd_data_type: protobuf", joined)
            elif ns["TRACKER_ID"] == "tapatalk":
                self.assertIn("Content-Type: text/xml", joined)
            elif ns["TRACKER_ID"] == "bowlroll":
                self.assertIn("X-Requested-With: XMLHttpRequest", joined)
                self.assertIn("Origin: https://bowlroll.net", joined)

    def test_lua_script(self):
        lua_bin = _find_lua()
        if not lua_bin:
            self.skipTest("lua 5.1 binary not installed")
        with tempfile.TemporaryDirectory() as tmp:
            mock_path = os.path.join(tmp, "mock.lua")
            test_path = os.path.join(tmp, "run_test.lua")
            with open(mock_path, "w") as fh:
                fh.write(LUA_MOCK)
            with open(test_path, "w") as fh:
                fh.write('dofile("' + mock_path.replace("\\", "\\\\") + '")\n' + LUA_TEST_BODY)
            env = dict(os.environ)
            env["item_dir"] = tmp
            env["warc_file_base"] = "test-0000"
            env["item_map"] = '{"https://www.deviantart.com/d/9pcfo9":"deviation:586766169"}'
            env["DA_REQUEST_DELAY"] = "0"
            env["DA_WAF_ABORT"] = "5"
            res = subprocess.run(
                [lua_bin, test_path],
                cwd=REPO_DIR,
                env=env,
                capture_output=True,
                text=True,
                timeout=30,
            )
            self.assertEqual(res.returncode, 0, res.stdout + "\n" + res.stderr)
            self.assertIn("LUA_TESTS_OK", res.stdout)


LUA_MOCK = '-- Minimal Lua 5.1 mock environment for unit-testing ArchiveTeam wget-at scripts\n\nlocal bit = {}\nfunction bit.band(a, b)\n  local res, p = 0, 1\n  while a > 0 and b > 0 do\n    if (a % 2 == 1) and (b % 2 == 1) then res = res + p end\n    a = math.floor(a / 2)\n    b = math.floor(b / 2)\n    p = p * 2\n  end\n  return res\nend\nfunction bit.rshift(a, n) return math.floor(a / (2 ^ n)) end\nfunction bit.lshift(a, n) return a * (2 ^ n) end\n\n-- socket.url polyfill\npackage.preload["socket.url"] = function()\n  local M = {}\n  function M.unescape(s)\n    return (string.gsub(s, "%%([0-9a-fA-F][0-9a-fA-F])", function(h)\n      return string.char(tonumber(h, 16))\n    end))\n  end\n  function M.escape(s)\n    return (string.gsub(s, "([^a-zA-Z0-9_%.~%-])", function(c)\n      return string.format("%%%02X", string.byte(c))\n    end))\n  end\n  function M.parse(url)\n    local t = {}\n    local rest = url\n    t.scheme, rest = string.match(rest, "^([a-zA-Z][a-zA-Z0-9%+%.%-]*):(.*)$")\n    if not t.scheme then rest = url end\n    if string.sub(rest, 1, 2) == "//" then\n      rest = string.sub(rest, 3)\n      t.authority, rest = string.match(rest, "^([^/%?#]*)(.*)$")\n      if t.authority then\n        local hp = t.authority\n        local at = string.find(hp, "@", 1, true)\n        if at then hp = string.sub(hp, at + 1) end\n        t.host, t.port = string.match(hp, "^([^:]+):?(.*)$")\n        if t.port == "" then t.port = nil end\n      end\n    end\n    local hash = string.find(rest, "#", 1, true)\n    if hash then\n      t.fragment = string.sub(rest, hash + 1)\n      rest = string.sub(rest, 1, hash - 1)\n    end\n    local q = string.find(rest, "?", 1, true)\n    if q then\n      t.query = string.sub(rest, q + 1)\n      rest = string.sub(rest, 1, q - 1)\n    end\n    t.path = rest\n    return t\n  end\n  function M.absolute(base, rel)\n    if string.match(rel, "^[a-zA-Z][a-zA-Z0-9%+%.%-]*://") then return rel end\n    local b = M.parse(base)\n    if string.sub(rel, 1, 2) == "//" then\n      return (b.scheme or "https") .. ":" .. rel\n    end\n    local origin = (b.scheme or "https") .. "://" .. (b.authority or "")\n    if string.sub(rel, 1, 1) == "/" then\n      return origin .. rel\n    end\n    if string.sub(rel, 1, 1) == "?" then\n      return origin .. (b.path or "/") .. rel\n    end\n    local dir = string.match(b.path or "/", "^(.*/)") or "/"\n    return origin .. dir .. rel\n  end\n  return M\nend\n\n-- utf8 polyfill for Lua 5.1\npackage.preload["utf8"] = function()\n  local M = {}\n  function M.char(...)\n    local out = {}\n    for i = 1, select("#", ...) do\n      local c = select(i, ...)\n      if c < 0x80 then\n        out[#out + 1] = string.char(c)\n      elseif c < 0x800 then\n        out[#out + 1] = string.char(0xC0 + math.floor(c / 64), 0x80 + (c % 64))\n      elseif c < 0x10000 then\n        out[#out + 1] = string.char(0xE0 + math.floor(c / 4096), 0x80 + (math.floor(c / 64) % 64), 0x80 + (c % 64))\n      else\n        out[#out + 1] = string.char(0xF0 + math.floor(c / 262144), 0x80 + (math.floor(c / 4096) % 64), 0x80 + (math.floor(c / 64) % 64), 0x80 + (c % 64))\n      end\n    end\n    return table.concat(out)\n  end\n  return M\nend\n\n-- htmlEntities polyfill\npackage.preload["htmlEntities"] = function()\n  local M = {}\n  local map = { amp = "&", lt = "<", gt = ">", quot = \'"\', apos = "\'", nbsp = " " }\n  function M.decode(s)\n    s = string.gsub(s, "&#([0-9]+);", function(n) return string.char(tonumber(n) % 256) end)\n    s = string.gsub(s, "&#[xX]([0-9a-fA-F]+);", function(h) return string.char(tonumber(h, 16) % 256) end)\n    s = string.gsub(s, "&([a-zA-Z]+);", function(k) return map[k] or ("&" .. k .. ";") end)\n    return s\n  end\n  return M\nend\n\n-- basexx polyfill\npackage.preload["basexx"] = function()\n  local M = {}\n  local b64 = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"\n  function M.from_base64(data)\n    data = string.gsub(data, "[^" .. b64 .. "=]", "")\n    return (data:gsub(".", function(x)\n      if x == "=" then return "" end\n      local r, f = "", (b64:find(x, 1, true) - 1)\n      for i = 6, 1, -1 do r = r .. (f % 2^i - f % 2^(i-1) > 0 and "1" or "0") end\n      return r\n    end):gsub("%d%d%d?%d?%d?%d?%d?%d?", function(x)\n      if #x ~= 8 then return "" end\n      local c = 0\n      for i = 1, 8 do c = c + (x:sub(i,i) == "1" and 2^(8-i) or 0) end\n      return string.char(c)\n    end))\n  end\n  function M.to_base64(data)\n    return ((data:gsub(".", function(x)\n      local r, b = "", x:byte()\n      for i = 8, 1, -1 do r = r .. (b % 2^i - b % 2^(i-1) > 0 and "1" or "0") end\n      return r\n    end) .. "0000"):gsub("%d%d%d?%d?%d?%d?", function(x)\n      if #x < 6 then return "" end\n      local c = 0\n      for i = 1, 6 do c = c + (x:sub(i,i) == "1" and 2^(6-i) or 0) end\n      return b64:sub(c + 1, c + 1)\n    end) .. ({ "", "==", "=" })[#data % 3 + 1])\n  end\n  function M.from_url64(data)\n    data = string.gsub(string.gsub(data, "-", "+"), "_", "/")\n    local pad = (4 - (#data % 4)) % 4\n    data = data .. string.rep("=", pad)\n    return M.from_base64(data)\n  end\n  function M.to_hex(data)\n    return (string.gsub(data, ".", function(c) return string.format("%02X", string.byte(c)) end))\n  end\n  return M\nend\n\n-- Minimal JSON decoder/encoder for cjson mock\npackage.preload["cjson"] = function()\n  local M = { null = {} }\n  local function skip_ws(s, i)\n    local _, j = string.find(s, "^%s*", i)\n    return j + 1\n  end\n  local parse_val\n  local function parse_str(s, i)\n    i = i + 1\n    local out = {}\n    while i <= #s do\n      local c = string.sub(s, i, i)\n      if c == \'"\' then return table.concat(out), i + 1 end\n      if c == "\\\\" then\n        local n = string.sub(s, i + 1, i + 1)\n        if n == \'"\' or n == "\\\\" or n == "/" then out[#out + 1] = n; i = i + 2\n        elseif n == "n" then out[#out + 1] = "\\n"; i = i + 2\n        elseif n == "r" then out[#out + 1] = "\\r"; i = i + 2\n        elseif n == "t" then out[#out + 1] = "\\t"; i = i + 2\n        elseif n == "u" then\n          local hex = string.sub(s, i + 2, i + 5)\n          local cp = tonumber(hex, 16) or 32\n          if cp < 128 then out[#out + 1] = string.char(cp)\n          else out[#out + 1] = require("utf8").char(cp) end\n          i = i + 6\n        else out[#out + 1] = n; i = i + 2 end\n      else\n        out[#out + 1] = c; i = i + 1\n      end\n    end\n    error("unterminated string")\n  end\n  parse_val = function(s, i)\n    i = skip_ws(s, i)\n    local c = string.sub(s, i, i)\n    if c == \'"\' then return parse_str(s, i)\n    elseif c == "{" then\n      local obj = {}\n      i = skip_ws(s, i + 1)\n      if string.sub(s, i, i) == "}" then return obj, i + 1 end\n      while true do\n        local k; k, i = parse_str(s, i)\n        i = skip_ws(s, i)\n        assert(string.sub(s, i, i) == ":")\n        local v; v, i = parse_val(s, i + 1)\n        obj[k] = v\n        i = skip_ws(s, i)\n        local sep = string.sub(s, i, i)\n        if sep == "}" then return obj, i + 1 end\n        assert(sep == ",")\n        i = skip_ws(s, i + 1)\n      end\n    elseif c == "[" then\n      local arr = {}\n      i = skip_ws(s, i + 1)\n      if string.sub(s, i, i) == "]" then return arr, i + 1 end\n      while true do\n        local v; v, i = parse_val(s, i)\n        arr[#arr + 1] = v\n        i = skip_ws(s, i)\n        local sep = string.sub(s, i, i)\n        if sep == "]" then return arr, i + 1 end\n        assert(sep == ",")\n        i = skip_ws(s, i + 1)\n      end\n    elseif string.sub(s, i, i + 3) == "true" then return true, i + 4\n    elseif string.sub(s, i, i + 4) == "false" then return false, i + 5\n    elseif string.sub(s, i, i + 3) == "null" then return M.null, i + 4\n    else\n      local num = string.match(s, "^-?%d+%.?%d*[eE]?[+-]?%d*", i)\n      assert(num and #num > 0, "bad json at " .. i)\n      return tonumber(num), i + #num\n    end\n  end\n  function M.decode(s)\n    local v = parse_val(s, 1)\n    return v\n  end\n  function M.encode(v)\n    if v == M.null or v == nil then return "null" end\n    if type(v) == "boolean" or type(v) == "number" then return tostring(v) end\n    if type(v) == "string" then\n      return \'"\' .. string.gsub(v, \'[\\\\"\\n\\r\\t]\', {[\'\\\\\']=\'\\\\\\\\\',[\'"\']=\'\\\\"\',[\'\\n\']=\'\\\\n\',[\'\\r\']=\'\\\\r\',[\'\\t\']=\'\\\\t\'}) .. \'"\'\n    end\n    if type(v) == "table" then\n      local is_arr = (#v > 0)\n      local parts = {}\n      if is_arr then\n        for _, x in ipairs(v) do parts[#parts + 1] = M.encode(x) end\n        return "[" .. table.concat(parts, ",") .. "]"\n      else\n        for k, x in pairs(v) do parts[#parts + 1] = M.encode(tostring(k)) .. ":" .. M.encode(x) end\n        return "{" .. table.concat(parts, ",") .. "}"\n      end\n    end\n    return "null"\n  end\n  return M\nend\n\npackage.preload["ssl.https"] = function()\n  return {\n    requests = {},\n    mock_responses = {},\n    request = function(arg1, arg2)\n      local url = type(arg1) == "table" and arg1.url or arg1\n      table.insert(package.loaded["ssl.https"].requests, {url = url, body = arg2, opts = arg1})\n      local resp = package.loaded["ssl.https"].mock_responses[url]\n      if type(resp) == "function" then return resp(arg1, arg2) end\n      if resp then return resp.body, resp.code or 200, resp.headers or {}, "HTTP/1.1 200 OK" end\n      return \'{"status_code":200}\', 200, {}, "HTTP/1.1 200 OK"\n    end\n  }\nend\n\npackage.preload["socket.http"] = function()\n  return package.preload["ssl.https"]()\nend\n\npackage.preload["zlib"] = function()\n  return {\n    deflate = function()\n      return function(s) return s end\n    end\n  }\nend\n\npackage.preload["openssl.digest"] = function()\n  return {\n    new = function()\n      local buf = {}\n      return {\n        update = function(self, s) buf[#buf + 1] = s end,\n        final = function(self) return "0000000000000000" end\n      }\n    end\n  }\nend\n\nwget = {\n  callbacks = {},\n  actions = { NOTHING = 0, CONTINUE = 1, EXIT = 2, ABORT = 3 },\n  exits = { SUCCESS = 0, GENERIC_ERROR = 1, IO_FAIL = 3 }\n}\n'

LUA_TEST_BODY = r'''dofile("deviantart.lua")
local basexx = require("basexx")
local cjson = require("cjson")
local https = require("ssl.https")
local http = require("socket.http")
local function to_url64(s) return (basexx.to_base64(s):gsub("%+", "-"):gsub("/", "_"):gsub("=", "")) end

-- 1. file.download token + fallback to /v1/crop/ on 401
local pay = to_url64(cjson.encode({
  aud = {"urn:app:file.download"},
  obj = {{{path="/f/11111111-1111-1111-1111-111111111111/testart.png"}}},
}))
local pay_ops = to_url64(cjson.encode({
  aud = {"urn:service:image.operations"},
  obj = {{{path="/f/22222222-2222-2222-2222-222222222222/bigart.png", width="<=1280", height="<=1280"}}},
}))
local hdr2 = to_url64('{"typ":"JWT"}')
local tok2 = hdr2 .. "." .. pay .. ".sig123"
local tok_ops = hdr2 .. "." .. pay_ops .. ".sig456"
local state_json = cjson.encode({
  ["@@entities"] = {
    deviation = {
      d1 = { media = { baseUri = "https://images-wixmp-abc123.wixmp.com/f/22222222-2222-2222-2222-222222222222/bigart.png", types = {{t="fullview", c="/v1/fill/...", width=2500, height=1800}} } }
    }
  },
  img = { baseUri = "/f/22222222-2222-2222-2222-222222222222/bigart.png", width = 2500, height = 1800 }
})
local js_escaped = state_json:gsub("\\", "\\\\"):gsub('"', '\\"')
local tmp_f = os.getenv("item_dir") .. "/dev.html"
local fh = assert(io.open(tmp_f, "w"))
fh:write('<html><script>window.__INITIAL_STATE__ = JSON.parse("' .. js_escaped .. '");</script>')
fh:write('<img src="https://a.deviantart.net/avatars/t/e/test.png">')
fh:write('https://images-wixmp-abc123.wixmp.com/f/11111111-1111-1111-1111-111111111111/testart.png token=' .. tok2 .. ' ')
fh:write('https://images-wixmp-abc123.wixmp.com/f/22222222-2222-2222-2222-222222222222/bigart.png/v1/fullview/myart_d222-fullview.png?token=' .. tok_ops)
fh:write(' https://offsite.example.org/notes</html>')
fh:close()
assert(wget.callbacks.write_to_warc({url="https://www.deviantart.com/d/9pcfo9"}, {statcode=200, local_file=tmp_f}) == true)
local urls = wget.callbacks.get_urls(tmp_f, "https://www.deviantart.com/d/9pcfo9", false, nil)
local got = {}
for _, u in ipairs(urls) do got[u.url] = true end
assert(got["https://a.deviantart.net/avatars/t/e/test.png"], "expected avatar")
assert(got["https://images-wixmp-abc123.wixmp.com/f/11111111-1111-1111-1111-111111111111/testart.png?token=" .. tok2], "expected wixmp download token url")
-- 2. Full-res 2500x1800 tiled across 1280x1280 cap => 4 crop tiles (0,0), (1220,0), (0,520), (1220,520)
local b2 = "https://images-wixmp-abc123.wixmp.com/f/22222222-2222-2222-2222-222222222222/bigart.png"
for _, xy in ipairs({{0,0},{1220,0},{0,520},{1220,520}}) do
  local cu = string.format("%s/v1/crop/w_1280,h_1280,x_%d,y_%d/deviantart-bigart.png-crop-%d-%d.png?token=%s", b2, xy[1], xy[2], xy[1], xy[2], tok_ops)
  -- pretty_name may be deviantart-bigart.png or myart_d222; check prefix match
  local found_tile = false
  for u, _ in pairs(got) do
    if string.find(u, string.format("/v1/crop/w_1280,h_1280,x_%d,y_%d/", xy[1], xy[2]), 1, true) then
      found_tile = true
    end
  end
  assert(found_tile, "expected tile x=" .. xy[1] .. " y=" .. xy[2])
end

-- 3. Wayback CDX fallback on 403
https.mock_responses["https://web.archive.org/cdx/search/cdx?url=www.deviantart.com%2Fd%2Fblocked1&output=text&fl=timestamp,original,statuscode&filter=statuscode:200&collapse=digest&limit=8"] = {
  code = 200,
  body = "20250501000000 https://www.deviantart.com/d/blocked1 200\n"
}
assert(wget.callbacks.httploop_result({url="https://www.deviantart.com/d/blocked1"}, nil, {statcode=403}) == wget.actions.EXIT)
local wb_urls = wget.callbacks.get_urls(nil, "https://www.deviantart.com/d/blocked1", false, nil)
assert(#wb_urls == 1 and wb_urls[1].url == "https://web.archive.org/web/20250501000000id_/https://www.deviantart.com/d/blocked1", "expected wayback fallback")

-- 4. probe_native() 1x1 crop boundary probing when __INITIAL_STATE__ lacks width/height
local meta_probe = {
  base = "https://images-wixmp-abc123.wixmp.com/f/33333333-3333-3333-3333-333333333333/no_state.png",
  ext = "png",
  pretty_name = "no_state",
  ops_token = tok_ops,
  max_w = 1280,
  max_h = 1280,
}
-- Return 200 when x < 3000 and y == 0, or y < 2000 and x == 0; 400 outside
local function probe_handler(arg1)
  local u = type(arg1) == "table" and arg1.url or arg1
  local x = tonumber(string.match(u, "x_(%d+)"))
  local y = tonumber(string.match(u, "y_(%d+)"))
  if x and y and x < 3000 and y < 2000 then
    return "ok", 200, {}, "HTTP/1.1 200 OK"
  end
  return "bad", 400, {}, "HTTP/1.1 400 Bad Request"
end
local old_req = https.request
https.request = function(arg1, arg2)
  local u = type(arg1) == "table" and arg1.url or arg1
  if string.find(u, "/v1/crop/w_1,h_1,", 1, true) then
    return probe_handler(arg1)
  end
  return old_req(arg1, arg2)
end
local pw, ph = probe_native(meta_probe)
https.request = old_req
assert(pw == 3000 and ph == 2000, "expected probed 3000x2000, got " .. tostring(pw) .. "x" .. tostring(ph))

assert(find_item("item-name://deviation:12345").raw == "deviation:12345"); assert(wget.callbacks.httploop_result({url="item-name://deviation:12345"}, nil, {statcode=0}) == wget.actions.EXIT)
-- Redirect attribution: canonical /art/<slug>-<id> and gallery pages must resolve
-- to the seeded deviation (b36 reverse lookup), not the previous item in the batch.
assert(find_item("https://www.deviantart.com/d/9pcfo9").raw == "deviation:586766169")
assert(find_item("https://www.deviantart.com/testartist/art/some-work-586766169").raw == "deviation:586766169")
assert(find_item("https://www.deviantart.com/otheruser/art/other-work-999999").raw == "deviation:999999")

-- Wayback: a snapshot that is a fallback capture (never references the requested
-- deviation id) is skipped for the next snapshot; ids in the URL gate the check.
https.mock_responses["https://web.archive.org/cdx/search/cdx?url=www.deviantart.com%2Fartist%2Fart%2Fsome-work-123456789&output=text&fl=timestamp,original,statuscode&filter=statuscode:200&collapse=digest&limit=8"] = {
  code = 200,
  body = "20260101000000 https://www.deviantart.com/artist/art/some-work-123456789 200\n20250501000000 https://www.deviantart.com/artist/art/some-work-123456789 200\n",
}
assert(wget.callbacks.httploop_result({url="https://www.deviantart.com/artist/art/some-work-123456789"}, nil, {statcode=403}) == wget.actions.EXIT)
local u_wb = wget.callbacks.get_urls(nil, "https://www.deviantart.com/artist/art/some-work-123456789", false, nil)
assert(#u_wb == 1 and u_wb[1].url == "https://web.archive.org/web/20260101000000id_/https://www.deviantart.com/artist/art/some-work-123456789", "expected newest snapshot queued, got " .. (u_wb[1] and u_wb[1].url or "none"))
local snapA = os.getenv("item_dir") .. "/snapA.html"
local fha = assert(io.open(snapA, "wb"))
fha:write("<html><title>another deviation by the same artist</title></html>")
fha:close()
local wbA = "https://web.archive.org/web/20260101000000id_/https://www.deviantart.com/artist/art/some-work-123456789"
wget.callbacks.write_to_warc({url=wbA}, {statcode=200, local_file=snapA})
local u_wb2 = wget.callbacks.get_urls(snapA, wbA, false, nil)
assert(#u_wb2 == 1 and u_wb2[1].url == "https://web.archive.org/web/20250501000000id_/https://www.deviantart.com/artist/art/some-work-123456789", "expected walk to second snapshot, got " .. (u_wb2[1] and u_wb2[1].url or "none"))

-- Wayback: when every image in a snapshot carries a blur-constrained token,
-- the next snapshot is preferred (meta_from_wayback policy).
https.mock_responses["https://web.archive.org/cdx/search/cdx?url=www.deviantart.com%2Fblurred%2Fart%2Fblur-work-987654321&output=text&fl=timestamp,original,statuscode&filter=statuscode:200&collapse=digest&limit=8"] = {
  code = 200,
  body = "20260101000000 https://www.deviantart.com/blurred/art/blur-work-987654321 200\n20250501000000 https://www.deviantart.com/blurred/art/blur-work-987654321 200\n",
}
assert(wget.callbacks.httploop_result({url="https://www.deviantart.com/blurred/art/blur-work-987654321"}, nil, {statcode=403}) == wget.actions.EXIT)
local u_b = wget.callbacks.get_urls(nil, "https://www.deviantart.com/blurred/art/blur-work-987654321", false, nil)
assert(#u_b == 1, "expected first snapshot queued")
local snapB1 = os.getenv("item_dir") .. "/snapblur.html"
local pay_blur = to_url64(cjson.encode({
  aud = {"urn:service:image.operations"},
  obj = {{{path="/f/66666666-6666-6666-6666-666666666666/blurart.png", width="<=1280", height="<=1280", blur="<=1280"}}},
}))
local tok_blur = hdr2 .. "." .. pay_blur .. ".sigblur"
local fhb = assert(io.open(snapB1, "wb"))
fhb:write('<html>https://images-wixmp-abc123.wixmp.com/f/66666666-6666-6666-6666-666666666666/blurart.png/v1/fullview/blur-fullview.png?token=' .. tok_blur .. ' 987654321</html>')
fhb:close()
local wbB1 = "https://web.archive.org/web/20260101000000id_/https://www.deviantart.com/blurred/art/blur-work-987654321"
wget.callbacks.write_to_warc({url=wbB1}, {statcode=200, local_file=snapB1})
local u_b2 = wget.callbacks.get_urls(snapB1, wbB1, false, nil)
assert(#u_b2 == 1 and u_b2[1].url == "https://web.archive.org/web/20250501000000id_/https://www.deviantart.com/blurred/art/blur-work-987654321", "expected blur-constrained snapshot rejected for the next one, got " .. (u_b2[1] and u_b2[1].url or "none"))

-- WAF breaker: five consecutive deviantart.com 403s abort the remaining items
for i = 1, 5 do
  wget.callbacks.httploop_result({url="https://www.deviantart.com/artist/art/waf-item-5550000" .. i}, nil, {statcode=403})
end
wget.callbacks.finish(0, 1, 1, 6, 100, 6)
local bfh = assert(io.open(os.getenv("item_dir") .. "/test-0000_bad-items.txt", "r"))
local bad = bfh:read("*all")
bfh:close()
assert(string.find(bad, "deviation:586766169", 1, true) ~= nil, "expected WAF-aborted seed in bad-items, got: " .. bad)
-- records for aborted items are not written to the WARC
assert(wget.callbacks.write_to_warc({url="https://www.deviantart.com/d/9pcfo9"}, {statcode=200, local_file=nil}) == false)
print("LUA_TESTS_OK")'''
