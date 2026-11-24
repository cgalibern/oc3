-- known_hosts: a host key present or absent in a known_hosts file, the
-- global one or the one of a user, the host written in clear or hashed.
local text = require("text")
local args = require("args")
local account = require("account")
local backup = require("backup")

local GLOBAL = "/etc/ssh/ssh_known_hosts"

local KNOWN = { name = true, key = true, path = true, user = true, hash_host = true, state = true, backup = true }

local obj = {
  class = "known_hosts",
  prefix = "OSVC_COMP_KNOWN_HOSTS_",
  description = [[
* Verify a host key present or absent in a known_hosts file: /etc/ssh/ssh_known_hosts by default, another file (path), or the ~/.ssh/known_hosts of a user (user)
* The host (name) is a name, an address, or [host]:port; [host]:22 is the host, as ssh writes it; the name is compared in lower case, as ssh does
* key is a public key line: a key type, the key in base64 and an optional comment, after an optional host part, which must be the name
* A rule a host and key type: a host with several key types takes a rule each
* present: a line of the host holds the key; a line of the host holding another key of the type (a changed host key) loses the host, a line left without host is removed
* absent: the lines of the host lose it, every key type, or only the type of key when given (key may then be a key type alone)
* hash_host: a new line holds the host hashed, |1|salt|hash, as ssh writes it with HashKnownHosts; a line holding the host in clear is then replaced
* The hashed lines are recognized: found by ssh-keygen -F when installed, the hash of the name computed with the salt of each line otherwise (slower: about 7 ms a hashed line)
* The lines of patterns (*, ?, !) and the @cert-authority and @revoked lines are left alone; the other lines are kept as they are, comments included
* A file created gets the mode 0644, owned by root, or by the user with its ~/.ssh created mode 0700
]],
  example = {
    name = "server1.example.com",
    key = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIH8GogZlYG2z3I9UQglM/wQ3VrfrQiUY6K9ysJ4/gpSU",
    state = "present",
  },
  form = {
    desc = "A host key present or absent in a known_hosts file.",
    inputs = {
      { id = "name", label = "Host", type = "string", mandatory = true,
        help = "The host: a name, an address, or [host]:port for another port than 22." },
      { id = "key", label = "Key", type = "text", display_mode_trim = 60,
        help = "The public key of the host: '<type> <base64> [comment]', the host part before it optional. Mandatory for state present. For state absent, the key or its type limits the removal to the type." },
      { id = "path", label = "File", type = "string", default = GLOBAL,
        help = "The known_hosts file. Exclusive with user." },
      { id = "user", label = "User", type = "string",
        help = "The user whose ~/.ssh/known_hosts holds the key, instead of path." },
      { id = "hash_host", label = "Hash the host", type = "boolean", default = false,
        help = "Write the host hashed, as ssh does with HashKnownHosts yes." },
      { id = "state", label = "State", type = "string", default = "present", candidates = { "present", "absent" },
        help = "Whether the key must be present or absent." },
      { id = "backup", label = "Backup", type = "boolean", default = false,
        help = "Copy the file to the backup directory of the session before changing it." },
    },
  },
}

-- Bit operations on 32 bit numbers, the engine having no bit library: the
-- xor and the and of two bytes from tables built at the first use.

local XOR8, AND8

local function build_tables()
  local x4, a4 = {}, {}
  for a = 0, 15 do
    for b = 0, 15 do
      local x, n, m = 0, 0, 1
      local aa, bb = a, b
      for _ = 1, 4 do
        local ba, bbit = aa % 2, bb % 2
        if ba ~= bbit then x = x + m end
        if ba == 1 and bbit == 1 then n = n + m end
        aa = (aa - ba) / 2
        bb = (bb - bbit) / 2
        m = m * 2
      end
      x4[a * 16 + b + 1], a4[a * 16 + b + 1] = x, n
    end
  end
  XOR8, AND8 = {}, {}
  for a = 0, 255 do
    local al = a % 16
    local ah = (a - al) / 16
    for b = 0, 255 do
      local bl = b % 16
      local bh = (b - bl) / 16
      local i = a * 256 + b + 1
      XOR8[i] = x4[ah * 16 + bh + 1] * 16 + x4[al * 16 + bl + 1]
      AND8[i] = a4[ah * 16 + bh + 1] * 16 + a4[al * 16 + bl + 1]
    end
  end
end

-- op32 applies the byte table t to the 4 bytes of a and b, unrolled. A
-- statement assigns a variable: the engine mixes up a multiple assignment
-- reading the variables it assigns.
local function op32(t, a, b)
  local x = a % 256
  local y = b % 256
  local r = t[x * 256 + y + 1]
  a = (a - x) / 256
  b = (b - y) / 256
  x = a % 256
  y = b % 256
  r = r + t[x * 256 + y + 1] * 256
  a = (a - x) / 256
  b = (b - y) / 256
  x = a % 256
  y = b % 256
  r = r + t[x * 256 + y + 1] * 65536
  a = (a - x) / 256
  b = (b - y) / 256
  return r + t[a * 256 + b + 1] * 16777216
end

local function bxor(a, b) return op32(XOR8, a, b) end
local function band(a, b) return op32(AND8, a, b) end

local TWO32 = 4294967296

local function rol(x, n)
  local p = 2 ^ (32 - n)
  local hi = math.floor(x / p)
  return (x - hi * p) * 2 ^ n + hi
end

local function be32(s, i)
  local a, b, c, d = s:byte(i, i + 3)
  return ((a * 256 + b) * 256 + c) * 256 + d
end

local function tobe32(x)
  local d = x % 256
  x = (x - d) / 256
  local c = x % 256
  x = (x - c) / 256
  local b = x % 256
  return string.char((x - b) / 256, b, c, d)
end

-- sha1 returns the SHA-1 digest of s, 20 bytes. The constants are written
-- in decimal: the hexadecimal numbers above 2^31 overflow in the engine.
local function sha1(s)
  if XOR8 == nil then build_tables() end
  local len = #s
  s = s .. "\128" .. string.rep("\0", (55 - len) % 64) .. tobe32(math.floor(len / 536870912)) .. tobe32((len * 8) % TWO32)
  local h0, h1, h2, h3, h4 = 1732584193, 4023233417, 2562383102, 271733878, 3285377520
  local w = {}
  for blk = 1, #s, 64 do
    for i = 0, 15 do w[i] = be32(s, blk + i * 4) end
    for i = 16, 79 do w[i] = rol(bxor(bxor(w[i - 3], w[i - 8]), bxor(w[i - 14], w[i - 16])), 1) end
    local a, b, c, d, e = h0, h1, h2, h3, h4
    for i = 0, 79 do
      local f, k
      if i < 20 then
        f, k = bxor(d, band(b, bxor(c, d))), 1518500249
      elseif i < 40 then
        f, k = bxor(bxor(b, c), d), 1859775393
      elseif i < 60 then
        f, k = band(b, c) + band(d, bxor(b, c)), 2400959708
      else
        f, k = bxor(bxor(b, c), d), 3395469782
      end
      local t = (rol(a, 5) + f + e + k + w[i]) % TWO32
      -- one assignment a variable: the engine mixes up a multiple
      -- assignment reading the variables it assigns
      e = d
      d = c
      c = rol(b, 30)
      b = a
      a = t
    end
    h0 = (h0 + a) % TWO32
    h1 = (h1 + b) % TWO32
    h2 = (h2 + c) % TWO32
    h3 = (h3 + d) % TWO32
    h4 = (h4 + e) % TWO32
  end
  return tobe32(h0) .. tobe32(h1) .. tobe32(h2) .. tobe32(h3) .. tobe32(h4)
end

-- hmac_sha1 returns the HMAC-SHA1 of the message with the key.
local function hmac_sha1(key, msg)
  if #key > 64 then key = sha1(key) end
  if XOR8 == nil then build_tables() end
  key = key .. string.rep("\0", 64 - #key)
  local ipad, opad = {}, {}
  for i = 1, 64 do
    local b = key:byte(i)
    ipad[i] = string.char(XOR8[b * 256 + 54 + 1])
    opad[i] = string.char(XOR8[b * 256 + 92 + 1])
  end
  return sha1(table.concat(opad) .. sha1(table.concat(ipad) .. msg))
end

local B64 = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
local B64INDEX = {}
for i = 1, 64 do B64INDEX[B64:sub(i, i)] = i - 1 end

local function b64encode(s)
  local out = {}
  for i = 1, #s, 3 do
    local a, b, c = s:byte(i, i + 2)
    local n = a * 65536 + (b or 0) * 256 + (c or 0)
    local c4 = n % 64
    local c3 = math.floor(n / 64) % 64
    local c2 = math.floor(n / 4096) % 64
    local c1 = math.floor(n / 262144)
    out[#out + 1] = B64:sub(c1 + 1, c1 + 1) .. B64:sub(c2 + 1, c2 + 1)
      .. (b and B64:sub(c3 + 1, c3 + 1) or "=") .. (c and B64:sub(c4 + 1, c4 + 1) or "=")
  end
  return table.concat(out)
end

-- b64decode returns the bytes of a base64 string, nil for an invalid one.
local function b64decode(s)
  if #s % 4 ~= 0 or not s:find("^[A-Za-z0-9+/]*=?=?$") then return nil end
  local out = {}
  for i = 1, #s, 4 do
    local q = s:sub(i, i + 3)
    local pad = #(q:match("=*$"))
    local n = 0
    for j = 1, 4 do n = n * 64 + (B64INDEX[q:sub(j, j)] or 0) end
    local c = n % 256
    local b = math.floor(n / 256) % 256
    local a = math.floor(n / 65536)
    if pad == 0 then
      out[#out + 1] = string.char(a, b, c)
    elseif pad == 1 then
      out[#out + 1] = string.char(a, b)
    else
      out[#out + 1] = string.char(a)
    end
  end
  return table.concat(out)
end

-- The arguments.

-- normalize_host returns the host as ssh writes it: in lower case, the
-- port 22 dropped.
local function normalize_host(s)
  s = s:lower()
  local h = s:match("^%[(.+)%]:22$")
  return h or s
end

local function valid_host(s)
  if type(s) ~= "string" or s == "" then return false end
  if s:find("[%s,%*%?!#|@%c]") or s:sub(1, 1) == "-" then return false end
  local h, port = s:match("^%[([^%]]+)%]:(%d+)$")
  if h ~= nil then return tonumber(port) >= 1 and tonumber(port) <= 65535 and not h:find("[%[%]]") end
  return not s:find("[%[%]]")
end

-- blob_type returns the key type the decoded key blob starts with.
local function blob_type(b64)
  local blob = b64decode(b64)
  if blob == nil or #blob < 4 then return nil end
  local n = be32(blob, 1)
  if n == 0 or n > 64 or #blob < 4 + n then return nil end
  return blob:sub(5, 4 + n)
end

local function valid_type(s)
  return type(s) == "string" and s:find("^[%w][%w@.%-]*$") ~= nil
end

-- parse_key returns {host, type, blob, comment} of the key of a rule: the
-- host part optional, the blob consistent with the type; nil and why.
local function parse_key(s)
  local f = text.split(s)
  if #f >= 2 and valid_type(f[1]) and blob_type(f[2]) == f[1] then
    local comment = s:match("^%s*%S+%s+%S+%s+(.-)%s*$")
    return { type = f[1], blob = f[2], comment = comment }
  end
  if #f >= 3 and valid_type(f[2]) and blob_type(f[3]) == f[2] then
    local comment = s:match("^%s*%S+%s+%S+%s+%S+%s+(.-)%s*$")
    return { host = f[1], type = f[2], blob = f[3], comment = comment }
  end
  return nil, "key must be '[host] <type> <base64 key> [comment]', the key holding its type"
end

-- norm returns the rule with its name normalized, its key parsed (kt) and
-- the key type to remove (ktype).
local function norm(rule)
  if type(rule.name) == "string" then rule.name = normalize_host(text.trim(rule.name)) end
  if type(rule.key) == "string" then
    local k = text.trim(rule.key)
    if valid_type(k) and rule.state == "absent" then
      rule.ktype = k
    else
      rule.kt = parse_key(k)
      if rule.kt ~= nil then rule.ktype = rule.kt.type end
    end
  end
  return rule
end

local seen = {}

function obj.validate(rule)
  if type(rule) ~= "table" then return "a rule is a dict" end
  local err = args.check_keys(rule, KNOWN)
  if err then return err end
  err = args.check_bools(rule, { "hash_host", "backup" })
  if err then return err end
  if rule.state ~= nil and rule.state ~= "present" and rule.state ~= "absent" then
    return "state must be present or absent"
  end
  if not valid_host(rule.name) then
    return "name must be a host name, an address or [host]:port, without pattern: " .. tostring(rule.name)
  end
  if rule.key ~= nil then
    if type(rule.key) ~= "string" or rule.key:find("[\r\n]") then return "key must be a line" end
    if text.trim(rule.key):sub(1, 1) == "@" then
      return "the @cert-authority and @revoked lines are not supported: a key of a host only"
    end
  end
  norm(rule)
  if rule.state ~= "absent" or (rule.key ~= nil and rule.ktype == nil) then
    if rule.key == nil then return "key is mandatory for state present" end
    local _, kerr = parse_key(text.trim(rule.key))
    if kerr then return kerr end
  end
  if rule.kt ~= nil and rule.kt.host ~= nil and normalize_host(rule.kt.host) ~= rule.name then
    return string.format("the host part of key, %s, is not the name %s", rule.kt.host, rule.name)
  end
  if rule.path ~= nil then
    if rule.user ~= nil then return "path and user are exclusive" end
    if type(rule.path) ~= "string" or rule.path:sub(1, 1) ~= "/" or rule.path:find("%c") or rule.path:sub(-1) == "/" then
      return "path must be the absolute path of a file"
    end
  end
  if rule.user ~= nil and (type(rule.user) ~= "string" or account.valid_name(rule.user) ~= nil or rule.user:find("%s")) then
    return "invalid user " .. tostring(rule.user)
  end
  local id = (rule.path or rule.user or GLOBAL) .. "\0" .. rule.name .. "\0" .. tostring(rule.ktype)
  if seen[id] then return string.format("the key %s of %s is set by another rule", rule.ktype or "", rule.name) end
  seen[id] = true
end

-- target returns the path of the file of the rule, and the user owning it
-- (nil for the global one); nil, nil and why on error, nil and "nouser"
-- for a user who does not exist.
local function target(rule)
  if rule.user == nil then return rule.path or GLOBAL end
  local u, err = account.user(rule.user)
  if u == nil then
    if err ~= nil then return nil, nil, err end
    return nil, nil, "nouser"
  end
  if u.home == "" then return nil, nil, "the user " .. rule.user .. " has no home" end
  return (u.home:gsub("/+$", "")) .. "/.ssh/known_hosts", u
end

-- parse_line returns {hosts = {patterns}, hashed = {salt, hash}, type,
-- blob} of a key line of a known_hosts file, nil for a comment, a blank
-- line, a marker line or a line it can't read.
local function parse_line(line)
  local s = text.trim(line)
  if s == "" or s:sub(1, 1) == "#" or s:sub(1, 1) == "@" then return nil end
  local f = text.split(s)
  if #f < 3 then return nil end
  local e = { type = f[2], blob = f[3] }
  local salt, hash = f[1]:match("^|1|([^|]+)|([^|]+)$")
  if salt ~= nil then
    e.hashed = { salt = b64decode(salt), hash = b64decode(hash) }
    if e.hashed.salt == nil or e.hashed.hash == nil then return nil end
  else
    e.hosts = text.split(f[1], ",")
  end
  return e
end

-- matches returns whether the line i holds the host: a hashed line found
-- by ssh-keygen (found, the numbers of its lines), or hashed here.
local function matches(e, name, i, found)
  if e.hashed then
    if found ~= nil then return found[i] == true end
    return hmac_sha1(e.hashed.salt, name) == e.hashed.hash
  end
  for _, h in ipairs(e.hosts) do
    if h:lower() == name then return true end
  end
  return false
end

-- without returns the line with the host removed, nil when no host is
-- left: a hashed line is removed.
local function without(line, e, name)
  if e.hashed then return nil end
  local keep = {}
  for _, h in ipairs(e.hosts) do
    if h:lower() ~= name then keep[#keep + 1] = h end
  end
  if #keep == 0 then return nil end
  local lead, rest = line:match("^(%s*)%S+(.*)$")
  return lead .. table.concat(keep, ",") .. rest
end

local function load(p)
  local st, err = fs.stat(p)
  if err ~= nil then return nil, nil, err end
  if st == nil then return {}, false end
  if st.type ~= "file" then return nil, nil, p .. " is not a regular file" end
  local content
  content, err = fs.read(p)
  if content == nil then return nil, nil, err end
  return text.lines(content), true
end

-- plan returns the lines of the file as the rule wants them, and the
-- differences.
local function plan(rule, lines, found)
  local out, diffs = {}, {}
  local present = rule.state ~= "absent"
  local hash = args.bool(rule.hash_host)
  local good, at = false, nil
  for i, line in ipairs(lines) do
    local e = parse_line(line)
    if e ~= nil and (rule.ktype == nil or e.type == rule.ktype) and matches(e, rule.name, i, found) then
      local keep = present and e.blob == rule.kt.blob and (e.hashed or not hash)
      if keep then
        good = true
        out[#out + 1] = line
      else
        if not present then
          diffs[#diffs + 1] = string.format("%s key present, target: absent", e.type)
        elseif e.blob == rule.kt.blob then
          diffs[#diffs + 1] = "the host is not hashed, target: hashed"
        else
          diffs[#diffs + 1] = string.format("another %s key, target: %s", e.type, rule.kt.blob)
        end
        local l = without(line, e, rule.name)
        if l ~= nil then out[#out + 1] = l end
        at = at or #out + 1
      end
    else
      out[#out + 1] = line
    end
  end
  if present and not good then
    if #diffs == 0 then diffs[1] = string.format("%s key absent, target: present", rule.kt.type) end
    local new = (hash and "@HASHED@" or rule.name) .. " " .. rule.kt.type .. " " .. rule.kt.blob
    if rule.kt.comment ~= nil and rule.kt.comment ~= "" then new = new .. " " .. rule.kt.comment end
    table.insert(out, at or #out + 1, new)
  end
  return out, diffs
end

-- hashed_host returns the host hashed with a new salt: random bytes of the
-- kernel when it gives them, the clock, the host and the file otherwise.
local function hashed_host(name, p)
  local u1 = fs.read("/proc/sys/kernel/random/uuid") or ""
  local u2 = fs.read("/proc/sys/kernel/random/uuid") or ""
  local salt = sha1(u1 .. u2 .. string.format("%d", sys.time()) .. sys.hostname .. p .. "\0" .. name)
  return "|1|" .. b64encode(salt) .. "|" .. b64encode(hmac_sha1(salt, name))
end

local function label(rule, p)
  return string.format("%s: %s", p, rule.name)
end

-- keygen_found returns the numbers of the lines of the file holding the
-- host, as ssh-keygen -F finds them, a set; nil when the file holds no
-- hashed line, or ssh-keygen is missing or fails: the hash of the name is
-- then computed here, slower.
local function keygen_found(p, lines, name)
  local hashed = false
  for _, l in ipairs(lines) do
    if l:find("^%s*|1|") then
      hashed = true
      break
    end
  end
  if not hashed or not cmd.which("ssh-keygen") then return nil end
  local r = cmd.read({ "ssh-keygen", "-F", name, "-f", p })
  if r.rc ~= 0 and r.rc ~= 1 then return nil end
  local found = {}
  for _, l in ipairs(text.lines(r.stdout)) do
    local n = l:match("^# Host .* found: line (%d+)")
    if n ~= nil then found[tonumber(n)] = true end
  end
  return found
end

local function inspect(rule)
  local p, u, err = target(rule)
  if p == nil then return nil, err end
  local lines, exists
  lines, exists, err = load(p)
  if lines == nil then return nil, err end
  local out, diffs = plan(rule, lines, keygen_found(p, lines, rule.name))
  return { path = p, user = u, exists = exists, lines = lines, out = out, diffs = diffs }
end

function obj.check(rule)
  rule = norm(rule)
  local s, err = inspect(rule)
  if s == nil then
    if err == "nouser" then
      if rule.state == "absent" then
        log.info("%s: the user %s does not exist", rule.name, rule.user)
        return OK
      end
      log.err("%s: the user %s does not exist", rule.name, rule.user)
      return NOK
    end
    log.err("%s: %s", rule.name, err)
    return NOK
  end
  local lbl = label(rule, s.path)
  if #s.diffs > 0 then
    for _, d in ipairs(s.diffs) do log.err("%s: %s", lbl, d) end
    return NOK
  end
  if rule.state == "absent" then
    log.info("%s: %s absent", lbl, rule.ktype or "every key")
  else
    log.info("%s: %s key present", lbl, rule.ktype)
  end
  return OK
end

function obj.fixable(rule)
  return OK
end

local function dirname(p)
  local d = p:match("^(.*)/[^/]*$")
  if d == nil or d == "" then return "/" end
  return d
end

function obj.fix(rule)
  rule = norm(rule)
  local s, err = inspect(rule)
  if s == nil then
    if err == "nouser" then
      if rule.state == "absent" then return OK end
      log.err("%s: the user %s does not exist", rule.name, rule.user)
      return NOK
    end
    log.err("%s: %s", rule.name, err)
    return NOK
  end
  if #s.diffs == 0 then return OK end
  local lbl = label(rule, s.path)
  for i, l in ipairs(s.out) do
    if l:sub(1, 8) == "@HASHED@" then s.out[i] = hashed_host(rule.name, s.path) .. l:sub(9) end
  end
  if args.bool(rule.backup) and s.exists then
    local ok
    ok, err = backup.save(s.path)
    if not ok then
      log.err("%s: backup: %s", lbl, err)
      return NOK
    end
  end
  local opts = {}
  if not s.exists then
    local uid, gid = 0, 0
    if s.user ~= nil then uid, gid = s.user.uid, s.user.gid end
    local dir = dirname(s.path)
    if fs.stat(dir) == nil then
      if s.user == nil then
        log.err("%s: the directory %s does not exist", lbl, dir)
        return NOK
      end
      local ok
      ok, err = pcall(function()
        fs.mkdir(dir, "0700")
        fs.chown(dir, uid, gid)
      end)
      if not ok then
        log.err("%s: create the directory %s: %s", lbl, dir, tostring(err))
        return NOK
      end
      log.info("%s: directory %s created", lbl, dir)
    end
    opts = { mode = "0644", uid = uid, gid = gid }
  end
  local ok
  ok, err = pcall(fs.write, s.path, text.join(s.out), opts)
  if not ok then
    log.err("%s: %s", lbl, tostring(err))
    return NOK
  end
  for _, d in ipairs(s.diffs) do log.info("%s: %s, fixed", lbl, d) end
  return OK
end

-- The tests.

local ED1 = "AAAAC3NzaC1lZDI1NTE5AAAAIH8GogZlYG2z3I9UQglM/wQ3VrfrQiUY6K9ysJ4/gpSU"
local ED2 = "AAAAC3NzaC1lZDI1NTE5AAAAINWpOrMEiHGJdkdZ8dcj/sZT7g7Z/6CgjxDuVmHgqqMe"
local EC = "AAAAE2VjZHNhLXNoYTItbmlzdHAyNTYAAAAIbmlzdHAyNTYAAABBBDmiHbvc7s8uWJ6zWD11WBpM1UaXXsZN/Bi/N0Hy3O0dPdgfMbPX1Oq7GWALqTGNicN6iH4TSGl7yP6YtzTkvbE="
local KEY1 = "ssh-ed25519 " .. ED1
-- server1.example.com, [server1.example.com]:2222 and 10.0.0.1 hashed
-- with the salt 00 01 .. 13
local H_SERVER1 = "|1|AAECAwQFBgcICQoLDA0ODxAREhM=|9yMEXt2Fi/+FB55QZwZZOW8yzZo="
local H_PORT = "|1|AAECAwQFBgcICQoLDA0ODxAREhM=|8fCH1uQ7oszbPM6x41KOyn11msc="
local H_IP = "|1|AAECAwQFBgcICQoLDA0ODxAREhM=|xlhPPKn5YMSu7VD+2WlQW37pfkw="
local PASSWD = "root:x:0:0:root:/root:/bin/bash\nalice:x:1000:1001::/home/alice:/bin/sh\nnohome:x:1002:1002::::\n"

-- BIG is a file of 300 hashed lines of other hosts: the hash of the name
-- is computed for each.
local BIG = string.rep(H_IP .. " ssh-ed25519 " .. ED2 .. "\n", 300)

local KH = "# managed keys\nother.example.com ssh-ed25519 " .. ED2 .. "\n"

obj.tests = {
  -- check
  {
    name = "a key present",
    files = { [GLOBAL] = KH .. "server1.example.com ssh-ed25519 " .. ED1 .. "\n" },
    rule = { name = "server1.example.com", key = KEY1 }, want = OK,
    want_out = "/etc/ssh/ssh_known_hosts: server1.example.com: ssh-ed25519 key present",
  },
  {
    name = "a key present on a line of several hosts, the name in upper case",
    files = { [GLOBAL] = "10.0.0.1,Server1.Example.com ssh-ed25519 " .. ED1 .. " comment\n" },
    rule = { name = "SERVER1.example.com", key = "server1.example.com ssh-ed25519 " .. ED1 .. " host1" }, want = OK,
  },
  {
    name = "a key absent",
    files = { [GLOBAL] = KH },
    rule = { name = "server1.example.com", key = KEY1 }, want = NOK,
    want_out = "server1.example.com: ssh-ed25519 key absent, target: present",
  },
  {
    name = "no file",
    rule = { name = "server1.example.com", key = KEY1 }, want = NOK,
    want_out = "ssh-ed25519 key absent, target: present",
  },
  {
    name = "a changed host key",
    files = { [GLOBAL] = "server1.example.com ssh-ed25519 " .. ED2 .. "\n" },
    rule = { name = "server1.example.com", key = KEY1 }, want = NOK,
    want_out = "another ssh-ed25519 key, target: " .. ED1,
  },
  {
    name = "a key of another type is no stale key",
    files = { [GLOBAL] = "server1.example.com ecdsa-sha2-nistp256 " .. EC .. "\nserver1.example.com ssh-ed25519 " .. ED1 .. "\n" },
    rule = { name = "server1.example.com", key = KEY1 }, want = OK,
  },
  {
    name = "a hashed entry is recognized",
    files = { [GLOBAL] = H_SERVER1 .. " ssh-ed25519 " .. ED1 .. "\n" },
    rule = { name = "server1.example.com", key = KEY1 }, want = OK,
  },
  {
    name = "a hashed entry of a port",
    files = { [GLOBAL] = H_PORT .. " ssh-ed25519 " .. ED1 .. "\n" },
    rule = { name = "[server1.example.com]:2222", key = KEY1, hash_host = true }, want = OK,
  },
  {
    name = "a hashed entry found by ssh-keygen",
    files = { [GLOBAL] = KH .. H_SERVER1 .. " ssh-ed25519 " .. ED2 .. "\n" .. H_SERVER1 .. " ssh-ed25519 " .. ED1 .. "\n" },
    exec = { ["ssh-keygen -F server1.example.com -f /etc/ssh/ssh_known_hosts"] = {
      stdout = "# Host server1.example.com found: line 3 \n" .. H_SERVER1 .. " ssh-ed25519 " .. ED2 .. "\n# Host server1.example.com found: line 4 \n" .. H_SERVER1 .. " ssh-ed25519 " .. ED1 .. "\n" } },
    rule = { name = "server1.example.com", key = KEY1 }, want = NOK,
    want_out = "another ssh-ed25519 key, target: " .. ED1,
  },
  {
    name = "ssh-keygen finds no hashed entry",
    files = { [GLOBAL] = H_SERVER1 .. " ssh-ed25519 " .. ED1 .. "\n" },
    exec = { ["ssh-keygen -F server1.example.com -f /etc/ssh/ssh_known_hosts"] = { rc = 1 } },
    rule = { name = "server1.example.com", key = KEY1 }, want = NOK,
  },
  {
    name = "ssh-keygen fails: the hash computed here",
    files = { [GLOBAL] = H_SERVER1 .. " ssh-ed25519 " .. ED1 .. "\n" },
    exec = { ["ssh-keygen -F server1.example.com -f /etc/ssh/ssh_known_hosts"] = { rc = 255, stderr = "boom\n" } },
    rule = { name = "server1.example.com", key = KEY1 }, want = OK,
  },
  {
    name = "no hashed line: ssh-keygen not run",
    files = { [GLOBAL] = "server1.example.com ssh-ed25519 " .. ED1 .. "\n" },
    exec = { ["ssh-keygen -F server1.example.com -f /etc/ssh/ssh_known_hosts"] = { rc = 1 } },
    rule = { name = "server1.example.com", key = KEY1 }, want = OK, want_not_ran = "ssh-keygen",
  },
  {
    name = "fix: a hashed stale key found by ssh-keygen removed",
    action = "fix",
    files = { [GLOBAL] = KH .. H_SERVER1 .. " ssh-ed25519 " .. ED2 .. "\n" .. H_IP .. " ssh-ed25519 " .. ED2 .. "\n" },
    exec = { ["ssh-keygen -F server1.example.com -f /etc/ssh/ssh_known_hosts"] = {
      stdout = "# Host server1.example.com found: line 3 \n" .. H_SERVER1 .. " ssh-ed25519 " .. ED2 .. "\n" } },
    rule = { name = "server1.example.com", key = KEY1 }, want = OK,
    want_files = { [GLOBAL] = KH .. "server1.example.com ssh-ed25519 " .. ED1 .. "\n" .. H_IP .. " ssh-ed25519 " .. ED2 .. "\n" },
  },
  {
    name = "a hashed entry of another host",
    files = { [GLOBAL] = H_IP .. " ssh-ed25519 " .. ED1 .. "\n" },
    rule = { name = "server1.example.com", key = KEY1 }, want = NOK,
  },
  {
    name = "a hashed stale entry",
    files = { [GLOBAL] = H_IP .. " ssh-ed25519 " .. ED2 .. "\n" },
    rule = { name = "10.0.0.1", key = KEY1 }, want = NOK, want_out = "another ssh-ed25519 key",
  },
  {
    name = "hash_host and the host in clear",
    files = { [GLOBAL] = "server1.example.com ssh-ed25519 " .. ED1 .. "\n" },
    rule = { name = "server1.example.com", key = KEY1, hash_host = true }, want = NOK,
    want_out = "the host is not hashed, target: hashed",
  },
  {
    name = "the port 22 is the host",
    files = { [GLOBAL] = "server1.example.com ssh-ed25519 " .. ED1 .. "\n" },
    rule = { name = "[server1.example.com]:22", key = KEY1 }, want = OK,
  },
  {
    name = "another port is another host",
    files = { [GLOBAL] = "server1.example.com ssh-ed25519 " .. ED1 .. "\n" },
    rule = { name = "[server1.example.com]:2222", key = KEY1 }, want = NOK,
  },
  {
    name = "patterns and markers are not matched",
    files = { [GLOBAL] = "*.example.com ssh-ed25519 " .. ED1 .. "\n@revoked server1.example.com ssh-ed25519 " .. ED1 .. "\n" },
    rule = { name = "server1.example.com", state = "absent" }, want = OK,
    want_out = "server1.example.com: every key absent",
  },
  {
    name = "absent: a key present",
    files = { [GLOBAL] = KH .. H_SERVER1 .. " ssh-ed25519 " .. ED1 .. "\n" },
    rule = { name = "server1.example.com", state = "absent" }, want = NOK,
    want_out = "ssh-ed25519 key present, target: absent",
  },
  {
    name = "absent of a type: another type present",
    files = { [GLOBAL] = "server1.example.com ecdsa-sha2-nistp256 " .. EC .. "\n" },
    rule = { name = "server1.example.com", key = "ssh-ed25519", state = "absent" }, want = OK,
  },
  {
    name = "a known_hosts of a user",
    files = { ["/etc/passwd"] = PASSWD, ["/home/alice/.ssh/known_hosts"] = "server1.example.com ssh-ed25519 " .. ED1 .. "\n" },
    rule = { name = "server1.example.com", key = KEY1, user = "alice" }, want = OK,
    want_out = "/home/alice/.ssh/known_hosts: server1.example.com",
  },
  {
    name = "a user who does not exist",
    files = { ["/etc/passwd"] = PASSWD },
    rule = { name = "server1.example.com", key = KEY1, user = "bob" }, want = NOK,
    want_out = "the user bob does not exist",
  },
  {
    name = "absent for a user who does not exist",
    files = { ["/etc/passwd"] = PASSWD },
    rule = { name = "server1.example.com", user = "bob", state = "absent" }, want = OK,
  },
  {
    name = "a user without home",
    files = { ["/etc/passwd"] = PASSWD },
    rule = { name = "server1.example.com", key = KEY1, user = "nohome" }, want = NOK,
    want_out = "has no home",
  },
  {
    name = "another file",
    files = { ["/etc/ssh/known_hosts.d/x"] = "server1.example.com ssh-ed25519 " .. ED1 .. "\n" },
    rule = { name = "server1.example.com", key = KEY1, path = "/etc/ssh/known_hosts.d/x" }, want = OK,
  },
  {
    name = "the file is a directory",
    files = { [GLOBAL] = { type = "dir" } },
    rule = { name = "server1.example.com", key = KEY1 }, want = NOK, want_out = "is not a regular file",
  },
  {
    name = "a check changes nothing",
    files = { [GLOBAL] = "server1.example.com ssh-ed25519 " .. ED2 .. "\n" },
    rule = { name = "server1.example.com", key = KEY1 }, want = NOK,
    want_files = { [GLOBAL] = "server1.example.com ssh-ed25519 " .. ED2 .. "\n" },
  },

  -- fix
  {
    name = "fix: a key added, the other lines kept",
    action = "fix", files = { [GLOBAL] = KH },
    rule = { name = "server1.example.com", key = KEY1 .. " host1" }, want = OK,
    want_files = { [GLOBAL] = KH .. "server1.example.com ssh-ed25519 " .. ED1 .. " host1\n" },
    want_out = "ssh-ed25519 key absent, target: present, fixed",
  },
  {
    name = "fix: a file created mode 0644, owned by root",
    action = "fix", files = { ["/etc/ssh"] = { type = "dir" } },
    rule = { name = "[server1.example.com]:2222", key = "[server1.example.com]:2222 " .. KEY1 }, want = OK,
    want_files = { [GLOBAL] = { content = "[server1.example.com]:2222 ssh-ed25519 " .. ED1 .. "\n", mode = "0644", uid = 0, gid = 0 } },
  },
  {
    name = "fix: no /etc/ssh",
    action = "fix",
    rule = { name = "server1.example.com", key = KEY1 }, want = NOK,
    want_out = "the directory /etc/ssh does not exist",
  },
  {
    name = "fix: a changed host key replaced in place",
    action = "fix",
    files = { [GLOBAL] = "a ssh-ed25519 " .. ED2 .. "\nserver1.example.com ssh-ed25519 " .. ED2 .. "\nb ssh-ed25519 " .. ED2 .. "\n" },
    rule = { name = "server1.example.com", key = KEY1 }, want = OK,
    want_files = { [GLOBAL] = "a ssh-ed25519 " .. ED2 .. "\nserver1.example.com ssh-ed25519 " .. ED1 .. "\nb ssh-ed25519 " .. ED2 .. "\n" },
  },
  {
    name = "fix: a changed host key on a line of several hosts",
    action = "fix",
    files = { [GLOBAL] = "server1.example.com,10.0.0.1 ssh-ed25519 " .. ED2 .. " old\n" },
    rule = { name = "server1.example.com", key = KEY1 }, want = OK,
    want_files = { [GLOBAL] = "10.0.0.1 ssh-ed25519 " .. ED2 .. " old\nserver1.example.com ssh-ed25519 " .. ED1 .. "\n" },
  },
  {
    name = "fix: a hashed stale key removed",
    action = "fix",
    files = { [GLOBAL] = H_SERVER1 .. " ssh-ed25519 " .. ED2 .. "\n" .. KH },
    rule = { name = "server1.example.com", key = KEY1 }, want = OK,
    want_files = { [GLOBAL] = "server1.example.com ssh-ed25519 " .. ED1 .. "\n" .. KH },
  },
  {
    name = "fix: hash_host, deterministic salt without the random of the kernel",
    action = "fix", files = { [GLOBAL] = KH },
    rule = { name = "server1.example.com", key = KEY1, hash_host = true }, want = OK,
    want_files = { [GLOBAL] = KH .. "|1|uVEwdTDdkKZKPaNzkcjttXDmp6k=|OlwDY4hdDdvEv2OlY3gTDB7fm90= ssh-ed25519 " .. ED1 .. "\n" },
  },
  {
    name = "fix: hash_host, the line in clear replaced",
    action = "fix",
    files = { [GLOBAL] = "server1.example.com ssh-ed25519 " .. ED1 .. "\n", ["/proc/sys/kernel/random/uuid"] = "6f1b6f7e-3f0c-4a51-9d1e-2b1e4c5b9a01\n" },
    rule = { name = "server1.example.com", key = KEY1, hash_host = true }, want = OK,
    want_files = { [GLOBAL] = "|1|84LbqpYqbHLgIJfbVrRzLxmawOg=|ZIACtWMBFjRHsr+aSkYKFyNyufw= ssh-ed25519 " .. ED1 .. "\n" },
  },
  {
    name = "fix: absent removes every key of the host",
    action = "fix",
    files = { [GLOBAL] = KH .. "server1.example.com ssh-ed25519 " .. ED1 .. "\n" .. H_SERVER1 .. " ecdsa-sha2-nistp256 " .. EC .. "\n10.0.0.1,server1.example.com ssh-ed25519 " .. ED2 .. "\n" },
    rule = { name = "server1.example.com", state = "absent" }, want = OK,
    want_files = { [GLOBAL] = KH .. "10.0.0.1 ssh-ed25519 " .. ED2 .. "\n" },
  },
  {
    name = "fix: absent of a type",
    action = "fix",
    files = { [GLOBAL] = "server1.example.com ssh-ed25519 " .. ED1 .. "\nserver1.example.com ecdsa-sha2-nistp256 " .. EC .. "\n" },
    rule = { name = "server1.example.com", key = "ecdsa-sha2-nistp256 " .. EC, state = "absent" }, want = OK,
    want_files = { [GLOBAL] = "server1.example.com ssh-ed25519 " .. ED1 .. "\n" },
  },
  {
    name = "fix: a known_hosts of a user created, ~/.ssh too",
    action = "fix", files = { ["/etc/passwd"] = PASSWD, ["/home/alice"] = { type = "dir", uid = 1000 } },
    rule = { name = "server1.example.com", key = KEY1, user = "alice" }, want = OK,
    want_files = {
      ["/home/alice/.ssh"] = { type = "dir", mode = "0700", uid = 1000, gid = 1001 },
      ["/home/alice/.ssh/known_hosts"] = { content = "server1.example.com ssh-ed25519 " .. ED1 .. "\n", mode = "0644", uid = 1000, gid = 1001 },
    },
  },
  {
    name = "fix: mode and owner of an existing file kept",
    action = "fix", files = { ["/etc/passwd"] = PASSWD, ["/home/alice/.ssh/known_hosts"] = { content = "", mode = "0600", uid = 1000 } },
    rule = { name = "server1.example.com", key = KEY1, user = "alice" }, want = OK,
    want_files = { ["/home/alice/.ssh/known_hosts"] = { content = "server1.example.com ssh-ed25519 " .. ED1 .. "\n", mode = "0600", uid = 1000 } },
  },
  {
    name = "fix: a backup",
    action = "fix", env = { OSVC_SESSION_UUID = "s1", OSVC_PATH_VAR = "/var/lib/opensvc" },
    files = { [GLOBAL] = KH },
    rule = { name = "server1.example.com", key = KEY1, backup = true }, want = OK,
    want_files = { ["/var/lib/opensvc/compliance_backup/s1/etc/ssh/ssh_known_hosts"] = KH },
  },
  {
    name = "fix: nothing to do",
    action = "fix", files = { [GLOBAL] = H_SERVER1 .. " ssh-ed25519 " .. ED1 .. "\n" },
    rule = { name = "server1.example.com", key = KEY1 }, want = OK,
    want_files = { [GLOBAL] = H_SERVER1 .. " ssh-ed25519 " .. ED1 .. "\n" },
  },
  {
    name = "fix then check: two key types of a host",
    action = "fix", files = { [GLOBAL] = "" },
    rules = {
      { name = "server1.example.com", key = KEY1 },
      { name = "server1.example.com", key = "ecdsa-sha2-nistp256 " .. EC },
      { name = "old.example.com", state = "absent" },
    },
    want = OK,
    want_files = { [GLOBAL] = "server1.example.com ssh-ed25519 " .. ED1 .. "\nserver1.example.com ecdsa-sha2-nistp256 " .. EC .. "\n" },
  },

  {
    name = "300 hashed lines of other hosts",
    files = { [GLOBAL] = BIG .. H_SERVER1 .. " ssh-ed25519 " .. ED1 .. "\n" },
    rule = { name = "server1.example.com", key = KEY1 }, want = OK,
  },

  -- invalid rules
  { name = "invalid: absent, the host part of key", rule = { name = "a", key = "b " .. KEY1, state = "absent" }, want = NOK, want_out = "the host part of key, b, is not the name a" },
  { name = "invalid: no name", rule = { key = KEY1 }, want = NOK, want_out = "name must be a host name" },
  { name = "invalid: a pattern", rule = { name = "*.example.com", key = KEY1 }, want = NOK, want_out = "without pattern" },
  { name = "invalid: two hosts", rule = { name = "a,b", key = KEY1 }, want = NOK, want_out = "name must be a host name" },
  { name = "invalid: a port", rule = { name = "[a]:99999", key = KEY1 }, want = NOK, want_out = "name must be a host name" },
  { name = "invalid: no key", rule = { name = "a" }, want = NOK, want_out = "key is mandatory for state present" },
  { name = "invalid: a key type alone for present", rule = { name = "a", key = "ssh-ed25519" }, want = NOK, want_out = "key must be '[host] <type> <base64 key> [comment]'" },
  { name = "invalid: a key of another type", rule = { name = "a", key = "ssh-rsa " .. ED1 }, want = NOK, want_out = "the key holding its type" },
  { name = "invalid: a key not base64", rule = { name = "a", key = "ssh-ed25519 AAAA$$" }, want = NOK, want_out = "the key holding its type" },
  { name = "invalid: the host part of key", rule = { name = "a", key = "b " .. KEY1 }, want = NOK, want_out = "the host part of key, b, is not the name a" },
  { name = "invalid: a marker line", rule = { name = "a", key = "@cert-authority *.example.com " .. KEY1 }, want = NOK, want_out = "not supported" },
  { name = "invalid: path and user", rule = { name = "a", key = KEY1, path = "/x", user = "root" }, want = NOK, want_out = "path and user are exclusive" },
  { name = "invalid: a relative path", rule = { name = "a", key = KEY1, path = "known_hosts" }, want = NOK, want_out = "path must be the absolute path" },
  { name = "invalid: a state", rule = { name = "a", key = KEY1, state = "latest" }, want = NOK, want_out = "state must be present or absent" },
  { name = "invalid: an unknown argument", rule = { name = "a", key = KEY1, hash = true }, want = NOK, want_out = "unknown argument hash" },
  { name = "invalid: a boolean", rule = { name = "a", key = KEY1, hash_host = "maybe" }, want = NOK, want_out = "hash_host must be a boolean" },
  {
    name = "invalid: the same host and type twice",
    rules = { { name = "a", key = KEY1 }, { name = "A", key = "ssh-ed25519", state = "absent" } },
    want = NOK, want_out = "the key ssh-ed25519 of a is set by another rule",
  },
}

return obj
