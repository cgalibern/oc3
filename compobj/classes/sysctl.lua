-- sysctl: a Linux kernel parameter, live and in the files read at boot.
local text = require("text")
local ops = require("ops")
local backup = require("backup")

-- The directories systemd-sysctl reads, the first one winning over the next
-- ones for a file of the same name.
local DIRS = { "/etc/sysctl.d", "/run/sysctl.d", "/usr/local/lib/sysctl.d", "/usr/lib/sysctl.d", "/lib/sysctl.d" }
-- The file of the historical setups, read at boot only through a link of
-- sysctl.d to it, as the 99-sysctl.conf of the Red Hat family.
local CONF = "/etc/sysctl.conf"
-- The file a fix adds a key to, when no file of /etc sets it.
local FILE = "/etc/sysctl.d/99-osvc-compliance.conf"

local obj = {
  class = "sysctl",
  prefix = "OSVC_COMP_SYSCTL_",
  description = [[
* Verify a linux kernel parameter value is on target
* Live parameter value (/proc/sys)
* Persistent parameter value: the last line setting it in the files read at boot, as systemd-sysctl reads them: the .conf files of /etc/sysctl.d, /run/sysctl.d, /usr/local/lib/sysctl.d, /usr/lib/sysctl.d and /lib/sysctl.d in the order of their names, a file of /etc hiding the file of the same name of the other directories
* /etc/sysctl.conf is read through a link of /etc/sysctl.d to it only (99-sysctl.conf), as systemd-sysctl does: the distributions without that link ignore it
* A fix changes the key in the file of /etc setting it last, or adds it to /etc/sysctl.d/99-osvc-compliance.conf, then reloads the files it changed; a file read after it setting the key too is a NOK
* The > and < operators are strict: a fix sets the target plus or minus one
* A value of digits given as a string, as "-1", is an integer
]],
  example = { key = "vm.lowmem_reserve_ratio", index = 1, op = "=", value = 256 },
  form = {
    desc = "A rule to set a list of Linux kernel parameters, live and in the files read at boot. Current values can be checked as strictly equal, superior (or equal), inferior (or equal) to their target value. Each field in a vectored value can be tuned independently using the index key.",
    inputs = {
      { id = "key", label = "Key", type = "string", mandatory = true,
        help = "The kernel parameter to check, as vm.swappiness." },
      { id = "index", label = "Index", type = "integer", mandatory = true, default = 0,
        help = "The index of the field to check in a vectored value, 0 for a single value." },
      { id = "op", label = "Comparison operator", type = "string", mandatory = true, default = "=",
        candidates = { "=", ">=", "<=", ">", "<" },
        help = "The comparison operator to use to check the parameter current value. A fix of > or < sets the target plus or minus one." },
      { id = "value", label = "Value", type = "string or integer", mandatory = true,
        help = "The kernel parameter target value." },
    },
  },
}


function obj.validate(rule)
  if type(rule) ~= "table" then return "a rule is a dict" end
  if type(rule.key) ~= "string" or rule.key == "" then return "key is mandatory" end
  -- the key is a path under /proc/sys and an operand of sysctl
  if rule.key:find("[= \t\n]") or rule.key:sub(1, 1) == "-" or rule.key:find("%.%.") then
    return "invalid key " .. rule.key
  end
  if rule.index ~= nil and (type(rule.index) ~= "number" or rule.index < 0 or rule.index % 1 ~= 0) then
    return "index must be an integer >= 0"
  end
  local op = rule.op or "="
  if op ~= "=" and not ops.ORDER[op] then return "operator must be =, >=, <=, > or <" end
  if rule.value == nil then return "value is mandatory" end
  if ops.ORDER[op] and ops.integer(rule.value) == nil then return "value must be an integer for the " .. op .. " operator" end
  if type(rule.value) == "number" and rule.value % 1 ~= 0 then return "value must not be a float" end
  if type(rule.value) ~= "number" and type(rule.value) ~= "string" then return "value must be a string or an integer" end
end

local function index(rule) return rule.index or 0 end

-- norm returns the rule with the integer of a value of digits given as a
-- string for a comparison: the historical forms wrote "-1" as a string.
local function norm(rule)
  if ops.ORDER[rule.op or "="] then rule.value = ops.integer(rule.value) end
  return rule
end

local function fmtvalue(v)
  if type(v) == "number" then return string.format("%d", v) end
  return v
end

local function dirname(p) return p:match("^(.*)/[^/]*$") or "/" end

local function clean(p)
  local parts = {}
  for seg in p:gmatch("[^/]+") do
    if seg == ".." then
      if #parts > 0 then table.remove(parts) end
    elseif seg ~= "." then
      parts[#parts + 1] = seg
    end
  end
  return "/" .. table.concat(parts, "/")
end

-- realpath returns the path the links of p lead to.
local function realpath(p)
  for _ = 1, 16 do
    local st = fs.lstat(p)
    if st == nil or st.type ~= "link" then return p end
    local t = fs.readlink(p)
    if t == nil then return p end
    if t:sub(1, 1) ~= "/" then t = dirname(p) .. "/" .. t end
    p = clean(t)
  end
  return p
end

local function in_etc(p) return p:sub(1, 5) == "/etc/" end

-- sources returns the files read at boot, in their order, by their real
-- path: the .conf files of DIRS by name, a name hiding the same name of the
-- next directories, a name not a file (a link to /dev/null) masking it.
local function sources()
  local seen, names = {}, {}
  for _, dir in ipairs(DIRS) do
    for _, n in ipairs(fs.list(dir) or {}) do
      if n:sub(-5) == ".conf" and seen[n] == nil then
        local p = dir .. "/" .. n
        local st = fs.stat(p)
        seen[n] = (st ~= nil and st.type == "file") and realpath(p) or false
        names[#names + 1] = n
      end
    end
  end
  table.sort(names)
  local l, done = {}, {}
  for _, n in ipairs(names) do
    local p = seen[n]
    if p and not done[p] then
      done[p] = true
      l[#l + 1] = p
    end
  end
  return l
end

-- entry returns the key and the fields of the value of a line, nil for a
-- comment or a line setting no key. A leading - (ignore a failure) is not
-- part of the key, nor are the slashes of the other notation.
local function entry(line)
  local s = text.trim(line)
  local c = s:sub(1, 1)
  if s == "" or c == "#" or c == ";" then return nil end
  local i = s:find("=", 1, true)
  if i == nil then return nil end
  local key = text.trim(s:sub(1, i - 1))
  if key:sub(1, 1) == "-" then key = text.trim(key:sub(2)) end
  key = key:gsub("/", ".")
  return key, text.split(text.trim(s:sub(i + 1)))
end

-- winner returns the last line setting the key in the files: { path,
-- values }, nil when none does.
local function winner(key, paths)
  local w
  for _, p in ipairs(paths) do
    for _, line in ipairs(text.lines(fs.read(p) or "")) do
      local k, values = entry(line)
      if k == key then w = { path = p, values = values } end
    end
  end
  return w
end

-- live_values returns the fields of the live value, nil for a key the
-- kernel does not have.
local function live_values(key)
  local content = fs.read("/proc/sys/" .. key:gsub("%.", "/"))
  if content == nil then return nil end
  return text.split(content)
end

local function on_target(value, rule)
  local op = rule.op or "="
  if type(rule.value) == "number" then
    local n = tonumber(value)
    if n == nil then return nil end
    return ops.compare(op, n, rule.value)
  end
  if op == "=" then return value == rule.value end
  return true
end

local function name(rule, values)
  if index(rule) == 0 and (values == nil or #values <= 1) then return rule.key end
  return string.format("%s[%d]", rule.key, index(rule))
end

function obj.check(rule)
  rule = norm(rule)
  local w = winner(rule.key, sources())
  if w == nil then
    log.err("sysctl %s is not set in the files read at boot", rule.key)
    return NOK
  end
  if #w.values <= index(rule) then
    log.err("index %d is out of range for key %s in %s", index(rule), rule.key, w.path)
    return NOK
  end
  local value = w.values[index(rule) + 1]
  local ok = on_target(value, rule)
  if ok == nil then
    log.err("sysctl %s: the target is an integer, the value %s in %s is not", name(rule, w.values), value, w.path)
    return NOK
  end
  if not ok then
    log.err("sysctl %s = %s in %s, target: %s %s", name(rule, w.values), value, w.path, rule.op or "=", fmtvalue(rule.value))
    return NOK
  end
  log.info("sysctl %s = %s in %s, on target", name(rule, w.values), value, w.path)
  local live = live_values(rule.key)
  if live ~= nil and live[index(rule) + 1] ~= value then
    log.err("sysctl %s on target in %s, but the kernel value is %s", name(rule, w.values), w.path, tostring(live[index(rule) + 1]))
    return NOK
  end
  return OK
end

function obj.fixable(rule)
  return NA
end

-- target returns the value a fix writes: the target, the nearest integer
-- on target for a strict bound.
local function target(rule)
  if type(rule.value) == "number" then return fmtvalue(ops.bound(rule.op or "=", rule.value)) end
  return rule.value
end

-- set returns the content with the key set: its first line changed, the
-- other lines of the key removed, or a line added from base, the fields of
-- the value elsewhere or live.
local function set(content, rule, base)
  local out, done = {}, false
  for _, line in ipairs(text.lines(content)) do
    local k, values = entry(line)
    if k == rule.key then
      if done then
        log.info("sysctl: remove redundant key %s", rule.key)
        line = nil
      elseif #values > index(rule) then
        values[index(rule) + 1] = target(rule)
        line = rule.key .. " = " .. table.concat(values, " ")
        done = true
      end
    end
    if line ~= nil then out[#out + 1] = line end
  end
  if not done then
    if base == nil then
      return nil, string.format("can't find the key %s in the files read at boot nor in the kernel parameters", rule.key)
    end
    if #base <= index(rule) then
      return nil, string.format("can't set the key %s: index %d out of range", rule.key, index(rule))
    end
    local values = {}
    for i, v in ipairs(base) do values[i] = v end
    values[index(rule) + 1] = target(rule)
    out[#out + 1] = rule.key .. " = " .. table.concat(values, " ")
  end
  return text.join(out)
end

-- The files a fix changed or whose values the kernel does not have yet,
-- reloaded once by finish.
local reloads = {}

function obj.fix(rule)
  rule = norm(rule)
  local w = winner(rule.key, sources())
  if w ~= nil and #w.values > index(rule) and on_target(w.values[index(rule) + 1], rule) then
    local live = live_values(rule.key)
    if live ~= nil and live[index(rule) + 1] ~= w.values[index(rule) + 1] then
      log.info("sysctl %s on target in %s, the kernel value is %s: reload it", name(rule, w.values), w.path, tostring(live[index(rule) + 1]))
      reloads[w.path] = true
    end
    return OK
  end
  local p = FILE
  if w ~= nil and in_etc(w.path) then p = w.path end
  local content = ""
  if fs.exists(p) then
    local err
    content, err = fs.read(p)
    if content == nil then
      log.err("can't read %s: %s", p, err)
      return NOK
    end
  end
  local base = w and w.values or live_values(rule.key)
  local new, err = set(content, rule, base)
  if new == nil then
    log.err(err)
    return NOK
  end
  if not fs.exists(dirname(p)) then fs.mkdir(dirname(p)) end
  local ok
  ok, err = backup.save(p)
  if not ok then
    log.err("can't save a copy of %s: %s", p, err)
    return NOK
  end
  fs.write(p, new)
  log.info("setting the key %s to %s in %s", rule.key, target(rule), p)
  reloads[p] = true
  local after = winner(rule.key, sources())
  if after == nil or after.path ~= p then
    log.err("sysctl %s set in %s, but %s, read after it at boot, sets it too", rule.key, p, after and after.path or "?")
    return NOK
  end
  return OK
end

-- finish reloads once each file a fix changed.
function obj.finish(action)
  if action ~= "fix" then return nil end
  local paths = {}
  for p in pairs(reloads) do paths[#paths + 1] = p end
  if #paths == 0 then return nil end
  table.sort(paths)
  local ret = OK
  for _, p in ipairs(paths) do
    local r = cmd.change({ "sysctl", "-e", "-p", p })
    if r.rc ~= 0 then
      log.err("can't reload %s: %s", p, text.trim(r.stderr .. r.stdout))
      ret = NOK
    else
      log.info("reload %s", p)
    end
  end
  return ret
end

-- The link of the Red Hat family making systemd-sysctl read /etc/sysctl.conf.
local LINK = "/etc/sysctl.d/99-sysctl.conf"
local TO_CONF = { type = "link", target = "../sysctl.conf" }

obj.tests = {
  {
    name = "historical form: a list of dict in one variable",
    files = {
      [LINK] = TO_CONF, [CONF] = "vm.swappiness = 10\nkernel.pid_max = 65536\n",
      ["/proc/sys/vm/swappiness"] = "10\n", ["/proc/sys/kernel/pid_max"] = "65536\n",
    },
    env = { OSVC_COMP_SYSCTL_1 = '[{"key": "vm.swappiness", "index": 0, "op": "=", "value": 10}, ' ..
      '{"key": "kernel.pid_max", "index": 0, "op": ">=", "value": 32768}]' },
    want = OK,
  },
  {
    name = "historical form: > is strict, on target",
    files = { [LINK] = TO_CONF, [CONF] = "kernel.pid_max = 65536\n" },
    rule = { key = "kernel.pid_max", index = 0, op = ">", value = 65535 }, want = OK,
  },
  {
    name = "historical form: > is strict, equal is off target",
    files = { [LINK] = TO_CONF, [CONF] = "kernel.pid_max = 65536\n" },
    rule = { key = "kernel.pid_max", index = 0, op = ">", value = 65536 }, want = NOK,
    want_out = "target: > 65536",
  },
  {
    name = "historical form: < is strict",
    files = { [LINK] = TO_CONF, [CONF] = "vm.swappiness = 10\n" },
    rules = {
      { key = "vm.swappiness", index = 0, op = "<", value = 11 },
      { key = "vm.swappiness", index = 0, op = "<", value = 10 },
    },
    want = NOK, want_out = "target: < 10",
  },
  {
    name = "historical form: fix of > sets the target plus one",
    action = "fix",
    files = { [LINK] = TO_CONF, [CONF] = "kernel.pid_max = 32768\n" },
    exec = { ["sysctl -e -p /etc/sysctl.conf"] = {} },
    rule = { key = "kernel.pid_max", index = 0, op = ">", value = 65536 },
    want = OK, want_files = { [CONF] = "kernel.pid_max = 65537\n" }, want_ran = { "sysctl -e -p /etc/sysctl.conf" },
  },
  {
    name = "historical form: fix of < sets the target minus one in a vector",
    action = "fix",
    files = { [LINK] = TO_CONF, [CONF] = "vm.lowmem_reserve_ratio = 256 512 32\n" },
    exec = { ["sysctl -e -p /etc/sysctl.conf"] = {} },
    rule = { key = "vm.lowmem_reserve_ratio", index = 1, op = "<", value = 300 },
    want = OK, want_files = { [CONF] = "vm.lowmem_reserve_ratio = 256 299 32\n" },
  },
  {
    name = "historical form: fix of > on target changes nothing",
    action = "fix",
    files = { [LINK] = TO_CONF, [CONF] = "kernel.pid_max = 65537\n" },
    rule = { key = "kernel.pid_max", index = 0, op = ">", value = 65536 },
    want = OK, want_files = { [CONF] = "kernel.pid_max = 65537\n" }, want_not_ran = "sysctl",
  },
  {
    name = "historical form: a negative value is a string, compared as an integer",
    files = { [LINK] = TO_CONF, [CONF] = "kernel.perf_event_paranoid = -1\n" },
    env = { OSVC_COMP_SYSCTL_1 = '[{"key": "kernel.perf_event_paranoid", "index": 0, "op": "<=", "value": "-1"}]' },
    want = OK,
  },
  {
    name = "historical form: a negative string value, off target",
    files = { [LINK] = TO_CONF, [CONF] = "kernel.perf_event_paranoid = 2\n" },
    rule = { key = "kernel.perf_event_paranoid", index = 0, op = "<", value = "-1" }, want = NOK,
  },
  {
    name = "historical form: fix of a negative string bound",
    action = "fix",
    files = { [LINK] = TO_CONF, [CONF] = "kernel.perf_event_paranoid = 2\n" },
    exec = { ["sysctl -e -p /etc/sysctl.conf"] = {} },
    rule = { key = "kernel.perf_event_paranoid", index = 0, op = "<", value = "-1" },
    want = OK, want_files = { [CONF] = "kernel.perf_event_paranoid = -2\n" },
  },
  {
    name = "historical form: a string = value",
    files = { [LINK] = TO_CONF, [CONF] = "kernel.perf_event_paranoid = -1\n" },
    rule = { key = "kernel.perf_event_paranoid", index = 0, op = "=", value = "-1" }, want = OK,
  },
  {
    name = "a comparison needs an integer",
    rule = { key = "kernel.core_pattern", index = 0, op = ">", value = "core" }, want = NOK,
    want_out = "value must be an integer for the > operator",
  },
  {
    name = "on target in the configuration and live",
    files = { [LINK] = TO_CONF, [CONF] = "# x\nvm.swappiness = 10\n", ["/proc/sys/vm/swappiness"] = "10\n" },
    rule = { key = "vm.swappiness", index = 0, op = "=", value = 10 }, want = OK,
  },
  {
    name = "not in the configuration",
    files = { [LINK] = TO_CONF, [CONF] = "", ["/proc/sys/vm/swappiness"] = "10\n" },
    rule = { key = "vm.swappiness", index = 0, op = "=", value = 10 }, want = NOK,
    want_out = "is not set in the files read at boot",
  },
  {
    name = "in the configuration, not live",
    files = { [LINK] = TO_CONF, [CONF] = "vm.swappiness = 10\n", ["/proc/sys/vm/swappiness"] = "60\n" },
    rule = { key = "vm.swappiness", index = 0, op = "=", value = 10 }, want = NOK,
    want_out = "the kernel value is 60",
  },
  {
    name = "a field of a vector, at least",
    files = {
      [LINK] = TO_CONF, [CONF] = "vm.lowmem_reserve_ratio = 256 512 32\n",
      ["/proc/sys/vm/lowmem_reserve_ratio"] = "256\t512\t32\n",
    },
    rule = { key = "vm.lowmem_reserve_ratio", index = 1, op = ">=", value = 300 }, want = OK,
  },
  {
    name = "at most, off target",
    files = { [LINK] = TO_CONF, [CONF] = "kernel.pid_max = 65536\n" },
    rule = { key = "kernel.pid_max", index = 0, op = "<=", value = 32768 }, want = NOK,
  },
  {
    name = "a string value",
    files = { [LINK] = TO_CONF, [CONF] = "kernel.core_pattern = core\n" },
    rule = { key = "kernel.core_pattern", index = 0, op = "=", value = "core" }, want = OK,
  },
  {
    name = "an invalid rule runs none",
    files = { [LINK] = TO_CONF, [CONF] = "vm.swappiness = 10\n" },
    rules = {
      { key = "vm.swappiness", index = 0, op = "=", value = 10 },
      { key = "-w vm.swappiness", index = 0, op = "=", value = 10 },
    },
    want = NOK, want_out = "invalid key",
  },
  {
    name = "a float value is refused",
    rule = { key = "vm.swappiness", index = 0, op = "=", value = 1.5 }, want = NOK,
  },
  {
    name = "fix changes the line, removes the redundant ones, reloads once",
    action = "fix",
    files = {
      [LINK] = TO_CONF, [CONF] = "# keep\nvm.swappiness = 60\nnet.core.somaxconn = 4096\nvm.swappiness = 30\n",
      ["/proc/sys/vm/swappiness"] = "60\n",
      ["/proc/sys/net/core/somaxconn"] = "4096\n",
    },
    exec = { ["sysctl -e -p /etc/sysctl.conf"] = { stdout = "vm.swappiness = 10\n" } },
    rules = {
      { key = "vm.swappiness", index = 0, op = "=", value = 10 },
      { key = "net.core.somaxconn", index = 0, op = ">=", value = 1024 },
    },
    want = OK,
    want_files = { [CONF] = "# keep\nvm.swappiness = 10\nnet.core.somaxconn = 4096\n" },
    want_ran = { "sysctl -e -p /etc/sysctl.conf" },
  },
  {
    name = "fix adds a key no file sets from its live value, in the file of the compliance",
    action = "fix",
    files = { [LINK] = TO_CONF, [CONF] = "# keep\n", ["/proc/sys/vm/lowmem_reserve_ratio"] = "256\t256\t32\n" },
    exec = { ["sysctl -e -p " .. FILE] = {} },
    rule = { key = "vm.lowmem_reserve_ratio", index = 1, op = "=", value = 512 },
    want = OK,
    want_files = { [CONF] = "# keep\n", [FILE] = "vm.lowmem_reserve_ratio = 256 512 32\n" },
  },
  {
    name = "fix of a key the kernel does not have",
    action = "fix",
    files = { [LINK] = TO_CONF, [CONF] = "# keep\n" },
    rule = { key = "foo.bar", index = 0, op = "=", value = 1 },
    want = NOK, want_files = { [CONF] = "# keep\n" }, want_not_ran = "sysctl",
  },
  {
    name = "no configuration: not set, the fix creates the file of the compliance and its directory",
    action = "fix",
    files = { ["/proc/sys/vm/swappiness"] = "60\n", ["/etc"] = { type = "dir" } },
    exec = { ["sysctl -e -p " .. FILE] = {} },
    rule = { key = "vm.swappiness", index = 0, op = "=", value = 10 },
    want = OK, want_files = { [FILE] = "vm.swappiness = 10\n" }, want_ran = { "sysctl -e -p " .. FILE },
  },
  {
    name = "no configuration: the check says the key is not set",
    files = { ["/proc/sys/vm/swappiness"] = "60\n" },
    rule = { key = "vm.swappiness", index = 0, op = "=", value = 10 },
    want = NOK, want_out = "is not set in the files read at boot",
  },
  {
    name = "fix on target reloads nothing",
    action = "fix",
    files = { [LINK] = TO_CONF, [CONF] = "vm.swappiness = 10\n" },
    rule = { key = "vm.swappiness", index = 0, op = "=", value = 10 },
    want = OK, want_not_ran = "sysctl",
  },
  {
    name = "/etc/sysctl.conf without a link of sysctl.d to it is not read at boot",
    files = { [CONF] = "vm.swappiness = 10\n", ["/proc/sys/vm/swappiness"] = "10\n" },
    rule = { key = "vm.swappiness", index = 0, op = "=", value = 10 },
    want = NOK, want_out = "is not set in the files read at boot",
  },
  {
    name = "fix of a key /etc/sysctl.conf alone sets: the file of the compliance, read at boot",
    action = "fix",
    files = { [CONF] = "vm.swappiness = 10\n", ["/etc/sysctl.d"] = { type = "dir" }, ["/proc/sys/vm/swappiness"] = "10\n" },
    exec = { ["sysctl -e -p " .. FILE] = {} },
    rule = { key = "vm.swappiness", index = 0, op = "=", value = 10 },
    want = OK, want_files = { [CONF] = "vm.swappiness = 10\n", [FILE] = "vm.swappiness = 10\n" },
  },
  {
    name = "the last file setting the key wins, in the order of the names",
    files = {
      ["/etc/sysctl.d/10-tune.conf"] = "vm.swappiness = 10\n",
      ["/usr/lib/sysctl.d/90-vendor.conf"] = "vm.swappiness = 60\n",
      ["/proc/sys/vm/swappiness"] = "60\n",
    },
    rule = { key = "vm.swappiness", index = 0, op = "=", value = 10 },
    want = NOK, want_out = "vm.swappiness = 60 in /usr/lib/sysctl.d/90-vendor.conf",
  },
  {
    name = "the last line of a file wins",
    files = { ["/etc/sysctl.d/10-tune.conf"] = "vm.swappiness = 60\nvm.swappiness = 10\n", ["/proc/sys/vm/swappiness"] = "10\n" },
    rule = { key = "vm.swappiness", index = 0, op = "=", value = 10 }, want = OK,
  },
  {
    name = "a file of /etc hides the file of the same name of /usr/lib",
    files = {
      ["/etc/sysctl.d/50-vendor.conf"] = "vm.swappiness = 10\n",
      ["/usr/lib/sysctl.d/50-vendor.conf"] = "vm.swappiness = 60\n",
      ["/proc/sys/vm/swappiness"] = "10\n",
    },
    rule = { key = "vm.swappiness", index = 0, op = "=", value = 10 }, want = OK,
  },
  {
    name = "a link of /etc to /dev/null masks the file of the same name",
    files = {
      ["/dev/null"] = { type = "dir" },
      ["/etc/sysctl.d/50-vendor.conf"] = { type = "link", target = "/dev/null" },
      ["/etc/sysctl.d/10-tune.conf"] = "vm.swappiness = 10\n",
      ["/usr/lib/sysctl.d/50-vendor.conf"] = "vm.swappiness = 60\n",
      ["/proc/sys/vm/swappiness"] = "10\n",
    },
    rule = { key = "vm.swappiness", index = 0, op = "=", value = 10 }, want = OK,
  },
  {
    name = "a key of the slash notation, ignoring its failure",
    files = { ["/etc/sysctl.d/10-tune.conf"] = "-vm/swappiness=10\n", ["/proc/sys/vm/swappiness"] = "10\n" },
    rule = { key = "vm.swappiness", index = 0, op = "=", value = 10 }, want = OK,
  },
  {
    name = "fix of a key a vendor file sets: added to the file of the compliance, the vendor file untouched",
    action = "fix",
    files = {
      ["/usr/lib/sysctl.d/50-vendor.conf"] = "vm.swappiness = 60\n",
      ["/etc/sysctl.d"] = { type = "dir" },
      ["/proc/sys/vm/swappiness"] = "60\n",
    },
    exec = { ["sysctl -e -p " .. FILE] = {} },
    rule = { key = "vm.swappiness", index = 0, op = "=", value = 10 },
    want = OK,
    want_files = { ["/usr/lib/sysctl.d/50-vendor.conf"] = "vm.swappiness = 60\n", [FILE] = "vm.swappiness = 10\n" },
    want_ran = { "sysctl -e -p " .. FILE },
  },
  {
    name = "fix changes the key in the file of /etc setting it last",
    action = "fix",
    files = {
      ["/etc/sysctl.d/60-tune.conf"] = "# keep\nvm.swappiness = 60\n",
      ["/proc/sys/vm/swappiness"] = "60\n",
    },
    exec = { ["sysctl -e -p /etc/sysctl.d/60-tune.conf"] = {} },
    rule = { key = "vm.swappiness", index = 0, op = "=", value = 10 },
    want = OK, want_files = { ["/etc/sysctl.d/60-tune.conf"] = "# keep\nvm.swappiness = 10\n" },
    want_ran = { "sysctl -e -p /etc/sysctl.d/60-tune.conf" },
  },
  {
    name = "fix: a vendor file read after the file of the compliance sets the key too",
    action = "fix",
    files = {
      ["/usr/lib/sysctl.d/99-zz-vendor.conf"] = "vm.swappiness = 60\n",
      ["/etc/sysctl.d"] = { type = "dir" },
      ["/proc/sys/vm/swappiness"] = "60\n",
    },
    exec = { ["sysctl -e -p " .. FILE] = {} },
    rule = { key = "vm.swappiness", index = 0, op = "=", value = 10 },
    want = NOK, want_out = "99-zz-vendor.conf, read after it at boot, sets it too",
  },
  {
    name = "fix on target in a file but not live reloads that file",
    action = "fix",
    files = { ["/etc/sysctl.d/60-tune.conf"] = "vm.swappiness = 10\n", ["/proc/sys/vm/swappiness"] = "60\n" },
    exec = { ["sysctl -e -p /etc/sysctl.d/60-tune.conf"] = {} },
    rule = { key = "vm.swappiness", index = 0, op = "=", value = 10 },
    want = OK, want_files = { ["/etc/sysctl.d/60-tune.conf"] = "vm.swappiness = 10\n" },
    want_ran = { "sysctl -e -p /etc/sysctl.d/60-tune.conf" },
  },
  {
    name = "fix of a vector adds the key from the fields of the vendor file",
    action = "fix",
    files = {
      ["/usr/lib/sysctl.d/50-vendor.conf"] = "vm.lowmem_reserve_ratio = 256 256 32\n",
      ["/etc/sysctl.d"] = { type = "dir" },
      ["/proc/sys/vm/lowmem_reserve_ratio"] = "256\t256\t32\n",
    },
    exec = { ["sysctl -e -p " .. FILE] = {} },
    rule = { key = "vm.lowmem_reserve_ratio", index = 1, op = "=", value = 512 },
    want = OK, want_files = { [FILE] = "vm.lowmem_reserve_ratio = 256 512 32\n" },
  },
}

return obj
