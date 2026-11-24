-- sysctl: a Linux kernel parameter, in /etc/sysctl.conf and live.
local text = require("text")
local ops = require("ops")

local CONF = "/etc/sysctl.conf"

local obj = {
  class = "sysctl",
  prefix = "OSVC_COMP_SYSCTL_",
  description = [[
* Verify a linux kernel parameter value is on target
* Live parameter value (/proc/sys)
* Persistent parameter value (/etc/sysctl.conf)
* The > and < operators are strict: a fix sets the target plus or minus one
* A value of digits given as a string, as "-1", is an integer
]],
  example = { key = "vm.lowmem_reserve_ratio", index = 1, op = "=", value = 256 },
  form = {
    desc = "A rule to set a list of Linux kernel parameters to be set in /etc/sysctl.conf. Current values can be checked as strictly equal, superior (or equal), inferior (or equal) to their target value. Each field in a vectored value can be tuned independently using the index key.",
    inputs = {
      { id = "key", label = "Key", type = "string", mandatory = true,
        help = "The /etc/sysctl.conf parameter to check." },
      { id = "index", label = "Index", type = "integer", mandatory = true, default = 0,
        help = "The index of the field to check in a vectored value, 0 for a single value." },
      { id = "op", label = "Comparison operator", type = "string", mandatory = true, default = "=",
        candidates = { "=", ">=", "<=", ">", "<" },
        help = "The comparison operator to use to check the parameter current value. A fix of > or < sets the target plus or minus one." },
      { id = "value", label = "Value", type = "string or integer", mandatory = true,
        help = "The /etc/sysctl.conf parameter target value." },
    },
  },
}

local reload = false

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

-- read_conf returns the content of the configuration, empty when the
-- system has none, as the distributions keeping their settings in
-- /etc/sysctl.d alone: a fix creates it.
local function read_conf()
  if not fs.exists(CONF) then return "" end
  return fs.read(CONF)
end

local function fmtvalue(v)
  if type(v) == "number" then return string.format("%d", v) end
  return v
end

-- conf_values returns the fields of the value of the key in the
-- configuration, the first line setting it, nil when no line does.
local function conf_values(content, key)
  for _, line in ipairs(text.lines(content)) do
    if line:sub(1, 1) ~= "#" then
      local parts = text.split(line, "=")
      if #parts == 2 and text.trim(parts[1]) == key then
        return text.split(parts[2])
      end
    end
  end
  return nil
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
  local content, err = read_conf()
  if content == nil then
    log.err("can't read %s: %s", CONF, err)
    return NOK
  end
  local values = conf_values(content, rule.key)
  if values == nil then
    log.err("sysctl %s is not set in %s", rule.key, CONF)
    return NOK
  end
  if #values <= index(rule) then
    log.err("index %d is out of range for key %s", index(rule), rule.key)
    return NOK
  end
  local value = values[index(rule) + 1]
  local ok = on_target(value, rule)
  if ok == nil then
    log.err("sysctl %s: the target is an integer, the value %s is not", name(rule, values), value)
    return NOK
  end
  if not ok then
    log.err("sysctl %s = %s, target: %s %s", name(rule, values), value, rule.op or "=", fmtvalue(rule.value))
    return NOK
  end
  log.info("sysctl %s = %s, on target", name(rule, values), value)
  local live = live_values(rule.key)
  if live ~= nil and live[index(rule) + 1] ~= value then
    log.err("sysctl %s on target in %s, but the kernel value is %s", name(rule, values), CONF, tostring(live[index(rule) + 1]))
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
-- other lines of the key removed, or a line added from the live value.
local function set(content, rule)
  local out, done = {}, false
  for _, line in ipairs(text.lines(content)) do
    local parts = text.split(line, "=")
    if line:sub(1, 1) ~= "#" and #parts == 2 and text.trim(parts[1]) == rule.key then
      local values = text.split(parts[2])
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
    local live = live_values(rule.key)
    if live == nil then
      return nil, string.format("can't find the key %s in %s nor in the kernel parameters", rule.key, CONF)
    end
    if #live <= index(rule) then
      return nil, string.format("can't set the key %s: index %d out of range", rule.key, index(rule))
    end
    live[index(rule) + 1] = target(rule)
    out[#out + 1] = rule.key .. " = " .. table.concat(live, " ")
  end
  return text.join(out)
end

function obj.fix(rule)
  rule = norm(rule)
  local content, err = read_conf()
  if content == nil then
    log.err("can't read %s: %s", CONF, err)
    return NOK
  end
  local values = conf_values(content, rule.key)
  if values ~= nil and #values > index(rule) and on_target(values[index(rule) + 1], rule) then
    return OK
  end
  local new
  new, err = set(content, rule)
  if new == nil then
    log.err(err)
    return NOK
  end
  fs.write(CONF, new)
  log.info("setting the key %s to %s in %s", rule.key, target(rule), CONF)
  reload = true
  return OK
end

-- finish reloads the configuration once, after a fix changed it.
function obj.finish(action)
  if action ~= "fix" or not reload then return nil end
  local r = cmd.change({ "sysctl", "-e", "-p" })
  if r.rc ~= 0 then
    log.err("can't reload sysctl: %s", text.trim(r.stderr .. r.stdout))
    return NOK
  end
  log.info("reload sysctl")
  return OK
end

obj.tests = {
  {
    name = "historical form: a list of dict in one variable",
    files = {
      [CONF] = "vm.swappiness = 10\nkernel.pid_max = 65536\n",
      ["/proc/sys/vm/swappiness"] = "10\n", ["/proc/sys/kernel/pid_max"] = "65536\n",
    },
    env = { OSVC_COMP_SYSCTL_1 = '[{"key": "vm.swappiness", "index": 0, "op": "=", "value": 10}, ' ..
      '{"key": "kernel.pid_max", "index": 0, "op": ">=", "value": 32768}]' },
    want = OK,
  },
  {
    name = "historical form: > is strict, on target",
    files = { [CONF] = "kernel.pid_max = 65536\n" },
    rule = { key = "kernel.pid_max", index = 0, op = ">", value = 65535 }, want = OK,
  },
  {
    name = "historical form: > is strict, equal is off target",
    files = { [CONF] = "kernel.pid_max = 65536\n" },
    rule = { key = "kernel.pid_max", index = 0, op = ">", value = 65536 }, want = NOK,
    want_out = "target: > 65536",
  },
  {
    name = "historical form: < is strict",
    files = { [CONF] = "vm.swappiness = 10\n" },
    rules = {
      { key = "vm.swappiness", index = 0, op = "<", value = 11 },
      { key = "vm.swappiness", index = 0, op = "<", value = 10 },
    },
    want = NOK, want_out = "target: < 10",
  },
  {
    name = "historical form: fix of > sets the target plus one",
    action = "fix",
    files = { [CONF] = "kernel.pid_max = 32768\n" },
    exec = { ["sysctl -e -p"] = {} },
    rule = { key = "kernel.pid_max", index = 0, op = ">", value = 65536 },
    want = OK, want_files = { [CONF] = "kernel.pid_max = 65537\n" }, want_ran = { "sysctl -e -p" },
  },
  {
    name = "historical form: fix of < sets the target minus one in a vector",
    action = "fix",
    files = { [CONF] = "vm.lowmem_reserve_ratio = 256 512 32\n" },
    exec = { ["sysctl -e -p"] = {} },
    rule = { key = "vm.lowmem_reserve_ratio", index = 1, op = "<", value = 300 },
    want = OK, want_files = { [CONF] = "vm.lowmem_reserve_ratio = 256 299 32\n" },
  },
  {
    name = "historical form: fix of > on target changes nothing",
    action = "fix",
    files = { [CONF] = "kernel.pid_max = 65537\n" },
    rule = { key = "kernel.pid_max", index = 0, op = ">", value = 65536 },
    want = OK, want_files = { [CONF] = "kernel.pid_max = 65537\n" }, want_not_ran = "sysctl",
  },
  {
    name = "historical form: a negative value is a string, compared as an integer",
    files = { [CONF] = "kernel.perf_event_paranoid = -1\n" },
    env = { OSVC_COMP_SYSCTL_1 = '[{"key": "kernel.perf_event_paranoid", "index": 0, "op": "<=", "value": "-1"}]' },
    want = OK,
  },
  {
    name = "historical form: a negative string value, off target",
    files = { [CONF] = "kernel.perf_event_paranoid = 2\n" },
    rule = { key = "kernel.perf_event_paranoid", index = 0, op = "<", value = "-1" }, want = NOK,
  },
  {
    name = "historical form: fix of a negative string bound",
    action = "fix",
    files = { [CONF] = "kernel.perf_event_paranoid = 2\n" },
    exec = { ["sysctl -e -p"] = {} },
    rule = { key = "kernel.perf_event_paranoid", index = 0, op = "<", value = "-1" },
    want = OK, want_files = { [CONF] = "kernel.perf_event_paranoid = -2\n" },
  },
  {
    name = "historical form: a string = value",
    files = { [CONF] = "kernel.perf_event_paranoid = -1\n" },
    rule = { key = "kernel.perf_event_paranoid", index = 0, op = "=", value = "-1" }, want = OK,
  },
  {
    name = "a comparison needs an integer",
    rule = { key = "kernel.core_pattern", index = 0, op = ">", value = "core" }, want = NOK,
    want_out = "value must be an integer for the > operator",
  },
  {
    name = "on target in the configuration and live",
    files = { [CONF] = "# x\nvm.swappiness = 10\n", ["/proc/sys/vm/swappiness"] = "10\n" },
    rule = { key = "vm.swappiness", index = 0, op = "=", value = 10 }, want = OK,
  },
  {
    name = "not in the configuration",
    files = { [CONF] = "", ["/proc/sys/vm/swappiness"] = "10\n" },
    rule = { key = "vm.swappiness", index = 0, op = "=", value = 10 }, want = NOK,
    want_out = "is not set in /etc/sysctl.conf",
  },
  {
    name = "in the configuration, not live",
    files = { [CONF] = "vm.swappiness = 10\n", ["/proc/sys/vm/swappiness"] = "60\n" },
    rule = { key = "vm.swappiness", index = 0, op = "=", value = 10 }, want = NOK,
    want_out = "the kernel value is 60",
  },
  {
    name = "a field of a vector, at least",
    files = {
      [CONF] = "vm.lowmem_reserve_ratio = 256 512 32\n",
      ["/proc/sys/vm/lowmem_reserve_ratio"] = "256\t512\t32\n",
    },
    rule = { key = "vm.lowmem_reserve_ratio", index = 1, op = ">=", value = 300 }, want = OK,
  },
  {
    name = "at most, off target",
    files = { [CONF] = "kernel.pid_max = 65536\n" },
    rule = { key = "kernel.pid_max", index = 0, op = "<=", value = 32768 }, want = NOK,
  },
  {
    name = "a string value",
    files = { [CONF] = "kernel.core_pattern = core\n" },
    rule = { key = "kernel.core_pattern", index = 0, op = "=", value = "core" }, want = OK,
  },
  {
    name = "an invalid rule runs none",
    files = { [CONF] = "vm.swappiness = 10\n" },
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
      [CONF] = "# keep\nvm.swappiness = 60\nnet.core.somaxconn = 4096\nvm.swappiness = 30\n",
      ["/proc/sys/vm/swappiness"] = "60\n",
      ["/proc/sys/net/core/somaxconn"] = "4096\n",
    },
    exec = { ["sysctl -e -p"] = { stdout = "vm.swappiness = 10\n" } },
    rules = {
      { key = "vm.swappiness", index = 0, op = "=", value = 10 },
      { key = "net.core.somaxconn", index = 0, op = ">=", value = 1024 },
    },
    want = OK,
    want_files = { [CONF] = "# keep\nvm.swappiness = 10\nnet.core.somaxconn = 4096\n" },
    want_ran = { "sysctl -e -p" },
  },
  {
    name = "fix adds the key from its live value",
    action = "fix",
    files = { [CONF] = "# keep\n", ["/proc/sys/vm/lowmem_reserve_ratio"] = "256\t256\t32\n" },
    exec = { ["sysctl -e -p"] = {} },
    rule = { key = "vm.lowmem_reserve_ratio", index = 1, op = "=", value = 512 },
    want = OK,
    want_files = { [CONF] = "# keep\nvm.lowmem_reserve_ratio = 256 512 32\n" },
  },
  {
    name = "fix of a key the kernel does not have",
    action = "fix",
    files = { [CONF] = "# keep\n" },
    rule = { key = "foo.bar", index = 0, op = "=", value = 1 },
    want = NOK, want_files = { [CONF] = "# keep\n" }, want_not_ran = "sysctl",
  },
  {
    name = "no configuration: not set, the fix creates it",
    action = "fix",
    files = { ["/proc/sys/vm/swappiness"] = "60\n", ["/etc"] = { type = "dir" } },
    exec = { ["sysctl -e -p"] = {} },
    rule = { key = "vm.swappiness", index = 0, op = "=", value = 10 },
    want = OK, want_files = { [CONF] = "vm.swappiness = 10\n" }, want_ran = { "sysctl -e -p" },
  },
  {
    name = "no configuration: the check says the key is not set",
    files = { ["/proc/sys/vm/swappiness"] = "60\n" },
    rule = { key = "vm.swappiness", index = 0, op = "=", value = 10 },
    want = NOK, want_out = "is not set in /etc/sysctl.conf",
  },
  {
    name = "fix on target reloads nothing",
    action = "fix",
    files = { [CONF] = "vm.swappiness = 10\n" },
    rule = { key = "vm.swappiness", index = 0, op = "=", value = 10 },
    want = OK, want_not_ran = "sysctl",
  },
}

return obj
