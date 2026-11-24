-- seboolean: a SELinux boolean: its running value, and its persistent value
-- when asked.
local text = require("text")
local args = require("args")

local ENFORCE = "/sys/fs/selinux/enforce"

local obj = {
  class = "seboolean",
  prefix = "OSVC_COMP_SEBOOLEAN_",
  description = [[
* Verify a SELinux boolean is on or off
* The running value (getsebool)
* The persistent value too with persistent (semanage boolean, policycoreutils-python-utils)
* On a host where SELinux is disabled, NOK, or NA with ignore_selinux_state
]],
  example = { name = "httpd_can_network_connect", state = true, persistent = true },
  form = {
    desc = "A rule setting a SELinux boolean.",
    inputs = {
      { id = "name", label = "Name", type = "string", mandatory = true,
        help = "The name of the SELinux boolean." },
      { id = "state", label = "State", type = "boolean", mandatory = true, default = true,
        help = "The value of the boolean: true for on, false for off." },
      { id = "persistent", label = "Persistent", type = "boolean", default = false,
        help = "Whether the value persists across reboots, set by setsebool -P." },
      { id = "ignore_selinux_state", label = "Ignore SELinux state", type = "boolean", default = false,
        help = "On a host where SELinux is disabled, the rule is not applicable (NA) instead of NOK." },
    },
  },
}

function obj.validate(rule)
  if type(rule) ~= "table" then return "a rule is a dict" end
  local err = args.check_keys(rule, { name = true, state = true, persistent = true, ignore_selinux_state = true })
  if err then return err end
  if not args.is_word(rule.name, "%w_") then return "invalid boolean name " .. tostring(rule.name) end
  if rule.state == nil then return "state is mandatory" end
  return args.check_bools(rule, { "state", "persistent", "ignore_selinux_state" })
end

local function onoff(b) return b and "on" or "off" end

-- persistent, the values of the booleans the policy boots with, by name;
-- loaded once a run.
local persistent, persistent_err

local function load_persistent()
  if persistent ~= nil or persistent_err ~= nil then return persistent, persistent_err end
  local r = cmd.read({ "semanage", "boolean", "-l", "-n" })
  if r.rc ~= 0 then
    if r.rc == 127 then
      persistent_err = "semanage is not installed (policycoreutils-python-utils)"
    else
      persistent_err = "semanage boolean -l: " .. text.trim(r.stderr .. r.stdout)
    end
    return nil, persistent_err
  end
  persistent = {}
  for _, line in ipairs(text.lines(r.stdout)) do
    -- httpd_can_network_connect (off  ,  off)  Allow httpd to ...
    local name, _, default = line:match("^(%S+)%s+%(%s*(%a+)%s*,%s*(%a+)%s*%)")
    if name then persistent[name] = default end
  end
  return persistent
end

-- current returns the running value, "on" or "off", or nil and why.
local function current(name)
  local r = cmd.read({ "getsebool", name })
  if r.rc ~= 0 then
    if r.rc == 127 then return nil, "getsebool is not installed" end
    return nil, text.trim(r.stderr .. r.stdout)
  end
  local v = r.stdout:match("%-%->%s*(%a+)")
  if v == nil then return nil, "unexpected getsebool output: " .. text.trim(r.stdout) end
  return v
end

-- state returns the target value, the running and persistent values
-- (nil unless asked), and the exit code when they can't be read.
local function state(rule)
  local want = onoff(args.bool(rule.state))
  if not fs.exists(ENFORCE) then
    if args.bool(rule.ignore_selinux_state) then
      log.info("SELinux is disabled, the boolean %s is not applicable", rule.name)
      return nil, nil, nil, NA
    end
    log.err("SELinux is disabled: can't set the boolean %s", rule.name)
    return nil, nil, nil, NOK
  end
  local cur, err = current(rule.name)
  if cur == nil then
    log.err("SELinux boolean %s: %s", rule.name, err)
    return nil, nil, nil, NOK
  end
  local pers
  if args.bool(rule.persistent) then
    local values
    values, err = load_persistent()
    if values == nil then
      log.err("SELinux boolean %s: %s", rule.name, err)
      return nil, nil, nil, NOK
    end
    pers = values[rule.name]
    if pers == nil then
      log.err("SELinux boolean %s: not in the persistent booleans", rule.name)
      return nil, nil, nil, NOK
    end
  end
  return want, cur, pers
end

function obj.check(rule)
  local want, cur, pers, ret = state(rule)
  if ret ~= nil then return ret end
  ret = OK
  if cur ~= want then
    log.err("SELinux boolean %s is %s, target: %s", rule.name, cur, want)
    ret = NOK
  else
    log.info("SELinux boolean %s is %s, on target", rule.name, cur)
  end
  if pers ~= nil then
    if pers ~= want then
      log.err("SELinux boolean %s is %s after a reboot, target: %s", rule.name, pers, want)
      ret = NOK
    else
      log.info("SELinux boolean %s is %s after a reboot, on target", rule.name, pers)
    end
  end
  return ret
end

function obj.fix(rule)
  local want, cur, pers, ret = state(rule)
  if ret ~= nil then return ret end
  local argv
  if pers ~= nil and (pers ~= want or cur ~= want) then
    argv = { "setsebool", "-P", rule.name, want }
  elseif cur ~= want then
    argv = { "setsebool", rule.name, want }
  else
    return OK
  end
  local r = cmd.change(argv)
  if r.rc ~= 0 then
    log.err("can't set the SELinux boolean %s %s: %s", rule.name, want, text.trim(r.stderr .. r.stdout))
    return NOK
  end
  if pers ~= nil then persistent[rule.name] = want end
  log.info("set the SELinux boolean %s %s%s", rule.name, want, pers ~= nil and ", persistent" or "")
  return OK
end

local SEMANAGE = "semanage boolean -l -n"
local LIST = [[
httpd_can_network_connect      (off  ,  off)  Allow httpd to can network connect
httpd_use_nfs                  (on   ,   on)  Allow httpd to use nfs
virt_use_nfs                   (on   ,  off)  Allow virt to use nfs
]]

obj.tests = {
  {
    name = "off, on target",
    files = { [ENFORCE] = "1" },
    exec = { ["getsebool httpd_can_network_connect"] = { stdout = "httpd_can_network_connect --> off\n" } },
    rule = { name = "httpd_can_network_connect", state = false }, want = OK,
    want_not_ran = "semanage",
  },
  {
    name = "off, target on",
    files = { [ENFORCE] = "1" },
    exec = { ["getsebool httpd_can_network_connect"] = { stdout = "httpd_can_network_connect --> off\n" } },
    rule = { name = "httpd_can_network_connect", state = "yes" }, want = NOK,
    want_out = "SELinux boolean httpd_can_network_connect is off, target: on",
  },
  {
    name = "on, but off after a reboot",
    files = { [ENFORCE] = "0" },
    exec = {
      ["getsebool virt_use_nfs"] = { stdout = "virt_use_nfs --> on\n" },
      [SEMANAGE] = { stdout = LIST },
    },
    rule = { name = "virt_use_nfs", state = true, persistent = true }, want = NOK,
    want_out = "is off after a reboot, target: on",
  },
  {
    name = "persistent, on target",
    files = { [ENFORCE] = "1" },
    exec = {
      ["getsebool httpd_use_nfs"] = { stdout = "httpd_use_nfs --> on\n" },
      [SEMANAGE] = { stdout = LIST },
    },
    rule = { name = "httpd_use_nfs", state = "on", persistent = "yes" }, want = OK,
  },
  {
    name = "persistent, semanage not installed",
    files = { [ENFORCE] = "1" },
    exec = { ["getsebool httpd_use_nfs"] = { stdout = "httpd_use_nfs --> on\n" } },
    rule = { name = "httpd_use_nfs", state = true, persistent = true }, want = NOK,
    want_out = "semanage is not installed",
  },
  {
    name = "an unknown boolean",
    files = { [ENFORCE] = "1" },
    exec = { ["getsebool foo"] = { rc = 1, stderr = "Error getting active value for foo\n" } },
    rule = { name = "foo", state = true }, want = NOK, want_out = "Error getting active value for foo",
  },
  {
    name = "SELinux disabled",
    rule = { name = "httpd_use_nfs", state = true }, want = NOK, want_out = "SELinux is disabled",
  },
  {
    name = "SELinux disabled, ignored",
    rule = { name = "httpd_use_nfs", state = true, ignore_selinux_state = true }, want = NA,
    want_not_ran = "getsebool",
  },
  {
    name = "an invalid name",
    rule = { name = "-P", state = true }, want = NOK, want_out = "invalid boolean name",
  },
  {
    name = "an invalid state",
    rule = { name = "httpd_use_nfs", state = "maybe" }, want = NOK, want_out = "state must be a boolean",
  },
  {
    name = "fix the running value",
    action = "fix",
    files = { [ENFORCE] = "1" },
    exec = {
      ["getsebool httpd_can_network_connect"] = { stdout = "httpd_can_network_connect --> off\n" },
      ["setsebool httpd_can_network_connect on"] = {},
    },
    rule = { name = "httpd_can_network_connect", state = true }, want = OK,
    want_ran = { "setsebool httpd_can_network_connect on" }, want_not_ran = "semanage",
  },
  {
    name = "fix the persistent value, the running one on target",
    action = "fix",
    files = { [ENFORCE] = "1" },
    exec = {
      ["getsebool virt_use_nfs"] = { stdout = "virt_use_nfs --> on\n" },
      [SEMANAGE] = { stdout = LIST },
      ["setsebool -P virt_use_nfs on"] = {},
    },
    rule = { name = "virt_use_nfs", state = true, persistent = true }, want = OK,
    want_ran = { "setsebool -P virt_use_nfs on" },
  },
  {
    name = "fix on target changes nothing",
    action = "fix",
    files = { [ENFORCE] = "1" },
    exec = {
      ["getsebool httpd_use_nfs"] = { stdout = "httpd_use_nfs --> on\n" },
      [SEMANAGE] = { stdout = LIST },
    },
    rule = { name = "httpd_use_nfs", state = true, persistent = true }, want = OK,
    want_not_ran = "setsebool",
  },
  {
    name = "fix: setsebool fails",
    action = "fix",
    files = { [ENFORCE] = "1" },
    exec = {
      ["getsebool httpd_use_nfs"] = { stdout = "httpd_use_nfs --> on\n" },
      ["setsebool httpd_use_nfs off"] = { rc = 1, stderr = "Could not change active booleans\n" },
    },
    rule = { name = "httpd_use_nfs", state = false }, want = NOK,
    want_out = "Could not change active booleans",
  },
}

return obj
