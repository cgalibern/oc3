-- selinux: the SELinux mode and policy: in the configuration, and the
-- running mode.
local text = require("text")
local args = require("args")

local CONF = "/etc/selinux/config"
local ENFORCE = "/sys/fs/selinux/enforce"
local AUTORELABEL = "/.autorelabel"
local STATES = { enforcing = true, permissive = true, disabled = true }

local obj = {
  class = "selinux",
  prefix = "OSVC_COMP_SELINUX_",
  description = [[
* Verify the SELinux mode, and its policy
* The mode and the policy of the configuration (/etc/selinux/config)
* The running mode, switched between enforcing and permissive by the fix
* Enabling or disabling SELinux needs a reboot: the check stays NOK until then, the fix asks a relabel of the files on enabling
]],
  example = { state = "enforcing", policy = "targeted" },
  form = {
    desc = "A rule setting the SELinux mode and policy.",
    inputs = {
      { id = "state", label = "State", type = "string", mandatory = true, default = "enforcing",
        candidates = { "enforcing", "permissive", "disabled" },
        help = "The SELinux mode." },
      { id = "policy", label = "Policy", type = "string",
        help = "The SELinux policy, as targeted or mls. Not checked when empty." },
      { id = "configfile", label = "Configuration file", type = "string", default = CONF,
        help = "The path of the SELinux configuration file." },
    },
  },
}

function obj.validate(rule)
  if type(rule) ~= "table" then return "a rule is a dict" end
  local err = args.check_keys(rule, { state = true, policy = true, configfile = true, conf = true, file = true },
    { update_kernel_param = "the kernel command line is not changed" })
  if err then return err end
  if not STATES[rule.state] then return "state must be enforcing, permissive or disabled" end
  if rule.policy ~= nil and not args.is_word(rule.policy, "%w_.-") then
    return "invalid policy " .. tostring(rule.policy)
  end
  local conf = rule.configfile or rule.conf or rule.file
  if conf ~= nil and (type(conf) ~= "string" or conf:sub(1, 1) ~= "/" or conf:find("[%c]")) then
    return "configfile must be an absolute path"
  end
end

local function conf_path(rule) return rule.configfile or rule.conf or rule.file or CONF end

-- conf_value returns the value of the key in the configuration, nil when no
-- line sets it.
local function conf_value(content, key)
  for _, line in ipairs(text.lines(content)) do
    local k, v = line:match("^%s*([%w_]+)%s*=%s*(.-)%s*$")
    if k == key then return (v:gsub("^[\"'](.*)[\"']$", "%1")) end
  end
end

-- running returns the running mode: disabled without the selinuxfs.
local function running()
  local s = fs.read(ENFORCE)
  if s == nil then return "disabled" end
  if text.trim(s) == "1" then return "enforcing" end
  return "permissive"
end

function obj.check(rule)
  local path = conf_path(rule)
  local run = running()
  local content = fs.read(path)
  if content == nil then
    if rule.state == "disabled" and run == "disabled" then
      log.info("SELinux is not installed, disabled, on target")
      return OK
    end
    log.err("SELinux is not installed: no %s", path)
    return NOK
  end
  local ret = OK
  local mode = conf_value(content, "SELINUX")
  if mode ~= rule.state then
    log.err("SELinux mode %s in %s, target: %s", tostring(mode), path, rule.state)
    ret = NOK
  else
    log.info("SELinux mode %s in %s, on target", mode, path)
  end
  if rule.policy ~= nil then
    local policy = conf_value(content, "SELINUXTYPE")
    if policy ~= rule.policy then
      log.err("SELinux policy %s in %s, target: %s", tostring(policy), path, rule.policy)
      ret = NOK
    else
      log.info("SELinux policy %s in %s, on target", policy, path)
    end
  end
  if run == rule.state then
    log.info("SELinux running mode %s, on target", run)
  elseif run == "disabled" or rule.state == "disabled" then
    log.err("SELinux running mode %s, target: %s, after a reboot", run, rule.state)
    ret = NOK
  else
    log.err("SELinux running mode %s, target: %s", run, rule.state)
    ret = NOK
  end
  return ret
end

-- set returns the content with the key set on its lines, or a line added.
local function set(content, key, value)
  local out, done = {}, false
  for _, line in ipairs(text.lines(content)) do
    if line:match("^%s*([%w_]+)%s*=") == key then
      line = key .. "=" .. value
      done = true
    end
    out[#out + 1] = line
  end
  if not done then out[#out + 1] = key .. "=" .. value end
  return text.join(out)
end

local function setenforce(mode)
  local r = cmd.change({ "setenforce", mode == "enforcing" and "1" or "0" })
  if r.rc ~= 0 then
    log.err("can't set the SELinux running mode %s: %s", mode, text.trim(r.stderr .. r.stdout))
    return false
  end
  log.info("set the SELinux running mode %s", mode)
  return true
end

function obj.fix(rule)
  local path = conf_path(rule)
  local run = running()
  local content = fs.read(path)
  if content == nil then
    if rule.state == "disabled" and run == "disabled" then return OK end
    log.err("SELinux is not installed: no %s", path)
    return NOK
  end
  local new = content
  if conf_value(new, "SELINUX") ~= rule.state then
    new = set(new, "SELINUX", rule.state)
    log.info("set the SELinux mode %s in %s", rule.state, path)
  end
  if rule.policy ~= nil and conf_value(new, "SELINUXTYPE") ~= rule.policy then
    new = set(new, "SELINUXTYPE", rule.policy)
    log.info("set the SELinux policy %s in %s", rule.policy, path)
    if run ~= "disabled" then log.info("the policy %s applies after a reboot", rule.policy) end
  end
  if new ~= content then fs.write(path, new) end
  if run == rule.state then return OK end
  if run == "disabled" then
    -- the files created while SELinux was disabled have no label
    if not fs.exists(AUTORELABEL) then
      fs.write(AUTORELABEL, "")
      log.info("create %s: the files are relabeled at the next boot", AUTORELABEL)
    end
    log.info("SELinux is disabled: %s after a reboot", rule.state)
    return OK
  end
  if rule.state == "disabled" then
    if run == "enforcing" and not setenforce("permissive") then return NOK end
    log.info("SELinux is disabled after a reboot")
    return OK
  end
  if not setenforce(rule.state) then return NOK end
  return OK
end

local CONFIG = "# This file controls the state of SELinux on the system.\nSELINUX=enforcing\nSELINUXTYPE=targeted\n"

obj.tests = {
  {
    name = "enforcing, on target",
    files = { [CONF] = CONFIG, [ENFORCE] = "1" },
    rule = { state = "enforcing", policy = "targeted" }, want = OK,
  },
  {
    name = "the configuration is on target, the running mode is not",
    files = { [CONF] = CONFIG, [ENFORCE] = "0" },
    rule = { state = "enforcing" }, want = NOK,
    want_out = "SELinux running mode permissive, target: enforcing",
  },
  {
    name = "another policy",
    files = { [CONF] = CONFIG, [ENFORCE] = "1" },
    rule = { state = "enforcing", policy = "mls" }, want = NOK,
    want_out = "SELinux policy targeted in /etc/selinux/config, target: mls",
  },
  {
    name = "a quoted value",
    files = { [CONF] = "SELINUX=\"permissive\"\n", [ENFORCE] = "0" },
    rule = { state = "permissive" }, want = OK,
  },
  {
    name = "disabled, not installed",
    rule = { state = "disabled" }, want = OK,
  },
  {
    name = "enforcing, not installed",
    rule = { state = "enforcing" }, want = NOK, want_out = "SELinux is not installed",
  },
  {
    name = "disabled in the configuration, still running: NOK until a reboot",
    files = { [CONF] = "SELINUX=disabled\nSELINUXTYPE=targeted\n", [ENFORCE] = "0" },
    rule = { state = "disabled" }, want = NOK, want_out = "after a reboot",
  },
  {
    name = "an unknown argument",
    files = { [CONF] = CONFIG, [ENFORCE] = "1" },
    rule = { state = "enforcing", polcy = "targeted" }, want = NOK, want_out = "unknown argument polcy",
  },
  {
    name = "an unsupported argument",
    rule = { state = "enforcing", update_kernel_param = true }, want = NOK,
    want_out = "update_kernel_param is not supported",
  },
  {
    name = "an invalid state",
    rule = { state = "on" }, want = NOK, want_out = "state must be",
  },
  {
    name = "fix: permissive to enforcing",
    action = "fix",
    files = { [CONF] = "SELINUX=permissive\nSELINUXTYPE=targeted\n", [ENFORCE] = "0" },
    exec = { ["setenforce 1"] = { files = { [ENFORCE] = "1" } } },
    rule = { state = "enforcing", policy = "targeted" }, want = OK,
    want_files = { [CONF] = "SELINUX=enforcing\nSELINUXTYPE=targeted\n", [ENFORCE] = "1" },
    want_ran = { "setenforce 1" },
  },
  {
    name = "fix: adds the policy line",
    action = "fix",
    files = { [CONF] = "# x\nSELINUX=enforcing\n", [ENFORCE] = "1" },
    rule = { state = "enforcing", policy = "targeted" }, want = OK,
    want_files = { [CONF] = "# x\nSELINUX=enforcing\nSELINUXTYPE=targeted\n" },
    want_not_ran = "setenforce",
  },
  {
    name = "fix: enabling a disabled SELinux asks a relabel",
    action = "fix",
    files = { [CONF] = "SELINUX=disabled\nSELINUXTYPE=targeted\n" },
    rule = { state = "permissive" }, want = OK,
    want_files = { [CONF] = "SELINUX=permissive\nSELINUXTYPE=targeted\n", [AUTORELABEL] = "" },
    want_not_ran = "setenforce", want_out = "after a reboot",
  },
  {
    name = "fix: disabling an enforcing SELinux sets it permissive until the reboot",
    action = "fix",
    files = { [CONF] = CONFIG, [ENFORCE] = "1" },
    exec = { ["setenforce 0"] = { files = { [ENFORCE] = "0" } } },
    rule = { state = "disabled" }, want = OK,
    want_files = { [CONF] = "# This file controls the state of SELinux on the system.\nSELINUX=disabled\nSELINUXTYPE=targeted\n" },
    want_ran = { "setenforce 0" },
  },
  {
    name = "fix: a custom configuration file",
    action = "fix",
    files = { ["/etc/selinux/alt"] = "SELINUX=enforcing\n", [ENFORCE] = "1" },
    exec = { ["setenforce 0"] = {} },
    rule = { state = "permissive", configfile = "/etc/selinux/alt" }, want = OK,
    want_files = { ["/etc/selinux/alt"] = "SELINUX=permissive\n" },
    want_ran = { "setenforce 0" },
  },
  {
    name = "fix: setenforce fails",
    action = "fix",
    files = { [CONF] = CONFIG, [ENFORCE] = "0" },
    exec = { ["setenforce 1"] = { rc = 1, stderr = "setenforce: SELinux is disabled\n" } },
    rule = { state = "enforcing" }, want = NOK, want_out = "can't set the SELinux running mode",
  },
  {
    name = "fix on target changes nothing",
    action = "fix",
    files = { [CONF] = CONFIG, [ENFORCE] = "1" },
    rule = { state = "enforcing", policy = "targeted" }, want = OK,
    want_files = { [CONF] = CONFIG }, want_not_ran = "setenforce",
  },
}

return obj
