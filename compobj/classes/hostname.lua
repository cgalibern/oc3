-- hostname: the host name of the system, the static one of /etc/hostname
-- and the running one of the kernel, guarded against a rename of the node
-- of the agent.
local text = require("text")
local args = require("args")
local backup = require("backup")

local ETC_HOSTNAME = "/etc/hostname"
local PROC_HOSTNAME = "/proc/sys/kernel/hostname"
-- The host name the kernel keeps is 64 bytes at most.
local MAX = 64

local FORMS = { name = true, short = true, fqdn = true }

local obj = {
  class = "hostname",
  prefix = "OSVC_COMP_HOSTNAME_",
  description = [[
* Verify the host name of the system: the static one of /etc/hostname, read at boot, and the running one of the kernel
* name: the host name, as a value of the inventory: %%HOSTNAME%%, %%SHORT_HOSTNAME%%, %%ENV:OSVC_COMP_NODES_FQDN%%
* form short: the host name is the first label of name, as a policy of short host names {"name": "%%HOSTNAME%%", "form": "short"}; form fqdn: name, which must hold a domain
* WARNING: the node name of the agent is its host name. A rule whose host name is not the node name (OSVC_COMP_NODES_NODENAME, the running host name without it, compared ignoring case) renames the node: the check tells it, the fix refuses it unless allow_rename is set. A node renamed must be registered again, its cluster configuration changed
* The fix uses hostnamectl set-hostname when systemd runs; otherwise it writes /etc/hostname and runs hostname
* The other files naming the host, as /etc/hosts, are not changed
]],
  example = { name = "%%HOSTNAME%%", form = "short" },
  form = {
    desc = "A rule setting the host name of the system. Changing the host name renames the node of the agent.",
    inputs = {
      { id = "name", label = "Host name", type = "string", mandatory = true, default = "%%HOSTNAME%%",
        help = "The host name, or the name its short form is taken from with the short form." },
      { id = "form", label = "Form", type = "string", default = "name", candidates = { "name", "short", "fqdn" },
        help = "name: the host name is name. short: the first label of name. fqdn: name, which must be a fully qualified name." },
      { id = "allow_rename", label = "Allow a rename of the node", type = "boolean", default = false,
        help = "Let the fix set a host name which is not the node name of the agent: the node is renamed." },
    },
  },
}

local seen

-- valid returns why the host name is invalid: labels of letters, digits
-- and hyphens, not starting nor ending with a hyphen.
local function invalid(s)
  if #s > MAX then return string.format("longer than %d characters", MAX) end
  for _, label in ipairs(text.split(s, ".")) do
    if label == "" then return "an empty label" end
    if #label > 63 then return "a label longer than 63 characters" end
    if not label:find("^[%w%-]+$") then return "a character other than a letter, a digit or a hyphen" end
    if label:find("^%-") or label:find("%-$") then return "a label starting or ending with a hyphen" end
  end
end

-- target returns the host name of the rule.
local function target(rule)
  if rule.form == "short" then return (rule.name:match("^[^.]*")) end
  return rule.name
end

function obj.validate(rule)
  if type(rule) ~= "table" then return "a rule is a dict" end
  local err = args.check_keys(rule, { name = true, form = true, allow_rename = true }, {
    use = "the method follows the host: hostnamectl when systemd runs, /etc/hostname and the hostname command otherwise",
    pretty = "the pretty host name is not set",
  })
  if err then return err end
  if type(rule.name) ~= "string" or rule.name == "" then return "name is mandatory" end
  if rule.form ~= nil and not FORMS[rule.form] then return "form must be name, short or fqdn" end
  err = args.check_bools(rule, { "allow_rename" })
  if err then return err end
  local why = invalid(rule.name)
  if why then return string.format("invalid host name %s: %s", rule.name, why) end
  if rule.form == "fqdn" and not rule.name:find("%.") then
    return string.format("form fqdn: %s is not a fully qualified name", rule.name)
  end
  local t = target(rule)
  if seen ~= nil and seen ~= t then return string.format("conflicting rules: host name %s and %s", seen, t) end
  seen = t
end

-- static returns the host name of /etc/hostname: its first line not a
-- comment, nil without the file.
local function static()
  local s = fs.read(ETC_HOSTNAME)
  if s == nil then return nil end
  for _, line in ipairs(text.lines(s)) do
    local v = text.trim(line)
    if v ~= "" and v:sub(1, 1) ~= "#" then return v end
  end
  return ""
end

local function running()
  local s = fs.read(PROC_HOSTNAME)
  if s ~= nil then return text.trim(s) end
  return sys.hostname
end

-- nodename returns the node name of the agent: the one of the collector,
-- the running host name without it.
local function nodename()
  local v = sys.getenv("OSVC_COMP_NODES_NODENAME")
  if v ~= nil and v ~= "" and v ~= "None" then return v end
  return running()
end

-- renames returns whether the host name renames the node.
local function renames(t)
  return t:lower() ~= nodename():lower()
end

local function state(rule)
  local t = target(rule)
  local st, run = static(), running()
  return t, st, run, st == t and run == t
end

function obj.check(rule)
  local t, st, run = state(rule)
  local ret = OK
  if st == nil then
    log.err("no %s, target: %s", ETC_HOSTNAME, t)
    ret = NOK
  elseif st ~= t then
    log.err("static host name %s (%s), target: %s", st == "" and "empty" or st, ETC_HOSTNAME, t)
    ret = NOK
  else
    log.info("static host name %s (%s), on target", st, ETC_HOSTNAME)
  end
  if run ~= t then
    log.err("running host name %s, target: %s", run, t)
    ret = NOK
  else
    log.info("running host name %s, on target", run)
  end
  if ret ~= OK and renames(t) then
    if args.bool(rule.allow_rename) then
      log.info("warning: the host name %s renames the node %s of the agent, allowed by allow_rename", t, nodename())
    else
      log.err("the host name %s renames the node %s of the agent: the fix needs allow_rename", t, nodename())
    end
  end
  return ret
end

-- refused returns why the fix refuses the rule, nil when allowed.
local function refused(rule, t)
  if renames(t) and not args.bool(rule.allow_rename) then
    return string.format("the host name %s renames the node %s of the agent: set allow_rename to allow it", t, nodename())
  end
end

function obj.fixable(rule)
  local t, _, _, ok = state(rule)
  if ok then return OK end
  local why = refused(rule, t)
  if why then
    log.err("%s", why)
    return NOK
  end
  return OK
end

local function systemd()
  return cmd.which("hostnamectl") ~= nil and fs.exists("/run/systemd/system")
end

local function output(r) return text.trim(r.stderr .. r.stdout) end

function obj.fix(rule)
  local t, st, run, ok = state(rule)
  if ok then return OK end
  local why = refused(rule, t)
  if why then
    log.err("%s", why)
    return NOK
  end
  if renames(t) then log.info("rename the node %s to %s", nodename(), t) end
  if systemd() then
    local r = cmd.change({ "hostnamectl", "set-hostname", t })
    if r.rc ~= 0 then
      log.err("hostnamectl set-hostname %s: %s", t, output(r))
      return NOK
    end
    log.info("set the host name %s", t)
  else
    if st ~= t then
      local saved, err = backup.save(ETC_HOSTNAME)
      if not saved then
        log.err("%s: backup: %s", ETC_HOSTNAME, err)
        return NOK
      end
      local done
      done, err = pcall(fs.write, ETC_HOSTNAME, t .. "\n")
      if not done then
        log.err("%s: %s", ETC_HOSTNAME, tostring(err))
        return NOK
      end
      log.info("set the static host name %s in %s", t, ETC_HOSTNAME)
    end
    if run ~= t then
      if cmd.which("hostname") == nil then
        log.err("can't set the running host name %s: no hostname command", t)
        return NOK
      end
      local r = cmd.change({ "hostname", t })
      if r.rc ~= 0 then
        log.err("hostname %s: %s", t, output(r))
        return NOK
      end
      log.info("set the running host name %s", t)
    end
  end
  local _, st2, run2, ok2 = state(rule)
  if not ok2 then
    log.err("host name static %s, running %s after the fix, target: %s", tostring(st2), run2, t)
    return NOK
  end
  return OK
end

-- Tests.

local function host(static_name, running_name, extra)
  local t = { [PROC_HOSTNAME] = running_name .. "\n", ["/etc"] = { type = "dir" } }
  if static_name ~= nil then t[ETC_HOSTNAME] = static_name .. "\n" end
  for k, v in pairs(extra or {}) do t[k] = v end
  return t
end

local SYSTEMD = { ["/run/systemd/system"] = { type = "dir" } }

obj.tests = {
  -- check
  {
    name = "on target",
    files = host("n1", "n1"),
    rule = { name = "n1" }, want = OK, want_out = "static host name n1 (/etc/hostname), on target",
  },
  {
    name = "the static name differs",
    files = host("old", "n1"),
    rule = { name = "n1" }, want = NOK, want_out = "static host name old (/etc/hostname), target: n1",
  },
  {
    name = "the running name differs, a rename of the node",
    files = host("n2", "n1"),
    rule = { name = "n2" }, want = NOK,
    want_out = { "running host name n1, target: n2", "renames the node n1 of the agent" },
  },
  {
    name = "no /etc/hostname",
    files = host(nil, "n1"),
    rule = { name = "n1" }, want = NOK, want_out = "no /etc/hostname",
  },
  {
    name = "comments and an empty /etc/hostname",
    files = host("# the name\n\nn1", "n1"),
    rule = { name = "n1" }, want = OK,
  },
  {
    name = "an empty /etc/hostname",
    files = { [ETC_HOSTNAME] = "\n", [PROC_HOSTNAME] = "n1\n" },
    rule = { name = "n1" }, want = NOK, want_out = "static host name empty",
  },
  {
    name = "the running name of the engine without /proc",
    hostname = "n1.example.com",
    files = { [ETC_HOSTNAME] = "n1.example.com\n" },
    rule = { name = "n1.example.com" }, want = OK,
  },
  {
    name = "a rename allowed",
    files = host("n1", "n1"),
    rule = { name = "n2", allow_rename = true }, want = NOK,
    want_out = "renames the node n1 of the agent, allowed by allow_rename",
  },
  {
    name = "form short: the short name of a fqdn",
    files = host("n1", "n1"),
    rule = { name = "n1.example.com", form = "short" }, want = OK,
  },
  {
    name = "form short off target",
    files = host("n1.example.com", "n1.example.com"),
    rule = { name = "n1.example.com", form = "short" }, want = NOK,
    want_out = { "static host name n1.example.com (/etc/hostname), target: n1", "renames the node n1.example.com" },
  },
  {
    name = "form fqdn",
    files = host("n1.example.com", "n1.example.com"),
    rule = { name = "n1.example.com", form = "fqdn" }, want = OK,
  },
  {
    name = "the node name of the collector, ignoring case",
    env = { OSVC_COMP_NODES_NODENAME = "N1" },
    files = host("old", "n1"),
    rule = { name = "n1" }, want = NOK, want_out = "static host name old",
  },
  -- invalid rules
  { name = "no name", rule = { form = "short" }, want = NOK, want_out = "name is mandatory" },
  { name = "an unknown argument", rule = { name = "n1", fqdn = true }, want = NOK, want_out = "unknown argument fqdn" },
  { name = "use is not supported", rule = { name = "n1", use = "systemd" }, want = NOK, want_out = "use is not supported" },
  { name = "an invalid form", rule = { name = "n1", form = "long" }, want = NOK, want_out = "form must be name, short or fqdn" },
  { name = "form fqdn of a short name", rule = { name = "n1", form = "fqdn" }, want = NOK, want_out = "not a fully qualified name" },
  { name = "an invalid character", rule = { name = "n1_a" }, want = NOK, want_out = "invalid host name n1_a" },
  { name = "a leading hyphen", rule = { name = "-n1" }, want = NOK, want_out = "starting or ending with a hyphen" },
  { name = "an empty label", rule = { name = "n1..com" }, want = NOK, want_out = "an empty label" },
  { name = "a trailing dot", rule = { name = "n1.example.com." }, want = NOK, want_out = "an empty label" },
  { name = "too long", rule = { name = string.rep("a", 40) .. "." .. string.rep("b", 30) }, want = NOK, want_out = "longer than 64" },
  { name = "allow_rename not a boolean", rule = { name = "n1", allow_rename = "maybe" }, want = NOK, want_out = "allow_rename must be a boolean" },
  {
    name = "conflicting rules",
    rules = { { name = "n1" }, { name = "n2" } }, want = NOK, want_out = "conflicting rules: host name n1 and n2",
  },
  {
    name = "rules agreeing",
    files = host("n1", "n1"),
    rules = { { name = "n1" }, { name = "n1.example.com", form = "short" } }, want = OK,
  },
  -- fixable
  {
    name = "fixable: a rename refused",
    action = "fixable",
    files = host("n1", "n1"),
    rule = { name = "n2" }, want = NOK, want_out = "set allow_rename",
  },
  {
    name = "fixable: a rename allowed",
    action = "fixable",
    files = host("n1", "n1"),
    rule = { name = "n2", allow_rename = "yes" }, want = OK,
  },
  {
    name = "fixable: the static name only",
    action = "fixable",
    files = host("old", "n1"),
    rule = { name = "n1" }, want = OK,
  },
  -- fix without systemd
  {
    name = "fix: the static name",
    action = "fix",
    files = host("old", "n1"),
    rule = { name = "n1" }, want = OK,
    want_files = { [ETC_HOSTNAME] = "n1\n" }, want_not_ran = "hostname",
  },
  {
    name = "fix: creates /etc/hostname",
    action = "fix",
    files = host(nil, "n1"),
    rule = { name = "n1" }, want = OK,
    want_files = { [ETC_HOSTNAME] = "n1\n" },
  },
  {
    name = "fix: backs /etc/hostname up in a session",
    action = "fix",
    env = { OSVC_SESSION_UUID = "s1", OSVC_PATH_VAR = "/var/lib/opensvc" },
    files = host("old", "n1"),
    rule = { name = "n1" }, want = OK,
    want_files = { ["/var/lib/opensvc/compliance_backup/s1/etc/hostname"] = "old\n" },
  },
  {
    name = "fix: a rename refused changes nothing",
    action = "fix",
    files = host("n1", "n1"),
    rule = { name = "n2" }, want = NOK, want_out = "set allow_rename",
    want_files = { [ETC_HOSTNAME] = "n1\n" }, want_not_ran = "hostname",
  },
  {
    name = "fix on target, the collector naming the node otherwise: nothing to do",
    action = "fix",
    env = { OSVC_COMP_NODES_NODENAME = "n1" },
    files = host("n2", "n2"),
    rule = { name = "n2" }, want = OK,
  },
  {
    name = "fix: a rename refused, the running name is the node name of the collector",
    action = "fix",
    env = { OSVC_COMP_NODES_NODENAME = "n1" },
    files = host("n1", "n1"),
    rule = { name = "n1.example.com", form = "fqdn" }, want = NOK, want_out = "renames the node n1",
  },
  {
    name = "fix: a rename allowed",
    action = "fix",
    files = host("n1", "n1"),
    exec = { ["hostname n2"] = { files = { [PROC_HOSTNAME] = "n2\n" } } },
    rule = { name = "n2", allow_rename = true }, want = OK,
    want_files = { [ETC_HOSTNAME] = "n2\n" }, want_ran = { "hostname n2" },
    want_out = "rename the node n1 to n2",
  },
  {
    name = "fix: the short form",
    action = "fix",
    files = host("n1.example.com", "n1.example.com"),
    exec = { ["hostname n1"] = { files = { [PROC_HOSTNAME] = "n1\n" } } },
    rule = { name = "n1.example.com", form = "short", allow_rename = true }, want = OK,
    want_files = { [ETC_HOSTNAME] = "n1\n" }, want_ran = { "hostname n1" },
  },
  {
    name = "fix: the running name only, its case",
    action = "fix",
    files = host("n1", "N1"),
    exec = { ["hostname n1"] = { files = { [PROC_HOSTNAME] = "n1\n" } } },
    rule = { name = "n1" }, want = OK,
    want_ran = { "hostname n1" }, want_files = { [ETC_HOSTNAME] = "n1\n" },
  },
  {
    name = "fix: hostname fails",
    action = "fix",
    files = host("n1", "N1"),
    exec = { ["hostname n1"] = { rc = 1, stderr = "hostname: you must be root to change the host name\n" } },
    rule = { name = "n1" }, want = NOK, want_out = "you must be root",
  },
  {
    name = "fix: no hostname command",
    action = "fix",
    files = host("n1", "N1"),
    rule = { name = "n1" }, want = NOK, want_out = "no hostname command",
  },
  {
    name = "fix: the running name not set by hostname",
    action = "fix",
    files = host("n1", "N1"),
    exec = { ["hostname n1"] = {} },
    rule = { name = "n1" }, want = NOK, want_out = "after the fix",
  },
  {
    name = "fix on target changes nothing",
    action = "fix",
    files = host("n1", "n1", SYSTEMD),
    paths = { hostnamectl = "/usr/bin/hostnamectl", hostname = "/bin/hostname" },
    rule = { name = "n1" }, want = OK,
    want_files = { [ETC_HOSTNAME] = "n1\n" }, want_not_ran = { "hostname", "hostnamectl" },
  },
  -- fix with systemd
  {
    name = "fix with systemd: hostnamectl",
    action = "fix",
    files = host("old", "n1", SYSTEMD),
    exec = { ["hostnamectl set-hostname n1"] = { files = { [ETC_HOSTNAME] = "n1\n" } } },
    rule = { name = "n1" }, want = OK,
    want_ran = { "hostnamectl set-hostname n1" }, want_not_ran = "hostname",
  },
  {
    name = "fix with systemd: hostnamectl fails",
    action = "fix",
    files = host("old", "n1", SYSTEMD),
    exec = { ["hostnamectl set-hostname n1"] = { rc = 1, stderr = "Could not set static hostname: Access denied\n" } },
    rule = { name = "n1" }, want = NOK, want_out = "Access denied",
  },
  {
    name = "fix with systemd: a rename allowed",
    action = "fix",
    files = host("n1", "n1", SYSTEMD),
    exec = { ["hostnamectl set-hostname n2.example.com"] = {
      files = { [ETC_HOSTNAME] = "n2.example.com\n", [PROC_HOSTNAME] = "n2.example.com\n" } } },
    rule = { name = "n2.example.com", form = "fqdn", allow_rename = "true" }, want = OK,
    want_ran = { "hostnamectl set-hostname n2.example.com" },
  },
  {
    name = "a check runs no command",
    files = host("old", "N1", SYSTEMD),
    paths = { hostnamectl = "/usr/bin/hostnamectl", hostname = "/bin/hostname" },
    rule = { name = "n1" }, want = NOK, want_not_ran = { "hostname", "hostnamectl" },
  },
}

return obj
