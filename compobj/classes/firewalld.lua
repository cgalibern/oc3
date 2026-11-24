-- firewalld: an item of a firewalld zone, or a zone, set through
-- firewall-cmd, or firewall-offline-cmd for the permanent configuration of
-- a firewalld not running.
local text = require("text")
local args = require("args")

local PROTOS = { tcp = true, udp = true, sctp = true, dccp = true }

-- The items of a zone, one a rule: the argument, the characters of its
-- value, the options of firewall-cmd. A flag item (masquerade) has a
-- boolean value and options without value.
local ITEMS = {
  -- firewall-offline-cmd keeps --remove-service for lokkit
  { key = "service", label = "service", chars = "%w_.+-", offline_remove = "--remove-service-from-zone=" },
  { key = "port", label = "port" },
  { key = "protocol", label = "protocol", chars = "%w_.+-" },
  { key = "source", label = "source", chars = "%w.:/_-" },
  { key = "interface", label = "interface", chars = "%w.:_@-", add = "--change-interface=" },
  { key = "rich_rule", label = "rich rule" },
  { key = "icmp_block", label = "icmp block", chars = "%w_-" },
  { key = "masquerade", label = "masquerade", flag = true },
  { key = "icmp_block_inversion", label = "icmp block inversion", flag = true },
}
for _, item in ipairs(ITEMS) do
  local opt = item.key:gsub("_", "-")
  if item.flag then
    item.query, item.add, item.remove = "--query-" .. opt, "--add-" .. opt, "--remove-" .. opt
  else
    item.query = "--query-" .. opt .. "="
    item.add = item.add or ("--add-" .. opt .. "=")
    item.remove = "--remove-" .. opt .. "="
  end
end

local TARGETS = { default = "default", ACCEPT = "ACCEPT", DROP = "DROP", REJECT = "%%REJECT%%", ["%%REJECT%%"] = "%%REJECT%%" }

local KNOWN = { zone = true, state = true, permanent = true, immediate = true, target = true }
for _, item in ipairs(ITEMS) do KNOWN[item.key] = true end

local UNSUPPORTED = {
  timeout = "a change for a time is no compliance",
  offline = "the permanent configuration of a firewalld not running is changed offline anyway",
  port_forward = "not ported",
  forward = "not ported",
}

local obj = {
  class = "firewalld",
  prefix = "OSVC_COMP_FIREWALLD_",
  description = [[
* Verify an item of a firewalld zone, or a zone
* One item a rule: service, port, protocol, source, interface, rich_rule, icmp_block, masquerade, icmp_block_inversion, with state enabled or disabled
* A zone target (target), or a zone (zone alone), with state present or absent, in the permanent configuration only
* The default zone without zone
* The runtime configuration without permanent, the permanent one with, both with permanent and immediate
* The permanent configuration of a firewalld not running through firewall-offline-cmd; the runtime one needs firewalld running
* A new zone reaches the runtime configuration at the next reload of firewalld, which the fix does not do
]],
  example = { service = "https", zone = "public", permanent = true, immediate = true, state = "enabled" },
  form = {
    desc = "A rule setting an item of a firewalld zone, or a zone. Set one item a rule.",
    inputs = {
      { id = "zone", label = "Zone", type = "string",
        help = "The zone of the item, the default zone if empty. Alone, the zone to create or delete." },
      { id = "state", label = "State", type = "string", mandatory = true, default = "enabled",
        candidates = { "enabled", "disabled", "present", "absent" },
        help = "enabled or disabled for an item, present or absent for a target or a zone." },
      { id = "permanent", label = "Permanent", type = "boolean", default = false,
        help = "Set the permanent configuration. Mandatory for a target or a zone." },
      { id = "immediate", label = "Immediate", type = "boolean", default = false,
        help = "Set the runtime configuration too, with permanent. Without permanent, the runtime configuration only is set." },
      { id = "service", label = "Service", type = "string", help = "A firewalld service name, as http." },
      { id = "port", label = "Port", type = "string", help = "A port or a range of ports and its protocol, as 8080/tcp or 161-162/udp." },
      { id = "protocol", label = "Protocol", type = "string", help = "A protocol, as icmp." },
      { id = "source", label = "Source", type = "string", help = "A source address or network, as 192.0.2.0/24." },
      { id = "interface", label = "Interface", type = "string", help = "An interface to bind to the zone, as eth0." },
      { id = "rich_rule", label = "Rich rule", type = "string", help = "A rich rule, as: rule family=ipv4 source address=192.0.2.1 accept" },
      { id = "icmp_block", label = "ICMP block", type = "string", help = "An ICMP type to block, as echo-request." },
      { id = "masquerade", label = "Masquerade", type = "boolean", help = "The masquerading of the zone." },
      { id = "icmp_block_inversion", label = "ICMP block inversion", type = "boolean", help = "The inversion of the ICMP blocks of the zone." },
      { id = "target", label = "Target", type = "string", candidates = { "default", "ACCEPT", "DROP", "%%REJECT%%" },
        help = "The target of the zone." },
    },
  },
}

-- what returns the item of the rule, "target" or "zone".
local function what(rule)
  for _, item in ipairs(ITEMS) do
    if rule[item.key] ~= nil then return item end
  end
  if rule.target ~= nil then return "target" end
  return "zone"
end

local function valid_port(s)
  if type(s) ~= "string" then return false end
  local lo, hi, proto = s:match("^(%d+)%-?(%d*)/(%a+)$")
  if lo == nil or not PROTOS[proto] then return false end
  if tonumber(lo) > 65535 or (hi ~= "" and (tonumber(hi) > 65535 or tonumber(hi) < tonumber(lo))) then return false end
  return true
end

function obj.validate(rule)
  if type(rule) ~= "table" then return "a rule is a dict" end
  local err = args.check_keys(rule, KNOWN, UNSUPPORTED)
  if err then return err end
  err = args.check_bools(rule, { "permanent", "immediate", "masquerade", "icmp_block_inversion" })
  if err then return err end
  local n = rule.target ~= nil and 1 or 0
  for _, item in ipairs(ITEMS) do
    if rule[item.key] ~= nil then n = n + 1 end
  end
  if n > 1 then return "one item a rule: service, port, protocol, source, interface, rich_rule, icmp_block, masquerade, icmp_block_inversion or target" end
  if rule.zone ~= nil and not args.is_word(rule.zone, "%w_+-") then return "invalid zone " .. tostring(rule.zone) end
  local w = what(rule)
  if w == "zone" and rule.zone == nil then return "an item, a target or a zone is mandatory" end
  if w == "zone" or w == "target" then
    if rule.state ~= "present" and rule.state ~= "absent" then
      return "state must be present or absent for a " .. w
    end
    if not args.bool(rule.permanent) or args.bool(rule.immediate) then
      return "a " .. w .. " is set in the permanent configuration only: permanent true, immediate false"
    end
    if w == "target" and not TARGETS[rule.target] then
      return "target must be default, ACCEPT, DROP or %%REJECT%%"
    end
    return nil
  end
  if rule.state ~= "enabled" and rule.state ~= "disabled" then return "state must be enabled or disabled" end
  local v = rule[w.key]
  if w.key == "port" then
    if not valid_port(v) then return "invalid port " .. tostring(v) .. ": <port>[-<port>]/<tcp|udp|sctp|dccp>" end
  elseif w.key == "rich_rule" then
    if type(v) ~= "string" or text.trim(v) == "" or v:find("%c") then return "invalid rich_rule" end
  elseif not w.flag and not args.is_word(v, w.chars) then
    return "invalid " .. w.key .. " " .. tostring(v)
  end
end

-- The tools, found once a run: whether firewalld runs, and how to reach
-- its permanent configuration when it does not.
local probed, is_running, offline

local function probe()
  if probed then return end
  probed = true
  local r = cmd.read({ "firewall-cmd", "--state" })
  is_running = r.rc == 0
  offline = cmd.which("firewall-offline-cmd") ~= nil
end

-- scopes returns the configurations the rule sets: "permanent", "runtime".
local function scopes(rule)
  local l = {}
  local permanent = args.bool(rule.permanent) == true
  if permanent then l[#l + 1] = "permanent" end
  if not permanent or args.bool(rule.immediate) then l[#l + 1] = "runtime" end
  return l
end

-- base returns the command reaching the configuration of the scope, nil
-- and why when none does.
local function base(scope, zone)
  probe()
  local argv
  if scope == "runtime" then
    if not is_running then return nil, "firewalld is not running" end
    argv = { "firewall-cmd" }
  elseif is_running then
    argv = { "firewall-cmd", "--permanent" }
  elseif offline then
    argv = { "firewall-offline-cmd" }
  else
    return nil, "firewalld is not running, and firewall-offline-cmd is not installed"
  end
  if zone ~= nil then argv[#argv + 1] = "--zone=" .. zone end
  return argv
end

local function with(argv, ...)
  local l = {}
  for _, v in ipairs(argv) do l[#l + 1] = v end
  for _, v in ipairs({ ... }) do l[#l + 1] = v end
  return l
end

local function output(r) return text.trim(r.stderr .. r.stdout) end

-- want returns whether the item is to be enabled.
local function want(rule, item)
  local on = rule.state == "enabled"
  if item.flag then return on == args.bool(rule[item.key]) end
  return on
end

local function zone_label(rule) return rule.zone or "default" end

local function item_label(rule, item)
  if item.flag then return item.label end
  return item.label .. " " .. rule[item.key]
end

-- query returns whether the item is enabled in the configuration of the
-- scope, nil and why when it can't tell.
local function query(rule, item, scope)
  local argv, err = base(scope, rule.zone)
  if argv == nil then return nil, err end
  local opt = item.flag and item.query or (item.query .. rule[item.key])
  local r = cmd.read(with(argv, opt))
  if r.rc == 0 then return true end
  if r.rc == 1 then return false end
  return nil, output(r)
end

-- target returns the target of the zone in the permanent configuration.
local function get_target(rule)
  local argv, err = base("permanent", rule.zone)
  if argv == nil then return nil, err end
  local r = cmd.read(with(argv, "--get-target"))
  if r.rc ~= 0 then return nil, output(r) end
  return text.trim(r.stdout)
end

local function want_target(rule)
  if rule.state == "absent" then return "default" end
  return TARGETS[rule.target]
end

-- zones returns the zones of the permanent configuration.
local function get_zones()
  local argv, err = base("permanent")
  if argv == nil then return nil, err end
  local r = cmd.read(with(argv, "--get-zones"))
  if r.rc ~= 0 then return nil, output(r) end
  return text.split(r.stdout)
end

-- status returns whether the rule is on target, nil and why when it can't
-- tell, the action of a fix, and a message.
local function status(rule, scope)
  local w = what(rule)
  if w == "zone" then
    local zones, err = get_zones()
    if zones == nil then return nil, err end
    local present = text.contains(zones, rule.zone)
    local ok = present == (rule.state == "present")
    local msg = string.format("firewalld zone %s is %s, target: %s", rule.zone, present and "present" or "absent", rule.state)
    return ok, nil, rule.state == "present" and ("--new-zone=" .. rule.zone) or ("--delete-zone=" .. rule.zone), msg
  end
  if w == "target" then
    local cur, err = get_target(rule)
    if cur == nil then return nil, err end
    local t = want_target(rule)
    local msg = string.format("firewalld zone %s target is %s, target: %s", zone_label(rule), cur, t)
    return cur == t, nil, "--set-target=" .. t, msg
  end
  local on, err = query(rule, w, scope)
  if on == nil then return nil, err end
  local wanted = want(rule, w)
  local msg = string.format("firewalld zone %s: %s is %s in the %s configuration, target: %s",
    zone_label(rule), item_label(rule, w), on and "enabled" or "disabled", scope, wanted and "enabled" or "disabled")
  local opt = wanted and w.add or w.remove
  if not wanted and w.offline_remove and scope == "permanent" and not is_running then opt = w.offline_remove end
  if not w.flag then opt = opt .. rule[w.key] end
  return on == wanted, nil, opt, msg
end

function obj.check(rule)
  local ret = OK
  for _, scope in ipairs(scopes(rule)) do
    local ok, err, _, msg = status(rule, scope)
    if ok == nil then
      log.err("firewalld zone %s, %s configuration: %s", zone_label(rule), scope, err)
      ret = NOK
    elseif ok then
      log.info("%s, on target", msg)
    else
      log.err(msg)
      ret = NOK
    end
  end
  return ret
end

function obj.fix(rule)
  local ret = OK
  for _, scope in ipairs(scopes(rule)) do
    local ok, err, opt, msg = status(rule, scope)
    if ok == nil then
      log.err("firewalld zone %s, %s configuration: %s", zone_label(rule), scope, err)
      ret = NOK
    elseif not ok then
      -- a zone is created or deleted, not an option of a zone
      local argv = base(scope, what(rule) ~= "zone" and rule.zone or nil)
      local r = cmd.change(with(argv, opt))
      if r.rc ~= 0 then
        log.err("%s: %s %s: %s", msg, table.concat(argv, " "), opt, output(r))
        ret = NOK
      else
        log.info("%s: %s %s", msg, table.concat(argv, " "), opt)
        if what(rule) == "zone" and is_running then
          log.info("the zone %s reaches the runtime configuration at the next reload of firewalld", rule.zone)
        end
      end
    end
  end
  return ret
end

local RUNNING = { ["firewall-cmd --state"] = { stdout = "running\n" } }

local function merge(a, b)
  local t = {}
  for k, v in pairs(a) do t[k] = v end
  for k, v in pairs(b or {}) do t[k] = v end
  return t
end

obj.tests = {
  {
    name = "a service enabled in the runtime configuration of the default zone",
    exec = merge(RUNNING, { ["firewall-cmd --query-service=http"] = { stdout = "yes\n" } }),
    rule = { service = "http", state = "enabled" }, want = OK,
    want_not_ran = "firewall-cmd --permanent",
  },
  {
    name = "a service, permanent and immediate, runtime only",
    exec = merge(RUNNING, {
      ["firewall-cmd --permanent --zone=public --query-service=https"] = { rc = 1, stdout = "no\n" },
      ["firewall-cmd --zone=public --query-service=https"] = { stdout = "yes\n" },
    }),
    rule = { service = "https", zone = "public", permanent = true, immediate = "yes", state = "enabled" }, want = NOK,
    want_out = "firewalld zone public: service https is disabled in the permanent configuration, target: enabled",
  },
  {
    name = "a port disabled, permanent only",
    exec = merge(RUNNING, { ["firewall-cmd --permanent --zone=dmz --query-port=8080/tcp"] = { rc = 1, stdout = "no\n" } }),
    rule = { port = "8080/tcp", zone = "dmz", permanent = true, state = "disabled" }, want = OK,
    want_not_ran = "firewall-cmd --zone=dmz --query-port=8080/tcp",
  },
  {
    name = "an invalid zone, as firewall-cmd says",
    exec = merge(RUNNING, { ["firewall-cmd --zone=nope --query-service=http"] = { rc = 112, stderr = "Error: INVALID_ZONE: nope\n" } }),
    rule = { service = "http", zone = "nope", state = "enabled" }, want = NOK,
    want_out = "INVALID_ZONE: nope",
  },
  {
    name = "masquerade false enabled is masquerade disabled",
    exec = merge(RUNNING, { ["firewall-cmd --query-masquerade"] = { rc = 1, stdout = "no\n" } }),
    rule = { masquerade = false, state = "enabled" }, want = OK,
  },
  {
    name = "runtime configuration, firewalld not running",
    exec = { ["firewall-cmd --state"] = { rc = 252, stdout = "not running\n" } },
    rule = { service = "http", state = "enabled" }, want = NOK,
    want_out = "firewalld is not running",
  },
  {
    name = "permanent configuration, firewalld not running: offline",
    exec = {
      ["firewall-cmd --state"] = { rc = 252, stdout = "not running\n" },
      ["firewall-offline-cmd --zone=public --query-rich-rule=rule family=ipv4 source address=192.0.2.1 accept"] = { stdout = "yes\n" },
    },
    rule = { rich_rule = "rule family=ipv4 source address=192.0.2.1 accept", zone = "public", permanent = true, state = "enabled" },
    want = OK,
  },
  {
    name = "firewalld not installed",
    rule = { service = "http", permanent = true, state = "enabled" }, want = NOK,
    want_out = "firewall-offline-cmd is not installed",
  },
  {
    name = "a target",
    exec = merge(RUNNING, { ["firewall-cmd --permanent --zone=internal --get-target"] = { stdout = "default\n" } }),
    rule = { target = "DROP", zone = "internal", permanent = true, state = "present" }, want = NOK,
    want_out = "firewalld zone internal target is default, target: DROP",
  },
  {
    name = "a target absent is the default one",
    exec = merge(RUNNING, { ["firewall-cmd --permanent --get-target"] = { stdout = "default\n" } }),
    rule = { target = "ACCEPT", permanent = true, state = "absent" }, want = OK,
  },
  {
    name = "a zone present",
    exec = merge(RUNNING, { ["firewall-cmd --permanent --get-zones"] = { stdout = "block dmz drop public custom\n" } }),
    rule = { zone = "custom", permanent = true, state = "present" }, want = OK,
  },
  {
    name = "two items in a rule",
    rule = { service = "http", port = "80/tcp", state = "enabled" }, want = NOK, want_out = "one item a rule",
  },
  {
    name = "an invalid port",
    rule = { port = "80", state = "enabled" }, want = NOK, want_out = "invalid port 80",
  },
  {
    name = "a port range upside down",
    rule = { port = "200-100/udp", state = "enabled" }, want = NOK, want_out = "invalid port",
  },
  {
    name = "an option as a service",
    rule = { service = "--panic-on", state = "enabled" }, want = NOK, want_out = "invalid service",
  },
  {
    name = "a zone, not permanent",
    rule = { zone = "custom", state = "present" }, want = NOK, want_out = "permanent configuration only",
  },
  {
    name = "enabled for a zone",
    rule = { zone = "custom", permanent = true, state = "enabled" }, want = NOK, want_out = "present or absent",
  },
  {
    name = "an unsupported argument",
    rule = { service = "http", state = "enabled", timeout = 60 }, want = NOK, want_out = "timeout is not supported",
  },
  {
    name = "fix a service in both configurations",
    action = "fix",
    exec = merge(RUNNING, {
      ["firewall-cmd --permanent --zone=public --query-service=https"] = { rc = 1, stdout = "no\n" },
      ["firewall-cmd --zone=public --query-service=https"] = { rc = 1, stdout = "no\n" },
      ["firewall-cmd --permanent --zone=public --add-service=https"] = { stdout = "success\n" },
      ["firewall-cmd --zone=public --add-service=https"] = { stdout = "success\n" },
    }),
    rule = { service = "https", zone = "public", permanent = true, immediate = true, state = "enabled" }, want = OK,
    want_ran = { "firewall-cmd --permanent --zone=public --add-service=https", "firewall-cmd --zone=public --add-service=https" },
  },
  {
    name = "fix binds an interface to the zone",
    action = "fix",
    exec = merge(RUNNING, {
      ["firewall-cmd --permanent --zone=internal --query-interface=eth1"] = { rc = 1, stdout = "no\n" },
      ["firewall-cmd --permanent --zone=internal --change-interface=eth1"] = { stdout = "success\n" },
    }),
    rule = { interface = "eth1", zone = "internal", permanent = true, state = "enabled" }, want = OK,
    want_ran = { "firewall-cmd --permanent --zone=internal --change-interface=eth1" },
  },
  {
    name = "fix removes a port, the other configuration on target",
    action = "fix",
    exec = merge(RUNNING, {
      ["firewall-cmd --permanent --query-port=161-162/udp"] = { stdout = "yes\n" },
      ["firewall-cmd --query-port=161-162/udp"] = { rc = 1, stdout = "no\n" },
      ["firewall-cmd --permanent --remove-port=161-162/udp"] = { stdout = "success\n" },
    }),
    rule = { port = "161-162/udp", permanent = true, immediate = true, state = "disabled" }, want = OK,
    want_ran = { "firewall-cmd --permanent --remove-port=161-162/udp" },
    want_not_ran = { "firewall-cmd --remove-port=161-162/udp" },
  },
  {
    name = "fix offline",
    action = "fix",
    exec = {
      ["firewall-cmd --state"] = { rc = 252, stdout = "not running\n" },
      ["firewall-offline-cmd --query-masquerade"] = { rc = 1, stdout = "no\n" },
      ["firewall-offline-cmd --add-masquerade"] = {},
    },
    rule = { masquerade = "yes", permanent = true, state = "enabled" }, want = OK,
    want_ran = { "firewall-offline-cmd --add-masquerade" },
  },
  {
    name = "fix offline removes a service from the zone, not as lokkit",
    action = "fix",
    exec = {
      ["firewall-cmd --state"] = { rc = 252, stdout = "not running\n" },
      ["firewall-offline-cmd --zone=public --query-service=ssh"] = { stdout = "yes\n" },
      ["firewall-offline-cmd --zone=public --remove-service-from-zone=ssh"] = {},
    },
    rule = { service = "ssh", zone = "public", permanent = true, state = "disabled" }, want = OK,
    want_ran = { "firewall-offline-cmd --zone=public --remove-service-from-zone=ssh" },
  },
  {
    name = "fix creates a zone",
    action = "fix",
    exec = merge(RUNNING, {
      ["firewall-cmd --permanent --get-zones"] = { stdout = "block dmz drop public\n" },
      ["firewall-cmd --permanent --new-zone=custom"] = { stdout = "success\n" },
    }),
    rule = { zone = "custom", permanent = true, state = "present" }, want = OK,
    want_ran = { "firewall-cmd --permanent --new-zone=custom" },
    want_out = "at the next reload of firewalld",
  },
  {
    name = "fix sets a target",
    action = "fix",
    exec = merge(RUNNING, {
      ["firewall-cmd --permanent --zone=internal --get-target"] = { stdout = "default\n" },
      ["firewall-cmd --permanent --zone=internal --set-target=%%REJECT%%"] = { stdout = "success\n" },
    }),
    rule = { target = "REJECT", zone = "internal", permanent = true, state = "present" }, want = OK,
    want_ran = { "firewall-cmd --permanent --zone=internal --set-target=%%REJECT%%" },
  },
  {
    name = "fix fails",
    action = "fix",
    exec = merge(RUNNING, {
      ["firewall-cmd --query-service=foo"] = { rc = 1, stdout = "no\n" },
      ["firewall-cmd --add-service=foo"] = { rc = 101, stderr = "Error: INVALID_SERVICE: foo\n" },
    }),
    rule = { service = "foo", state = "enabled" }, want = NOK,
    want_out = "INVALID_SERVICE: foo",
  },
  {
    name = "fix on target changes nothing",
    action = "fix",
    exec = merge(RUNNING, { ["firewall-cmd --query-service=http"] = { stdout = "yes\n" } }),
    rule = { service = "http", state = "enabled" }, want = OK,
    want_not_ran = { "firewall-cmd --add-service=http" },
  },
}

return obj
