-- ufw: the state, the default policies, the logging and the rules of the
-- Uncomplicated Firewall of the Debian family, set through the ufw command.
local text = require("text")
local args = require("args")

local UFW_CONF = "/etc/ufw/ufw.conf"
local DEFAULTS = "/etc/default/ufw"

local ACTIONS = { allow = true, deny = true, limit = true, reject = true }
local POLICIES = { allow = true, deny = true, reject = true }
local POLICY_OF = { ACCEPT = "allow", DROP = "deny", REJECT = "reject" }
local DIRECTIONS = { incoming = "INPUT", outgoing = "OUTPUT", routed = "FORWARD" }
local LEVELS = { off = true, on = true, low = true, medium = true, high = true, full = true }
local PROTOS = { any = true, tcp = true, udp = true, ah = true, esp = true, gre = true, ipv6 = true, igmp = true }

-- The arguments of each shape of rule.
local SHAPES = {
  state = { state = true, allow_no_ssh = true },
  default = { default = true, direction = true },
  logging = { logging = true },
  rule = { rule = true, direction = true, interface = true, from_ip = true, from_port = true, to_ip = true,
    to_port = true, proto = true, name = true, comment = true, delete = true, insert = true },
}
local KNOWN = {}
for _, keys in pairs(SHAPES) do
  for k in pairs(keys) do KNOWN[k] = true end
end

local UNSUPPORTED = {
  route = "the routed rules are not supported",
  log = "the logging of a rule is not supported",
  interface_out = "the routed rules are not supported",
  from_app = "the application profile is the destination one, name",
}

local obj = {
  class = "ufw",
  prefix = "OSVC_COMP_UFW_",
  description = [[
* Verify the Uncomplicated Firewall of the Debian family: its state, a default policy, its logging, or a rule
* state: enabled (active, and started at boot) or disabled; reloaded is an action, not a state, and is refused
* default: the policy (allow, deny, reject) of a direction (incoming, outgoing, routed), read from /etc/default/ufw
* logging: off, on (any level but off), low, medium, high or full, read from /etc/ufw/ufw.conf
* rule: a rule (allow, deny, limit, reject) of a direction (in by default, or out), with interface, from_ip, from_port, to_ip, to_port, proto, name (a destination application profile), comment
* A rule is read from "ufw show added", which lists the rules added, the firewall enabled or not: a rule is the one of the same direction, interface, addresses, ports, application and protocol, whatever its action
* A rule present with another action or comment is added again, ufw replacing it; a rule present is not added twice
* delete true: the rule of this action is absent, deleted by the fix
* insert: the position of a rule the fix adds, not verified on a rule present
* The addresses are compared as ufw writes them: the host bits of a network cleared, /32 and /128 dropped, 0.0.0.0/0 and ::/0 as any
* The fix enables the firewall with ufw --force enable, with no prompt
* Enabling is refused (NOK, ufw not enabled) when no rule lets ssh in, unless allow_no_ssh is true: an incoming allow or limit rule to the port 22/tcp, or to a port sshd listens on (the Port lines of /etc/ssh/sshd_config and of /etc/ssh/sshd_config.d/*.conf), a list or a range holding it, of proto tcp or any, or to the OpenSSH application profile
* The rules counted are the rules added, but the ones a rule of the run deletes, and the rules of the run, whatever their order: a rule of the run that fails to be added leaves the firewall enabled without it
* A rule restricted to a source address or an interface counts: it may still lock out the other sources
* A firewall already enabled is on target, with a warning when no rule lets ssh in
]],
  example = { rule = "allow", to_port = "22", proto = "tcp", from_ip = "192.0.2.0/24", comment = "ssh from the admin network" },
  form = {
    desc = "A rule setting the state, a default policy, the logging or a rule of the Uncomplicated Firewall. Set state, default, logging or rule.",
    inputs = {
      { id = "state", label = "State", type = "string", candidates = { "enabled", "disabled" },
        help = "The firewall enabled (active, and started at boot) or disabled." },
      { id = "allow_no_ssh", label = "Allow no ssh", type = "boolean", default = false,
        help = "With state enabled: enable the firewall even when no rule lets ssh in." },
      { id = "default", label = "Default policy", type = "string", candidates = { "allow", "deny", "reject" },
        help = "The default policy of a direction, with direction incoming, outgoing or routed." },
      { id = "logging", label = "Logging", type = "string", candidates = { "off", "on", "low", "medium", "high", "full" },
        help = "The logging level of the firewall. on is any level but off." },
      { id = "rule", label = "Rule", type = "string", candidates = { "allow", "deny", "limit", "reject" },
        help = "The action of a rule." },
      { id = "direction", label = "Direction", type = "string", candidates = { "in", "out", "incoming", "outgoing", "routed" },
        help = "in (default) or out for a rule, incoming, outgoing or routed for a default policy." },
      { id = "interface", label = "Interface", type = "string", help = "The interface of the rule, as eth0." },
      { id = "from_ip", label = "Source", type = "string", help = "The source address or network, as 192.0.2.0/24. Default: any." },
      { id = "from_port", label = "Source port", type = "string", help = "The source port, ports or range, as 123, 80,443 or 8000:8100." },
      { id = "to_ip", label = "Destination", type = "string", help = "The destination address or network. Default: any." },
      { id = "to_port", label = "Destination port", type = "string", help = "The destination port, ports or range, as 22, 80,443 or 8000:8100." },
      { id = "proto", label = "Protocol", type = "string", candidates = { "any", "tcp", "udp", "ah", "esp", "gre", "ipv6", "igmp" },
        help = "The protocol. tcp or udp for several ports. Default: any." },
      { id = "name", label = "Application profile", type = "string",
        help = "A destination application profile, as OpenSSH, instead of to_port and proto." },
      { id = "comment", label = "Comment", type = "string", help = "The comment of the rule. Not verified when not set." },
      { id = "delete", label = "Delete", type = "boolean", default = false, help = "The rule of this action is absent." },
      { id = "insert", label = "Insert at", type = "integer", help = "The position of the rule when the fix adds it, 1 the first." },
    },
  },
}

-- shape returns the shape of the rule: state, default, logging or rule.
local function shape(rule)
  for _, s in ipairs({ "state", "default", "logging", "rule" }) do
    if rule[s] ~= nil then return s end
  end
end

-- Addresses.

-- ipv4 returns the 4 bytes of an IPv4 address, nil for another string.
local function ipv4(s)
  local a, b, c, d = s:match("^(%d+)%.(%d+)%.(%d+)%.(%d+)$")
  if a == nil then return nil end
  local l = { tonumber(a), tonumber(b), tonumber(c), tonumber(d) }
  for _, n in ipairs(l) do
    if n > 255 then return nil end
  end
  return l
end

-- ipv6 returns the 8 groups of an IPv6 address, nil for another string.
local function ipv6(s)
  if not s:find("^[%x:]+$") or s:find(":::") then return nil end
  local head, tail = s, nil
  local i = s:find("::", 1, true)
  if i ~= nil then
    head, tail = s:sub(1, i - 1), s:sub(i + 2)
    if tail:find("::", 1, true) then return nil end
  end
  local function groups(part)
    local l = {}
    if part == "" then return l end
    for _, g in ipairs(text.split(part, ":")) do
      if g == "" or #g > 4 then return nil end
      l[#l + 1] = tonumber(g, 16)
    end
    return l
  end
  local h, t = groups(head), groups(tail or "")
  if h == nil or t == nil then return nil end
  local l = {}
  for _, g in ipairs(h) do l[#l + 1] = g end
  if tail ~= nil then
    if #h + #t > 7 then return nil end
    for _ = 1, 8 - #h - #t do l[#l + 1] = 0 end
  end
  for _, g in ipairs(t) do l[#l + 1] = g end
  if #l ~= 8 then return nil end
  return l
end

-- mask clears the bits after the prefix of the groups of bits bits each.
local function mask(l, bits, prefix)
  for i, v in ipairs(l) do
    local keep = prefix - (i - 1) * bits
    if keep <= 0 then
      l[i] = 0
    elseif keep < bits then
      local m = 2 ^ (bits - keep)
      l[i] = math.floor(v / m) * m
    end
  end
end

-- compress returns the groups of an IPv6 address as inet_ntop writes them:
-- the longest run of two zero groups or more as ::.
local function compress(l)
  local best, bestlen, start = nil, 1, nil
  for i = 1, 9 do
    if i <= 8 and l[i] == 0 then
      start = start or i
    elseif start ~= nil then
      if i - start > bestlen then best, bestlen = start, i - start end
      start = nil
    end
  end
  local parts = {}
  for i = 1, 8 do parts[i] = string.format("%x", l[i]) end
  if best == nil then return table.concat(parts, ":") end
  local left = table.concat(parts, ":", 1, best - 1)
  local right = table.concat(parts, ":", best + bestlen, 8)
  return left .. "::" .. right
end

-- address returns an address or a network as ufw writes it, and its family
-- (4, 6, or nil for any); nil for an invalid one.
local function address(s)
  if s == nil or s == "any" then return "any" end
  if type(s) ~= "string" then return nil end
  local ip, prefix = s:match("^([^/]+)/(%d+)$")
  if ip == nil then ip = s end
  local l, family, bits, max = ipv4(ip), 4, 8, 32
  if l == nil then
    l, family, bits, max = ipv6(ip:lower()), 6, 16, 128
  end
  if l == nil then return nil end
  prefix = prefix and tonumber(prefix) or max
  if prefix > max then return nil end
  if prefix == 0 then return "any", family end
  mask(l, bits, prefix)
  local str = family == 4 and table.concat(l, ".") or compress(l)
  if prefix < max then str = str .. "/" .. prefix end
  return str, family
end

-- ports returns the ports of the rule as ufw writes them, their count (a
-- range counting 2); nil and why for invalid ones.
local function ports(v)
  if type(v) == "number" then v = string.format("%d", v) end
  if type(v) ~= "string" or v == "" then return nil, "a port, ports or a range" end
  local n = 0
  for _, p in ipairs(text.split(v, ",")) do
    local lo, hi = p:match("^(%d+):(%d+)$")
    if lo == nil then lo = p:match("^(%d+)$") end
    if lo == nil then return nil, "ports are numbers, as 22, 80,443 or 8000:8100" end
    lo, hi = tonumber(lo), hi and tonumber(hi)
    if lo < 1 or lo > 65535 or (hi ~= nil and (hi > 65535 or hi <= lo)) then return nil, "ports are 1 to 65535, a range upwards" end
    n = n + (hi and 2 or 1)
  end
  if n > 15 then return nil, "15 ports at most" end
  return v, n
end

-- Validation.

-- The targets of the rules, to refuse the rules contradicting: the
-- settings, the rules added and the rules deleted.
local seen, present, deleted = {}, {}, {}
-- The rules of the run to add, to tell whether one lets ssh in.
local run_rules = {}

local function remember(key, value, what)
  if seen[key] ~= nil and seen[key] ~= value then
    return string.format("%s is set to %s by another rule", what, seen[key])
  end
  seen[key] = value
end

local tuple

local function validate_rule(rule)
  if not ACTIONS[rule.rule] then return "rule must be allow, deny, limit or reject" end
  if rule.direction ~= nil and rule.direction ~= "in" and rule.direction ~= "out" then
    return "direction must be in or out for a rule"
  end
  if rule.interface ~= nil and (not args.is_word(rule.interface, "%w._@-") or #rule.interface > 15) then
    return "invalid interface " .. tostring(rule.interface)
  end
  local from, ffam = address(rule.from_ip)
  if from == nil then return "invalid from_ip " .. tostring(rule.from_ip) end
  local to, tfam = address(rule.to_ip)
  if to == nil then return "invalid to_ip " .. tostring(rule.to_ip) end
  if ffam ~= nil and tfam ~= nil and ffam ~= tfam then return "from_ip and to_ip are of different families" end
  if rule.proto ~= nil and not PROTOS[rule.proto] then
    return "proto must be any, tcp, udp, ah, esp, gre, ipv6 or igmp"
  end
  local count = 0
  for _, k in ipairs({ "from_port", "to_port" }) do
    if rule[k] ~= nil then
      local p, n = ports(rule[k])
      if p == nil then return "invalid " .. k .. " " .. tostring(rule[k]) .. ": " .. n end
      count = math.max(count, n)
      if rule.proto ~= nil and rule.proto ~= "any" and rule.proto ~= "tcp" and rule.proto ~= "udp" then
        return "ports are for proto tcp or udp"
      end
    end
  end
  if count > 1 and rule.proto ~= "tcp" and rule.proto ~= "udp" then
    return "several ports or a range need proto tcp or udp"
  end
  if rule.name ~= nil then
    if type(rule.name) ~= "string" or not rule.name:find("^[%w][%w _.+-]*$") then
      return "invalid name " .. tostring(rule.name)
    end
    if rule.to_port ~= nil or rule.from_port ~= nil or rule.proto ~= nil then
      return "name is an application profile, with its ports and protocol: no to_port, from_port nor proto"
    end
  end
  if rule.comment ~= nil and (type(rule.comment) ~= "string" or rule.comment:find("['%c]")) then
    return "comment must be a string, without quote"
  end
  local err = args.check_bools(rule, { "delete" })
  if err then return err end
  local del = args.bool(rule.delete) == true
  if rule.insert ~= nil then
    if del then return "insert is for a rule to add, not to delete" end
    local n = tonumber(rule.insert)
    if n == nil or n < 1 or n ~= math.floor(n) then return "insert must be a position, 1 the first" end
  end
  local key = tuple(rule).key
  if del then
    if present[key] ~= nil and present[key].action == rule.rule then
      return "the rule " .. rule.rule .. " is added and deleted by two rules"
    end
    deleted[key .. " " .. rule.rule] = true
    return nil
  end
  if deleted[key .. " " .. rule.rule] then
    return "the rule " .. rule.rule .. " is added and deleted by two rules"
  end
  local p = present[key]
  if p ~= nil and (p.action ~= rule.rule or p.comment ~= rule.comment) then
    return string.format("the rule is set to %s, comment %s, by another rule", p.action, tostring(p.comment))
  end
  present[key] = { action = rule.rule, comment = rule.comment }
  run_rules[#run_rules + 1] = rule
end

function obj.validate(rule)
  if type(rule) ~= "table" then return "a rule is a dict" end
  local err = args.check_keys(rule, KNOWN, UNSUPPORTED)
  if err then return err end
  local s = shape(rule)
  if s == nil then return "state, default, logging or rule is mandatory" end
  for k in pairs(rule) do
    if not SHAPES[s][k] then return string.format("%s is not an argument of a %s rule: one of state, default, logging or rule a rule", k, s) end
  end
  if s == "state" then
    if rule.state == "reloaded" then return "reloaded is an action, not a state: enabled or disabled" end
    if rule.state ~= "enabled" and rule.state ~= "disabled" then return "state must be enabled or disabled" end
    err = args.check_bools(rule, { "allow_no_ssh" })
    if err then return err end
    if rule.allow_no_ssh ~= nil and rule.state ~= "enabled" then return "allow_no_ssh is for state enabled" end
    return remember("state", rule.state, "the state")
  elseif s == "default" then
    if not POLICIES[rule.default] then return "default must be allow, deny or reject" end
    if not DIRECTIONS[rule.direction] then return "direction must be incoming, outgoing or routed for a default policy" end
    return remember("default " .. rule.direction, rule.default, "the " .. rule.direction .. " policy")
  elseif s == "logging" then
    if not LEVELS[rule.logging] then return "logging must be off, on, low, medium, high or full" end
    return remember("logging", rule.logging, "the logging")
  end
  return validate_rule(rule)
end

-- Rules.

local function sorted_ports(p)
  if p == nil then return "" end
  local l = text.split(p, ",")
  table.sort(l)
  return table.concat(l, ",")
end

-- key returns the fields ufw tells a rule by, all but its action and
-- comment.
local function make_key(t)
  return table.concat({ t.direction, t.iface or "", t.from, sorted_ports(t.from_port), t.from_app or "", t.to,
    sorted_ports(t.to_port), t.to_app or "", t.proto }, "|")
end

-- tuple returns the fields of the rule as "ufw show added" shows them.
function tuple(rule)
  local t = {
    action = rule.rule,
    direction = rule.direction or "in",
    iface = rule.interface,
    from = address(rule.from_ip),
    from_port = rule.from_port and ports(rule.from_port),
    to = address(rule.to_ip),
    to_port = rule.to_port and ports(rule.to_port),
    to_app = rule.name,
    proto = rule.proto or "any",
  }
  t.key = make_key(t)
  return t
end

-- tokens returns the words of a line, the words between single quotes as
-- one.
local function tokens(line)
  local l = {}
  local i = 1
  while i <= #line do
    local c = line:sub(i, i)
    if c:find("%s") then
      i = i + 1
    elseif c == "'" then
      local j = line:find("'", i + 1, true) or (#line + 1)
      l[#l + 1] = line:sub(i + 1, j - 1)
      i = j + 1
    else
      local j = line:find("[%s']", i) or (#line + 1)
      l[#l + 1] = line:sub(i, j - 1)
      i = j
    end
  end
  return l
end

-- parse returns the fields of a line of "ufw show added", nil for a line
-- that is no rule, or a routed rule.
local function parse(line)
  local w = tokens(line)
  if w[1] ~= "ufw" or not ACTIONS[w[2]] then return nil end
  local t = { action = w[2], direction = "in", from = "any", to = "any", proto = "any" }
  local i = 3
  while i <= #w do
    local k = w[i]
    if k == "in" or k == "out" then
      t.direction = k
    elseif k == "on" then
      i = i + 1
      t.iface = w[i]
    elseif k == "log" or k == "log-all" then
      t.action = t.action .. " " .. k
    elseif k == "from" or k == "to" then
      i = i + 1
      t[k] = address(w[i]) or w[i]
      if w[i + 1] == "port" then
        t[k .. "_port"] = w[i + 2]
        i = i + 2
      elseif w[i + 1] == "app" then
        t[k .. "_app"] = w[i + 2]
        i = i + 2
      end
    elseif k == "proto" then
      i = i + 1
      t.proto = w[i]
    elseif k == "comment" then
      i = i + 1
      t.comment = w[i]
    else
      -- the simple syntax: a port and its protocol, or an application
      local p, proto = k:match("^([%d,:]+)/(%w+)$")
      if p == nil then p = k:match("^([%d,:]+)$") end
      if p ~= nil then
        t.to_port, t.proto = p, proto or "any"
      else
        t.to_app = k
      end
    end
    i = i + 1
  end
  t.line = line
  t.key = make_key(t)
  return t
end

local function output(r) return text.trim(r.stderr .. r.stdout) end

local function have_ufw()
  if cmd.which("ufw") == nil then return nil, "ufw is not installed" end
  return true
end

-- added returns the rules of "ufw show added", nil and why when it can't
-- tell.
local function added()
  local ok, err = have_ufw()
  if not ok then return nil, err end
  local r = cmd.read({ "ufw", "show", "added" })
  if r.rc ~= 0 then return nil, output(r) end
  local l = {}
  for _, line in ipairs(text.lines(r.stdout)) do
    local t = parse(line)
    if t ~= nil then l[#l + 1] = t end
  end
  return l
end

-- spec returns the words of the rule after its action, in the full syntax.
local function spec(rule, t)
  local w = { t.direction }
  if t.iface then
    w[#w + 1] = "on"
    w[#w + 1] = t.iface
  end
  w[#w + 1] = "from"
  w[#w + 1] = rule.from_ip or "any"
  if t.from_port then
    w[#w + 1] = "port"
    w[#w + 1] = t.from_port
  end
  w[#w + 1] = "to"
  w[#w + 1] = rule.to_ip or "any"
  if t.to_port then
    w[#w + 1] = "port"
    w[#w + 1] = t.to_port
  elseif t.to_app then
    w[#w + 1] = "app"
    w[#w + 1] = t.to_app
  end
  if t.proto ~= "any" then
    w[#w + 1] = "proto"
    w[#w + 1] = t.proto
  end
  return w
end

local function describe(rule, t)
  local s = string.format("ufw rule %s %s", t.action, table.concat(spec(rule, t), " "))
  if rule.comment ~= nil and rule.comment ~= "" then s = s .. " comment '" .. rule.comment .. "'" end
  return s
end

-- rule_status returns whether the rule is on target, nil and why when it
-- can't tell, the command of a fix, and a message.
local function rule_status(rule)
  local l, err = added()
  if l == nil then return nil, err end
  local t = tuple(rule)
  local label = describe(rule, t)
  local cur
  for _, x in ipairs(l) do
    if x.key == t.key then cur = x end
  end
  if args.bool(rule.delete) then
    if cur == nil or cur.action ~= t.action then return true, nil, nil, label .. " is absent" end
    local argv = { "ufw", "delete", t.action }
    for _, v in ipairs(spec(rule, t)) do argv[#argv + 1] = v end
    return false, nil, argv, label .. " is present, target absent"
  end
  local argv = { "ufw" }
  local msg
  if cur == nil then
    msg = label .. " is absent"
    if rule.insert ~= nil then
      argv[#argv + 1] = "insert"
      argv[#argv + 1] = string.format("%d", tonumber(rule.insert))
    end
  elseif cur.action ~= t.action then
    msg = string.format("%s: the rule is %s", label, cur.action)
  elseif rule.comment ~= nil and (cur.comment or "") ~= rule.comment then
    msg = string.format("%s: the comment is '%s'", label, cur.comment or "")
  else
    return true, nil, nil, label .. " is present"
  end
  argv[#argv + 1] = t.action
  for _, v in ipairs(spec(rule, t)) do argv[#argv + 1] = v end
  if rule.comment ~= nil and rule.comment ~= "" then
    argv[#argv + 1] = "comment"
    argv[#argv + 1] = rule.comment
  end
  return false, nil, argv, msg
end

-- conf returns the settings of a file of shell variables, the quotes
-- removed: {} for a missing file, nil and why for a file not read.
local function conf(path)
  if not fs.exists(path) then return {} end
  local content, err = fs.read(path)
  if content == nil then return nil, err end
  local t = {}
  for _, line in ipairs(text.lines(content)) do
    local k, v = line:match("^%s*([%w_]+)%s*=%s*(.-)%s*$")
    if k ~= nil then t[k] = (v:gsub("^[\"'](.*)[\"']$", "%1")) end
  end
  return t
end

-- SSHD_CONFIGS are the files of the configuration of sshd setting its ports.
local SSHD_CONFIG = "/etc/ssh/sshd_config"
local SSHD_CONFIG_D = "/etc/ssh/sshd_config.d/*.conf"

-- ssh_ports returns the ports sshd listens on: 22, and the ones of the
-- Port lines of its configuration.
local function ssh_ports()
  local l = { 22 }
  local files = { SSHD_CONFIG }
  for _, f in ipairs(fs.glob(SSHD_CONFIG_D) or {}) do files[#files + 1] = f end
  for _, f in ipairs(files) do
    for _, line in ipairs(text.lines(fs.read(f) or "")) do
      local n = line:match("^%s*[Pp][Oo][Rr][Tt]%s+(%d+)%s*$")
      if n ~= nil then l[#l + 1] = tonumber(n) end
    end
  end
  return l
end

-- covers returns whether the ports of a rule, as 22, 80,443 or 8000:8100,
-- hold the port.
local function covers(spec, port)
  for _, p in ipairs(text.split(spec, ",")) do
    local lo, hi = p:match("^(%d+):(%d+)$")
    if lo == nil then lo = p:match("^(%d+)$") end
    if lo ~= nil and tonumber(lo) <= port and port <= tonumber(hi or lo) then return true end
  end
  return false
end

-- lets_ssh_in returns whether the fields of a rule let ssh in.
local function lets_ssh_in(t, sshports)
  local action = (t.action or ""):match("^(%a+)")
  if action ~= "allow" and action ~= "limit" then return false end
  if t.direction ~= "in" or t.from_port ~= nil or t.from_app ~= nil then return false end
  if t.to_app ~= nil then return t.to_app == "OpenSSH" end
  if t.to_port == nil or (t.proto ~= "tcp" and t.proto ~= "any") then return false end
  for _, port in ipairs(sshports) do
    if covers(t.to_port, port) then return true end
  end
  return false
end

-- ssh_rule returns the rule letting ssh in, among the rules added but the
-- ones the run deletes and the rules of the run: nil when none, and why
-- when it can't tell.
local function ssh_rule()
  local l, err = added()
  if l == nil then return nil, err end
  local sshports = ssh_ports()
  for _, t in ipairs(l) do
    if not deleted[t.key .. " " .. t.action] and lets_ssh_in(t, sshports) then
      return "the rule added " .. t.line
    end
  end
  for _, rule in ipairs(run_rules) do
    local t = tuple(rule)
    if lets_ssh_in(t, sshports) then return "the rule of the run " .. describe(rule, t):gsub("^ufw rule ", "") end
  end
end

local function ssh_label()
  local l = {}
  for _, p in ipairs(ssh_ports()) do l[#l + 1] = string.format("%d/tcp", p) end
  return table.concat(l, ", ")
end

local function state_status(rule)
  local ok, err = have_ufw()
  if not ok then return nil, err end
  local r = cmd.read({ "ufw", "status" })
  if r.rc ~= 0 then return nil, output(r) end
  local active = r.stdout:match("Status:%s*(%a+)")
  if active == nil then return nil, "unexpected ufw status: " .. output(r) end
  local c
  c, err = conf(UFW_CONF)
  if c == nil then return nil, err end
  local boot = c.ENABLED == "yes"
  local want = rule.state == "enabled"
  local msg = string.format("ufw is %s, %s at boot, target %s", active, boot and "started" or "not started", rule.state)
  local argv = want and { "ufw", "--force", "enable" } or { "ufw", "disable" }
  local on = (active == "active") == want and boot == want
  if not want or args.bool(rule.allow_no_ssh) then return on, nil, argv, msg end
  local by
  by, err = ssh_rule()
  if err ~= nil then
    if on then return on, nil, argv, msg end
    return nil, "can't tell whether a rule lets ssh in: " .. err
  end
  if by == nil then
    local why = string.format("no rule lets ssh in (%s or the OpenSSH profile)", ssh_label())
    if on then
      log.info("warning: ufw is enabled, and %s", why)
      return on, nil, argv, msg
    end
    return false, nil, nil, msg .. ": enabling refused, " .. why .. ": add one, or set allow_no_ssh"
  end
  return on, nil, argv, msg .. ", ssh let in by " .. by
end

local function default_status(rule)
  local ok, err = have_ufw()
  if not ok then return nil, err end
  local c
  c, err = conf(DEFAULTS)
  if c == nil then return nil, err end
  local v = c["DEFAULT_" .. DIRECTIONS[rule.direction] .. "_POLICY"]
  local cur = POLICY_OF[v or ""] or v or "not set"
  local msg = string.format("ufw default %s policy is %s, target %s", rule.direction, cur, rule.default)
  return cur == rule.default, nil, { "ufw", "default", rule.default, rule.direction }, msg
end

local function logging_status(rule)
  local ok, err = have_ufw()
  if not ok then return nil, err end
  local c
  c, err = conf(UFW_CONF)
  if c == nil then return nil, err end
  local cur = c.LOGLEVEL or "not set"
  local on
  if rule.logging == "on" then
    on = LEVELS[cur] ~= nil and cur ~= "off"
  else
    on = cur == rule.logging
  end
  local msg = string.format("ufw logging is %s, target %s", cur, rule.logging)
  return on, nil, { "ufw", "logging", rule.logging }, msg
end

local STATUS = { state = state_status, default = default_status, logging = logging_status, rule = rule_status }

function obj.check(rule)
  local ok, err, _, msg = STATUS[shape(rule)](rule)
  if ok == nil then
    log.err("ufw: %s", err)
    return NOK
  end
  if not ok then
    log.err(msg)
    return NOK
  end
  log.info("%s, on target", msg)
  return OK
end

function obj.fix(rule)
  local ok, err, argv, msg = STATUS[shape(rule)](rule)
  if ok == nil then
    log.err("ufw: %s", err)
    return NOK
  end
  if ok then return OK end
  if argv == nil then
    log.err(msg)
    return NOK
  end
  local r = cmd.change(argv)
  -- ufw says an error on stdout or stderr, and exits 1
  if r.rc ~= 0 or r.stdout:find("^ERROR:") or r.stderr:find("ERROR:") then
    log.err("%s: %s: %s", msg, table.concat(argv, " "), output(r))
    return NOK
  end
  log.info("%s: %s", msg, table.concat(argv, " "))
  return OK
end

-- Tests.

local HEAD = "Added user rules (see 'ufw status' for running firewall):\n"
local SHOWN = HEAD .. [[
ufw limit 22/tcp
ufw allow in on eth0 from 10.0.0.0/8 to any port 80,443 proto tcp comment 'web lan'
ufw reject out 25
ufw deny from 192.0.2.1
ufw route allow in on eth0 out on eth1
ufw allow 'WWW Full'
ufw allow from 10.0.0.0/8 to any app OpenSSH
ufw allow in on eth1 log from 10.9.0.0/16
ufw allow to any proto gre
ufw allow from 2001:db8::/64 to any port 25
ufw allow 9000 comment 'b'
ufw allow out on eth1 to any port 9002 proto tcp
ufw deny in on eth0 to 192.0.2.10 port 8000:8100 proto udp
ufw allow from 192.0.2.0/24 port 123 proto udp
]]
local NONE = HEAD .. "(None)\n"

local function added_with(s) return { ["ufw show added"] = { stdout = s } } end

local function shown(extra)
  local t = added_with(SHOWN)
  for k, v in pairs(extra or {}) do t[k] = v end
  return t
end

local UFW_CONF_ON = "# /etc/ufw/ufw.conf\n\nENABLED=yes\n\nLOGLEVEL=low\n"
local UFW_CONF_OFF = "ENABLED=no\nLOGLEVEL=off\n"
local DEFAULTS_DEB = [[
IPV6=yes
DEFAULT_INPUT_POLICY="DROP"
DEFAULT_OUTPUT_POLICY="ACCEPT"
DEFAULT_FORWARD_POLICY="DROP"
DEFAULT_APPLICATION_POLICY="SKIP"
]]
local CONFS = { [UFW_CONF] = UFW_CONF_ON, [DEFAULTS] = DEFAULTS_DEB }
local ACTIVE = { ["ufw status"] = { stdout = "Status: active\n\nTo   Action   From\n" } }
local INACTIVE = { ["ufw status"] = { stdout = "Status: inactive\n" } }
local UFW = { ufw = "/usr/sbin/ufw" }
local SSH22 = HEAD .. "ufw allow 22/tcp\n"

-- with_added returns the answers of the commands, ufw show added answering
-- the rules.
local function with_added(base, rules, extra)
  local t = { ["ufw show added"] = { stdout = rules } }
  for k, v in pairs(base) do t[k] = v end
  for k, v in pairs(extra or {}) do t[k] = v end
  return t
end

local function fix(t)
  t.action = "fix"
  return t
end

local function rule_test(name, rule, want, extra)
  local t = { name = name, exec = shown(), paths = UFW, rule = rule, want = want }
  for k, v in pairs(extra or {}) do t[k] = v end
  return t
end

obj.tests = {
  -- rules, check
  rule_test("a port rule in the simple syntax", { rule = "limit", to_port = 22, proto = "tcp" }, OK,
    { want_out = "ufw rule limit in from any to any port 22 proto tcp is present, on target" }),
  rule_test("the port as a string", { rule = "limit", to_port = "22", proto = "tcp", direction = "in" }, OK),
  rule_test("another action", { rule = "allow", to_port = 22, proto = "tcp" }, NOK,
    { want_out = "the rule is limit" }),
  rule_test("another protocol is another rule", { rule = "limit", to_port = 22 }, NOK,
    { want_out = "ufw rule limit in from any to any port 22 is absent" }),
  rule_test("the full syntax, an interface and a comment", {
    rule = "allow", interface = "eth0", from_ip = "10.0.0.0/8", to_port = "80,443", proto = "tcp", comment = "web lan" }, OK),
  rule_test("the ports in another order", {
    rule = "allow", interface = "eth0", from_ip = "10.0.0.0/8", to_port = "443,80", proto = "tcp" }, OK),
  rule_test("the comment not set is not verified", {
    rule = "allow", interface = "eth0", from_ip = "10.0.0.0/8", to_port = "80,443", proto = "tcp" }, OK),
  rule_test("another comment", {
    rule = "allow", interface = "eth0", from_ip = "10.0.0.0/8", to_port = "80,443", proto = "tcp", comment = "web" }, NOK,
    { want_out = "the comment is 'web lan'" }),
  rule_test("no comment wanted", { rule = "allow", to_port = 9000, comment = "" }, NOK, { want_out = "the comment is 'b'" }),
  rule_test("the network as given, its host bits set", {
    rule = "allow", interface = "eth0", from_ip = "10.1.2.3/8", to_port = "80,443", proto = "tcp" }, OK),
  rule_test("another interface", {
    rule = "allow", interface = "eth1", from_ip = "10.0.0.0/8", to_port = "80,443", proto = "tcp" }, NOK),
  rule_test("an outgoing rule", { rule = "reject", direction = "out", to_port = 25 }, OK),
  rule_test("an incoming rule is not the outgoing one", { rule = "reject", to_port = 25 }, NOK),
  rule_test("a source address, /32", { rule = "deny", from_ip = "192.0.2.1/32" }, OK),
  rule_test("an application profile with a space", { rule = "allow", name = "WWW Full" }, OK),
  rule_test("an application profile and a source", { rule = "allow", name = "OpenSSH", from_ip = "10.0.0.0/8" }, OK),
  rule_test("an application profile, from any", { rule = "allow", name = "OpenSSH" }, NOK, { want_out = "is absent" }),
  rule_test("a protocol alone", { rule = "allow", proto = "gre" }, OK),
  rule_test("an IPv6 network written long", { rule = "allow", from_ip = "2001:0DB8:0:0:0::1/64", to_port = 25 }, OK),
  rule_test("a rule logging is not on target", { rule = "allow", interface = "eth1", from_ip = "10.9.0.0/16" }, NOK,
    { want_out = "the rule is allow log" }),
  rule_test("an outgoing rule on an interface", { rule = "allow", direction = "out", interface = "eth1", to_port = 9002, proto = "tcp" }, OK),
  rule_test("a destination and a range", { rule = "deny", interface = "eth0", to_ip = "192.0.2.10", to_port = "8000:8100", proto = "udp" }, OK),
  rule_test("a source port", { rule = "allow", from_ip = "192.0.2.0/24", from_port = 123, proto = "udp" }, OK),
  rule_test("a source port is not a destination port", { rule = "allow", from_ip = "192.0.2.0/24", to_port = 123, proto = "udp" }, NOK),
  rule_test("0.0.0.0/0 is any", { rule = "allow", from_ip = "0.0.0.0/0", proto = "gre" }, OK),
  rule_test("a routed rule is not a rule", { rule = "allow", direction = "in", interface = "eth0" }, NOK),
  rule_test("delete, absent", { rule = "allow", to_port = 8080, delete = true }, OK, { want_out = "is absent, on target" }),
  rule_test("delete, of another action", { rule = "allow", to_port = 22, proto = "tcp", delete = "yes" }, OK),
  rule_test("delete, present", { rule = "deny", from_ip = "192.0.2.1", delete = true }, NOK,
    { want_out = "ufw rule deny in from 192.0.2.1 to any is present, target absent" }),
  {
    name = "no rule added",
    exec = added_with(NONE), paths = UFW,
    rule = { rule = "allow", to_port = 22, proto = "tcp" }, want = NOK, want_out = "is absent",
  },
  {
    name = "ufw not installed",
    paths = { ufw = "" },
    rule = { rule = "allow", to_port = 22, proto = "tcp" }, want = NOK, want_out = "ufw is not installed",
  },
  {
    name = "ufw show added fails",
    exec = { ["ufw show added"] = { rc = 1, stderr = "ERROR: You need to be root to run this script\n" } },
    rule = { rule = "allow", to_port = 22 }, want = NOK, want_out = "You need to be root",
  },

  -- state, default, logging, check
  { name = "enabled", exec = with_added(ACTIVE, SSH22), files = CONFS, rule = { state = "enabled" }, want = OK,
    want_out = "ufw is active, started at boot, target enabled, ssh let in by the rule added ufw allow 22/tcp, on target" },
  { name = "enabled, inactive", exec = with_added(INACTIVE, SSH22), files = CONFS, rule = { state = "enabled" }, want = NOK,
    want_out = "ufw is inactive, started at boot, target enabled" },
  { name = "enabled, not at boot", exec = with_added(ACTIVE, SSH22), files = { [UFW_CONF] = UFW_CONF_OFF }, rule = { state = "enabled" }, want = NOK },
  { name = "enabled, no rule lets ssh in: a warning only", exec = with_added(ACTIVE, NONE), files = CONFS, rule = { state = "enabled" },
    want = OK, want_out = { "warning: ufw is enabled, and no rule lets ssh in (22/tcp or the OpenSSH profile)", "on target" } },
  { name = "enabled, the rules unreadable: no warning", exec = ACTIVE, files = CONFS, rule = { state = "enabled" }, want = OK },
  { name = "inactive, the rules unreadable", exec = INACTIVE, files = CONFS, rule = { state = "enabled" }, want = NOK,
    want_out = "can't tell whether a rule lets ssh in" },
  { name = "inactive, no rule lets ssh in", exec = with_added(INACTIVE, NONE), files = CONFS, rule = { state = "enabled" }, want = NOK,
    want_out = "enabling refused, no rule lets ssh in (22/tcp or the OpenSSH profile): add one, or set allow_no_ssh" },
  { name = "inactive, a deny rule of the port 22 does not count", exec = with_added(INACTIVE, HEAD .. "ufw deny 22/tcp\nufw allow 22/udp\nufw allow out 22/tcp\nufw allow from 192.0.2.1 port 22 proto tcp\n"),
    files = CONFS, rule = { state = "enabled" }, want = NOK, want_out = "enabling refused" },
  { name = "inactive, a rule of a range and a source counts", exec = with_added(INACTIVE, HEAD .. "ufw limit from 192.0.2.0/24 to any port 20:25,80 proto tcp\n"),
    files = CONFS, rule = { state = "enabled" }, want = NOK, want_out = "ssh let in by the rule added ufw limit from 192.0.2.0/24" },
  { name = "inactive, the OpenSSH profile counts", exec = with_added(INACTIVE, HEAD .. "ufw allow in on eth0 to any app OpenSSH\n"),
    files = CONFS, rule = { state = "enabled" }, want = NOK, want_out = "ssh let in by the rule added ufw allow in on eth0 to any app OpenSSH" },
  { name = "inactive, a custom sshd port not let in", exec = with_added(INACTIVE, HEAD .. "ufw allow 2222/tcp\n"),
    files = { [UFW_CONF] = UFW_CONF_OFF, ["/etc/ssh/sshd_config"] = "#Port 22\nPort 2200\n", ["/etc/ssh/sshd_config.d/local.conf"] = "Port 2201\n" },
    rule = { state = "enabled" }, want = NOK, want_out = "no rule lets ssh in (22/tcp, 2200/tcp, 2201/tcp or the OpenSSH profile)" },
  { name = "inactive, a custom sshd port let in", exec = with_added(INACTIVE, HEAD .. "ufw allow 2201\n"),
    files = { [UFW_CONF] = UFW_CONF_OFF, ["/etc/ssh/sshd_config"] = "Port 2200\n", ["/etc/ssh/sshd_config.d/local.conf"] = "port 2201\n" },
    rule = { state = "enabled" }, want = NOK, want_out = "ssh let in by the rule added ufw allow 2201" },
  { name = "inactive, a rule of the run lets ssh in", exec = with_added(INACTIVE, NONE), files = CONFS, paths = UFW,
    rules = { { rule = "allow", to_port = 22, proto = "tcp", from_ip = "192.0.2.0/24" }, { state = "enabled" } }, want = NOK,
    want_out = "ssh let in by the rule of the run allow in from 192.0.2.0/24 to any port 22 proto tcp" },
  { name = "inactive, the rule added deleted by the run", exec = with_added(INACTIVE, SSH22), files = CONFS,
    rules = { { state = "enabled" }, { rule = "allow", to_port = 22, proto = "tcp", delete = true } }, want = NOK,
    want_out = "enabling refused" },
  { name = "allow_no_ssh not a boolean", rule = { state = "enabled", allow_no_ssh = "sure" }, want = NOK, want_out = "allow_no_ssh must be a boolean" },
  { name = "allow_no_ssh with state disabled", rule = { state = "disabled", allow_no_ssh = true }, want = NOK, want_out = "allow_no_ssh is for state enabled" },
  { name = "disabled", exec = INACTIVE, files = { [UFW_CONF] = UFW_CONF_OFF }, rule = { state = "disabled" }, want = OK },
  { name = "disabled, the configuration missing", exec = INACTIVE, rule = { state = "disabled" }, want = OK },
  { name = "status fails", exec = { ["ufw status"] = { rc = 1, stderr = "ERROR: problem running iptables\n" } },
    rule = { state = "enabled" }, want = NOK, want_out = "problem running iptables" },
  { name = "default incoming", paths = UFW, files = CONFS, rule = { default = "deny", direction = "incoming" }, want = OK,
    want_out = "ufw default incoming policy is deny, target deny, on target" },
  { name = "default outgoing", paths = UFW, files = CONFS, rule = { default = "deny", direction = "outgoing" }, want = NOK,
    want_out = "ufw default outgoing policy is allow, target deny" },
  { name = "default routed", paths = UFW, files = CONFS, rule = { default = "reject", direction = "routed" }, want = NOK,
    want_out = "routed policy is deny" },
  { name = "default not set", paths = UFW, files = { [DEFAULTS] = "IPV6=yes\n" }, rule = { default = "deny", direction = "incoming" },
    want = NOK, want_out = "policy is not set" },
  { name = "logging low", paths = UFW, files = CONFS, rule = { logging = "low" }, want = OK },
  { name = "logging on", paths = UFW, files = CONFS, rule = { logging = "on" }, want = OK },
  { name = "logging on, off", paths = UFW, files = { [UFW_CONF] = UFW_CONF_OFF }, rule = { logging = "on" }, want = NOK,
    want_out = "ufw logging is off, target on" },
  { name = "logging high", paths = UFW, files = CONFS, rule = { logging = "high" }, want = NOK },
  { name = "logging not set", paths = UFW, files = { [UFW_CONF] = "ENABLED=no\n" }, rule = { logging = "off" }, want = NOK,
    want_out = "ufw logging is not set" },

  -- invalid rules
  { name = "not a dict", rule = "allow 22", want = NOK, want_out = "a rule is a dict" },
  { name = "nothing", rule = { comment = "x" }, want = NOK, want_out = "state, default, logging or rule is mandatory" },
  { name = "reloaded", rule = { state = "reloaded" }, want = NOK, want_out = "reloaded is an action" },
  { name = "an unknown state", rule = { state = "on" }, want = NOK, want_out = "state must be enabled or disabled" },
  { name = "two shapes", rule = { state = "enabled", logging = "on" }, want = NOK, want_out = "logging is not an argument of a state rule" },
  { name = "a rule argument with a policy", rule = { default = "deny", direction = "incoming", to_port = 22 }, want = NOK,
    want_out = "to_port is not an argument of a default rule" },
  { name = "a policy without direction", rule = { default = "deny" }, want = NOK, want_out = "direction must be incoming" },
  { name = "a policy of direction in", rule = { default = "deny", direction = "in" }, want = NOK, want_out = "direction must be incoming" },
  { name = "an unknown policy", rule = { default = "limit", direction = "incoming" }, want = NOK, want_out = "default must be" },
  { name = "an unknown level", rule = { logging = "debug" }, want = NOK, want_out = "logging must be" },
  { name = "an unknown action", rule = { rule = "accept", to_port = 22 }, want = NOK, want_out = "rule must be allow" },
  { name = "a rule of direction incoming", rule = { rule = "allow", direction = "incoming" }, want = NOK, want_out = "direction must be in or out" },
  { name = "an invalid interface", rule = { rule = "allow", interface = "-eth0" }, want = NOK, want_out = "invalid interface" },
  { name = "an invalid address", rule = { rule = "allow", from_ip = "192.0.2.256" }, want = NOK, want_out = "invalid from_ip" },
  { name = "a host name", rule = { rule = "allow", to_ip = "example.com" }, want = NOK, want_out = "invalid to_ip" },
  { name = "an invalid prefix", rule = { rule = "allow", from_ip = "10.0.0.0/33" }, want = NOK, want_out = "invalid from_ip" },
  { name = "an invalid IPv6", rule = { rule = "allow", from_ip = "2001:db8::1::2" }, want = NOK, want_out = "invalid from_ip" },
  { name = "two families", rule = { rule = "allow", from_ip = "10.0.0.1", to_ip = "2001:db8::1" }, want = NOK, want_out = "different families" },
  { name = "a service name as port", rule = { rule = "allow", to_port = "ssh" }, want = NOK, want_out = "ports are numbers" },
  { name = "port 0", rule = { rule = "allow", to_port = 0 }, want = NOK, want_out = "ports are 1 to 65535" },
  { name = "a range downwards", rule = { rule = "allow", to_port = "200:100", proto = "tcp" }, want = NOK, want_out = "a range upwards" },
  { name = "several ports without proto", rule = { rule = "allow", to_port = "80,443" }, want = NOK, want_out = "need proto tcp or udp" },
  { name = "a range of proto any", rule = { rule = "allow", to_port = "8000:8100", proto = "any" }, want = NOK, want_out = "need proto tcp or udp" },
  { name = "16 ports", rule = { rule = "allow", to_port = "1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16", proto = "tcp" }, want = NOK, want_out = "15 ports at most" },
  { name = "a port of proto gre", rule = { rule = "allow", to_port = 22, proto = "gre" }, want = NOK, want_out = "ports are for proto tcp or udp" },
  { name = "an unknown proto", rule = { rule = "allow", proto = "icmp" }, want = NOK, want_out = "proto must be" },
  { name = "an application and a port", rule = { rule = "allow", name = "OpenSSH", to_port = 22 }, want = NOK, want_out = "name is an application profile" },
  { name = "an invalid application", rule = { rule = "allow", name = "Open'SSH" }, want = NOK, want_out = "invalid name" },
  { name = "a comment with a quote", rule = { rule = "allow", to_port = 22, comment = "it's" }, want = NOK, want_out = "without quote" },
  { name = "delete not a boolean", rule = { rule = "allow", to_port = 22, delete = "maybe" }, want = NOK, want_out = "delete must be a boolean" },
  { name = "insert a rule to delete", rule = { rule = "allow", to_port = 22, delete = true, insert = 1 }, want = NOK, want_out = "insert is for a rule to add" },
  { name = "insert 0", rule = { rule = "allow", to_port = 22, insert = 0 }, want = NOK, want_out = "insert must be a position" },
  { name = "a routed rule", rule = { rule = "allow", route = true }, want = NOK, want_out = "route is not supported" },
  { name = "an unknown argument", rule = { rule = "allow", port = 22 }, want = NOK, want_out = "unknown argument port" },
  { name = "two states", rules = { { state = "enabled" }, { state = "disabled" } }, want = NOK, want_out = "the state is set to enabled by another rule" },
  { name = "two policies of a direction", rules = { { default = "deny", direction = "incoming" }, { default = "allow", direction = "incoming" } },
    want = NOK, want_out = "the incoming policy is set to deny" },
  { name = "a rule of two actions", rules = { { rule = "allow", to_port = 22, proto = "tcp" }, { rule = "limit", to_port = "22", proto = "tcp" } },
    want = NOK, want_out = "the rule is set to allow, comment nil, by another rule" },
  { name = "a rule added and deleted", rules = { { rule = "allow", to_port = 22, proto = "tcp" }, { rule = "allow", to_port = "22", proto = "tcp", delete = true } },
    want = NOK, want_out = "the rule allow is added and deleted by two rules" },
  {
    name = "a rule deleted and another action added agree",
    exec = shown(), paths = UFW,
    rules = { { rule = "allow", to_port = 22, proto = "tcp", delete = true }, { rule = "limit", to_port = 22, proto = "tcp" } }, want = OK,
  },

  -- fix
  fix {
    name = "fix adds a rule, in the full syntax",
    exec = shown({ ["ufw allow in from 192.0.2.0/24 to any port 22 proto tcp comment admin"] = { stdout = "Rules updated\n" } }),
    rule = { rule = "allow", from_ip = "192.0.2.0/24", to_port = 22, proto = "tcp", comment = "admin" }, want = OK,
    want_ran = { "ufw show added", "ufw allow in from 192.0.2.0/24 to any port 22 proto tcp comment admin" },
  },
  fix {
    name = "fix adds a rule then on target",
    exec = {
      ["ufw show added"] = { { stdout = NONE }, { stdout = HEAD .. "ufw allow 22/tcp\n" } },
      ["ufw allow in from any to any port 22 proto tcp"] = { stdout = "Rules updated\nRules updated (v6)\n" },
    },
    rules = { { rule = "allow", to_port = 22, proto = "tcp" }, { rule = "allow", to_port = "22", proto = "tcp" } }, want = OK,
    want_ran = { "ufw allow in from any to any port 22 proto tcp", "ufw show added" },
  },
  fix {
    name = "fix inserts a rule absent",
    exec = shown({ ["ufw insert 1 deny in from 198.51.100.1 to any"] = { stdout = "Rule inserted\n" } }),
    rule = { rule = "deny", from_ip = "198.51.100.1", insert = 1 }, want = OK,
    want_ran = { "ufw insert 1 deny in from 198.51.100.1 to any" },
  },
  fix {
    name = "fix changes the action of a rule present, not inserted",
    exec = shown({ ["ufw allow in from any to any port 22 proto tcp"] = { stdout = "Rule updated\n" } }),
    rule = { rule = "allow", to_port = 22, proto = "tcp", insert = 1 }, want = OK,
    want_ran = { "ufw allow in from any to any port 22 proto tcp" },
    want_not_ran = { "ufw insert" },
  },
  fix {
    name = "fix adds an application rule",
    exec = shown({ ["ufw allow out on eth0 from any to 192.0.2.7 app WWW Full"] = { stdout = "Rules updated\n" } }),
    rule = { rule = "allow", direction = "out", interface = "eth0", to_ip = "192.0.2.7", name = "WWW Full" }, want = OK,
    want_ran = { "ufw allow out on eth0 from any to 192.0.2.7 app WWW Full" },
  },
  fix {
    name = "fix removes a comment",
    exec = shown({ ["ufw allow in from any to any port 9000"] = { stdout = "Rule updated\n" } }),
    rule = { rule = "allow", to_port = 9000, comment = "" }, want = OK,
    want_ran = { "ufw allow in from any to any port 9000" },
  },
  fix {
    name = "fix deletes a rule",
    exec = shown({ ["ufw delete reject out from any to any port 25"] = { stdout = "Rule deleted\nRule deleted (v6)\n" } }),
    rule = { rule = "reject", direction = "out", to_port = 25, delete = true }, want = OK,
    want_ran = { "ufw delete reject out from any to any port 25" },
  },
  fix {
    name = "fix on target changes nothing",
    exec = shown(),
    rules = { { rule = "limit", to_port = 22, proto = "tcp" }, { rule = "allow", to_port = 8080, delete = true } }, want = OK,
    want_not_ran = { "ufw limit", "ufw allow", "ufw delete" },
  },
  fix {
    name = "fix fails",
    exec = shown({ ["ufw insert 99 allow in from any to any port 8080"] = { rc = 1, stdout = "ERROR: Invalid position '99'\n" } }),
    rule = { rule = "allow", to_port = 8080, insert = 99 }, want = NOK,
    want_out = "Invalid position '99'",
  },
  fix {
    name = "fix enables the firewall without prompt",
    exec = {
      ["ufw show added"] = { stdout = SSH22 },
      ["ufw status"] = { stdout = "Status: inactive\n" },
      ["ufw --force enable"] = { stdout = "Firewall is active and enabled on system startup\n", files = { [UFW_CONF] = UFW_CONF_ON } },
    },
    files = { [UFW_CONF] = UFW_CONF_OFF },
    rule = { state = "enabled" }, want = OK,
    want_ran = { "ufw --force enable" },
  },
  fix {
    name = "fix refuses to enable the firewall with no rule letting ssh in",
    exec = with_added(INACTIVE, HEAD .. "ufw deny 22/tcp\n"), files = { [UFW_CONF] = UFW_CONF_OFF },
    rule = { state = "enabled" }, want = NOK,
    want_out = "enabling refused", want_not_ran = { "ufw --force" },
  },
  fix {
    name = "fix enables the firewall, allow_no_ssh",
    exec = with_added(INACTIVE, NONE, { ["ufw --force enable"] = { stdout = "Firewall is active and enabled on system startup\n" } }),
    files = { [UFW_CONF] = UFW_CONF_OFF },
    rule = { state = "enabled", allow_no_ssh = true }, want = OK,
    want_ran = { "ufw --force enable" }, want_not_ran = { "ufw show" },
  },
  fix {
    name = "fix enables the firewall before the rule of the run letting ssh in",
    exec = with_added(INACTIVE, NONE, {
      ["ufw --force enable"] = { stdout = "Firewall is active and enabled on system startup\n" },
      ["ufw limit in from any to any app OpenSSH"] = { stdout = "Rules updated\n" },
    }),
    files = { [UFW_CONF] = UFW_CONF_OFF },
    rules = { { state = "enabled" }, { rule = "limit", name = "OpenSSH" } }, want = OK,
    want_ran = { "ufw --force enable", "ufw limit in from any to any app OpenSSH" },
    want_out = "ssh let in by the rule of the run limit in from any to any app OpenSSH",
  },
  fix {
    name = "fix enables the firewall after the rule of the run letting ssh in",
    exec = with_added(INACTIVE, NONE, {
      ["ufw --force enable"] = { stdout = "Firewall is active and enabled on system startup\n" },
      ["ufw allow in from any to any port 22 proto tcp"] = { stdout = "Rules updated\n" },
    }),
    files = { [UFW_CONF] = UFW_CONF_OFF },
    rules = { { rule = "allow", to_port = 22, proto = "tcp" }, { state = "enabled" } }, want = OK,
    want_ran = { "ufw allow in from any to any port 22 proto tcp", "ufw --force enable" },
  },
  fix {
    name = "fix disables the firewall",
    exec = {
      ["ufw status"] = { stdout = "Status: active\n" },
      ["ufw disable"] = { stdout = "Firewall stopped and disabled on system startup\n", files = { [UFW_CONF] = UFW_CONF_OFF } },
    },
    files = CONFS,
    rule = { state = "disabled" }, want = OK,
    want_ran = { "ufw disable" },
  },
  fix {
    name = "fix sets a default policy",
    paths = UFW, files = CONFS,
    exec = { ["ufw default deny outgoing"] = { stdout = "Default outgoing policy changed to 'deny'\n" } },
    rule = { default = "deny", direction = "outgoing" }, want = OK,
    want_ran = { "ufw default deny outgoing" },
  },
  fix {
    name = "fix sets the logging",
    paths = UFW, files = { [UFW_CONF] = UFW_CONF_OFF },
    exec = { ["ufw logging on"] = { stdout = "Logging enabled\n" } },
    rule = { logging = "on" }, want = OK,
    want_ran = { "ufw logging on" },
  },
  fix {
    name = "fix on target, the logging",
    paths = UFW, files = CONFS,
    rule = { logging = "low" }, want = OK,
    want_not_ran = { "ufw" },
  },
  fix {
    name = "fix fails with an error on stdout",
    paths = UFW, files = CONFS,
    exec = { ["ufw default reject routed"] = { rc = 0, stdout = "ERROR: problem running ufw-init\n" } },
    rule = { default = "reject", direction = "routed" }, want = NOK,
    want_out = "problem running ufw-init",
  },
}

return obj
