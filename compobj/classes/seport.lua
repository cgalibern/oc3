-- seport: the SELinux type of network ports, as semanage port defines
-- them: the definitions of the policy, and the local ones over them.
local text = require("text")
local args = require("args")

local ENFORCE = "/sys/fs/selinux/enforce"
local PROTOS = { tcp = true, udp = true, sctp = true, dccp = true }
local LIST = { "semanage", "port", "-l", "-n" }
local LIST_LOCAL = { "semanage", "port", "-l", "-C", "-n" }

local obj = {
  class = "seport",
  prefix = "OSVC_COMP_SEPORT_",
  description = [[
* Verify the SELinux type of network ports, a port or a range of ports a definition (semanage port, policycoreutils-python-utils)
* present: the ports are of the type, by a definition of the policy or a local one; the fix adds a local definition (semanage port -a), or modifies the one of the same port or range (semanage port -m), which overrides a definition of the policy
* A port is of the type of the narrowest definition holding it, as the kernel reads them: a port inside a range is of the type of the range unless a narrower definition says otherwise; a range is on target when all its ports are of the type
* absent: no port is of the type; the fix deletes the local definition of the same port or range (semanage port -d). A definition of the policy can't be deleted: the rule stays NOK, a present rule of another type overrides it
* semanage reloads the policy after each change
* On a host where SELinux is disabled, NOK, or NA with ignore_selinux_state
]],
  example = { ports = "8080,8081", proto = "tcp", setype = "http_port_t", state = "present" },
  form = {
    desc = "A rule setting the SELinux type of network ports.",
    inputs = {
      { id = "ports", label = "Ports", type = "string", mandatory = true,
        help = "A port, a range of ports as 8000-8010, or a comma-separated list of them, as 8080,8081,9000-9010." },
      { id = "proto", label = "Protocol", type = "string", mandatory = true, default = "tcp",
        candidates = { "tcp", "udp", "sctp", "dccp" },
        help = "The protocol of the ports." },
      { id = "setype", label = "SELinux type", type = "string", mandatory = true,
        help = "The SELinux port type, as http_port_t." },
      { id = "state", label = "State", type = "string", mandatory = true, default = "present",
        candidates = { "present", "absent" },
        help = "present: the ports are of the type. absent: no port is of the type, the local definitions of the same ports deleted." },
      { id = "reload", label = "Reload", type = "boolean", default = true,
        help = "semanage reloads the policy after each change. Only true is supported." },
      { id = "ignore_selinux_state", label = "Ignore SELinux state", type = "boolean", default = false,
        help = "On a host where SELinux is disabled, the rule is not applicable (NA) instead of NOK." },
    },
  },
}

local KNOWN = { ports = true, proto = true, setype = true, state = true, reload = true, ignore_selinux_state = true }

-- parse_item returns the port or range of s as {lo, hi}, nil when s is no
-- port nor range of ports.
local function parse_item(s)
  s = text.trim(s)
  local lo, hi = s:match("^(%d+)%s*%-%s*(%d+)$")
  if lo == nil then
    lo = s:match("^(%d+)$")
    hi = lo
  end
  if lo == nil or #lo > 5 or #hi > 5 then return nil end
  lo, hi = tonumber(lo), tonumber(hi)
  if lo < 1 or hi > 65535 or lo > hi then return nil end
  return { lo = lo, hi = hi }
end

-- key returns the port or range as semanage writes it: 80, or 5900-5983.
local function key(it)
  if it.lo == it.hi then return tostring(it.lo) end
  return it.lo .. "-" .. it.hi
end

-- parse_ports returns the ports and ranges of the ports argument, without
-- duplicates, nil and why when one is invalid.
local function parse_ports(v)
  local strs = {}
  local function add(x)
    if type(x) == "number" then
      if x ~= math.floor(x) then return false end
      strs[#strs + 1] = string.format("%d", x)
    elseif type(x) == "string" then
      for _, s in ipairs(text.split(x, ",")) do strs[#strs + 1] = s end
    else
      return false
    end
    return true
  end
  if type(v) == "table" then
    for _, x in ipairs(v) do
      if not add(x) then return nil, "invalid ports: a port, a range or a list of them" end
    end
  elseif v == nil then
    return nil, "ports is mandatory: a port, a range or a list of them"
  elseif not add(v) then
    return nil, "invalid ports: a port, a range or a list of them"
  end
  local l, seen = {}, {}
  for _, s in ipairs(strs) do
    local it = parse_item(s)
    if it == nil then return nil, "invalid port " .. text.trim(s) .. ": a port 1-65535, or a range as 8000-8010" end
    if not seen[key(it)] then
      seen[key(it)] = true
      l[#l + 1] = it
    end
  end
  if #l == 0 then return nil, "ports is mandatory" end
  return l
end

-- claims, the state and type each rule of the run asks of a port or range,
-- by protocol and port: two rules contradicting each other are refused.
local claims = {}

function obj.validate(rule)
  if type(rule) ~= "table" then return "a rule is a dict" end
  local err = args.check_keys(rule, KNOWN)
  if err then return err end
  err = args.check_bools(rule, { "reload", "ignore_selinux_state" })
  if err then return err end
  if args.bool(rule.reload) == false then
    return "reload false is not supported: a definition the running policy has not loaded is no compliance, and a check reads the policy store only"
  end
  if rule.proto == nil then return "proto is mandatory: tcp, udp, sctp or dccp" end
  if not PROTOS[rule.proto] then return "proto must be tcp, udp, sctp or dccp" end
  if rule.setype == nil then return "setype is mandatory" end
  if not args.is_word(rule.setype, "%w_") then return "invalid setype " .. tostring(rule.setype) end
  local state = rule.state or "present"
  if state ~= "present" and state ~= "absent" then return "state must be present or absent" end
  local items
  items, err = parse_ports(rule.ports)
  if items == nil then return err end
  for _, it in ipairs(items) do
    local k = rule.proto .. "/" .. key(it)
    local c = claims[k]
    if c ~= nil then
      if state == "present" and c.state == "present" and c.setype ~= rule.setype then
        return string.format("port %s is %s in another rule", k, c.setype)
      end
      if state ~= c.state and c.setype == rule.setype then
        return string.format("port %s is %s %s in another rule", k, c.state, c.setype)
      end
    end
    if c == nil or state == "present" then claims[k] = { state = state, setype = rule.setype } end
  end
end

local function output(r) return text.trim(r.stderr .. r.stdout) end

-- db, the port definitions, loaded once and again after a change: by
-- protocol, a list of {lo, hi, type, lcl}, lcl for a local definition;
-- keys, the definitions by "proto/key".
local db, db_err

local function read_list(argv)
  local r = cmd.read(argv)
  if r.rc == 127 then return nil, "semanage is not installed (policycoreutils-python-utils)" end
  if r.rc ~= 0 then return nil, table.concat(argv, " ", 1, #argv - 1) .. ": " .. output(r) end
  -- http_port_t                    tcp      8008, 8009, 8443, 80, 81, 443
  local l = {}
  for _, line in ipairs(text.lines(r.stdout)) do
    local t, proto, list = line:match("^(%S+)%s+(%S+)%s+(.-)%s*$")
    if t ~= nil and PROTOS[proto] then
      for _, s in ipairs(text.split(list, ",")) do
        local it = parse_item(s)
        if it ~= nil then l[#l + 1] = { proto = proto, lo = it.lo, hi = it.hi, type = t } end
      end
    end
  end
  return l
end

local function load()
  if db ~= nil or db_err ~= nil then return db, db_err end
  local all, err = read_list(LIST)
  if all == nil then
    db_err = err
    return nil, err
  end
  local lcl
  lcl, err = read_list(LIST_LOCAL)
  if lcl == nil then
    db_err = err
    return nil, err
  end
  local d = { keys = {} }
  local function put(e, is_local)
    local k = e.proto .. "/" .. key(e)
    local cur = d.keys[k]
    if cur == nil then
      cur = { lo = e.lo, hi = e.hi, type = e.type, lcl = is_local }
      d.keys[k] = cur
      d[e.proto] = d[e.proto] or {}
      table.insert(d[e.proto], cur)
    elseif is_local then
      -- a local definition overrides the one of the policy of the same
      -- port, both listed when semanage does
      cur.type, cur.lcl = e.type, true
    end
  end
  for _, e in ipairs(all) do put(e, false) end
  for _, e in ipairs(lcl) do put(e, true) end
  db = d
  return db
end

local function invalidate() db, db_err = nil, nil end

-- narrower returns whether the definition a comes before b in the policy:
-- the narrowest range first, then the lowest, as the kernel matches ports.
local function narrower(a, b)
  local wa, wb = a.hi - a.lo, b.hi - b.lo
  if wa ~= wb then return wa < wb end
  return a.lo < b.lo
end

-- resolve returns the definition the type of the ports comes from (the
-- narrowest holding them all, nil when none does), and the narrower
-- definitions of some of the ports, overriding it for them.
local function resolve(d, proto, it)
  local best
  for _, e in ipairs(d[proto] or {}) do
    if e.lo <= it.lo and e.hi >= it.hi and (best == nil or narrower(e, best)) then best = e end
  end
  local inner = {}
  for _, e in ipairs(d[proto] or {}) do
    if e ~= best and e.lo <= it.hi and e.hi >= it.lo and (best == nil or narrower(e, best)) then
      inner[#inner + 1] = e
    end
  end
  table.sort(inner, function(a, b) return a.lo < b.lo end)
  return best, inner
end

local function source(e)
  return string.format("the %s definition %s", e.lcl and "local" or "policy", key(e))
end

-- status returns whether the ports of the item are on target, the
-- messages telling why, and the change of a fix (an argv), nil when no
-- change of the item helps.
local function status(rule, d, it)
  local proto, state, setype = rule.proto, rule.state or "present", rule.setype
  local label = string.format("SELinux port %s/%s", proto, key(it))
  local best, inner = resolve(d, proto, it)
  local exact = d.keys[proto .. "/" .. key(it)]
  local msgs = {}
  if state == "present" then
    local ok = best ~= nil and best.type == setype
    local others = {}
    for _, e in ipairs(inner) do
      if e.type ~= setype then others[#others + 1] = e end
    end
    if best == nil then
      if #inner == 0 then
        msgs[1] = string.format("%s is not defined, target: %s", label, setype)
      else
        msgs[1] = string.format("%s is not defined as a whole, target: %s", label, setype)
      end
    elseif best.type ~= setype then
      msgs[1] = string.format("%s is %s by %s, target: %s", label, best.type, source(best), setype)
    end
    for _, e in ipairs(others) do
      msgs[#msgs + 1] = string.format("%s: %s/%s is %s by %s, target: %s; a narrower definition takes over the range, set it in a rule of its own",
        label, proto, key(e), e.type, source(e), setype)
    end
    if ok and #others == 0 then
      return true, { string.format("%s is %s by %s, on target", label, setype, source(best)) }
    end
    local change
    if not ok then
      if exact ~= nil then
        change = { "semanage", "port", "-m", "-t", setype, "-p", proto, key(it) }
      else
        change = { "semanage", "port", "-a", "-t", setype, "-p", proto, key(it) }
      end
    end
    return false, msgs, change
  end
  -- absent: no port of the item of the type
  local found = {}
  if best ~= nil and best.type == setype then found[1] = best end
  for _, e in ipairs(inner) do
    if e.type == setype then found[#found + 1] = e end
  end
  if #found == 0 then
    if best == nil then
      return true, { string.format("%s is not defined, not %s, on target", label, setype) }
    end
    return true, { string.format("%s is %s by %s, not %s, on target", label, best.type, source(best), setype) }
  end
  local change
  for _, e in ipairs(found) do
    if e == exact and e.lcl then
      msgs[#msgs + 1] = string.format("%s is %s by %s, target: absent", label, setype, source(e))
      change = { "semanage", "port", "-d", "-p", proto, key(it) }
    elseif e.lcl then
      msgs[#msgs + 1] = string.format("%s is %s by %s, target: absent; a rule of its own deletes it", label, setype, source(e))
    else
      msgs[#msgs + 1] = string.format("%s is %s by %s, target: absent; a definition of the policy can't be deleted, a local definition of another type overrides it",
        label, setype, source(e))
    end
  end
  return false, msgs, change
end

local function ports_label(rule)
  local l = {}
  for _, it in ipairs(parse_ports(rule.ports) or {}) do l[#l + 1] = key(it) end
  return rule.proto .. "/" .. table.concat(l, ",")
end

-- prepare returns the port definitions, or the exit code of a rule that
-- can't read them.
local function prepare(rule)
  if not fs.exists(ENFORCE) then
    if args.bool(rule.ignore_selinux_state) then
      log.info("SELinux is disabled, the ports %s are not applicable", ports_label(rule))
      return nil, NA
    end
    log.err("SELinux is disabled: can't set the type of the ports %s", ports_label(rule))
    return nil, NOK
  end
  local d, err = load()
  if d == nil then
    log.err("SELinux ports: %s", err)
    return nil, NOK
  end
  return d
end

-- verify logs the status of each item, and returns the exit code.
local function verify(rule, d, items)
  local ret = OK
  for _, it in ipairs(items) do
    local ok, msgs = status(rule, d, it)
    for _, m in ipairs(msgs) do
      if ok then log.info(m) else log.err(m) end
    end
    if not ok then ret = NOK end
  end
  return ret
end

function obj.check(rule)
  local d, ret = prepare(rule)
  if d == nil then return ret end
  return verify(rule, d, (parse_ports(rule.ports)))
end

function obj.fix(rule)
  local d, ret = prepare(rule)
  if d == nil then return ret end
  local items = parse_ports(rule.ports)
  local changed, failed = false, false
  for _, it in ipairs(items) do
    -- the definitions again after a change of a previous item
    d, ret = prepare(rule)
    if d == nil then return ret end
    local ok, msgs, change = status(rule, d, it)
    if not ok and change ~= nil then
      local r = cmd.change(change)
      invalidate()
      changed = true
      for _, m in ipairs(msgs) do log.info(m) end
      if r.rc ~= 0 then
        log.err("SELinux port %s/%s: %s: %s", rule.proto, key(it), table.concat(change, " "), output(r))
        failed = true
      else
        log.info("SELinux port %s/%s: %s", rule.proto, key(it), table.concat(change, " "))
      end
    end
  end
  if not changed then return verify(rule, d, items) end
  d, ret = prepare(rule)
  if d == nil then return ret end
  ret = verify(rule, d, items)
  if failed then return NOK end
  return ret
end

-- A policy excerpt, as semanage port -l -n lists it, with the local
-- definition ssh_port_t tcp/2222 merged into the line of its type.
local POLICY = [[
afs3_callback_port_t           tcp      7001
afs3_callback_port_t           udp      7001
http_cache_port_t              tcp      8080, 8118, 8123, 10001-10010
http_cache_port_t              udp      3130
http_port_t                    tcp      8008, 8009, 8443, 9000, 80, 81, 443, 488
pegasus_http_port_t            tcp      5988
ssh_port_t                     tcp      2222, 22
unreserved_port_t              sctp     1024-65535
unreserved_port_t              tcp      61000-65535, 1024-32767
unreserved_port_t              udp      61000-65535, 1024-32767
vnc_port_t                     tcp      5985-5999, 5900-5983
xserver_port_t                 tcp      6000-6020
]]
local LOCAL = "ssh_port_t                     tcp      2222\n"
local L_ALL = "semanage port -l -n"
local L_LOCAL = "semanage port -l -C -n"
local SEL = { [ENFORCE] = "1" }

-- lists returns the exec answers of the two listings, the next answers of
-- each after a change.
local function lists(all, lcl, more)
  local t = { [L_ALL] = {}, [L_LOCAL] = {} }
  for i = 1, #all do
    t[L_ALL][i] = { stdout = all[i] }
    t[L_LOCAL][i] = { stdout = lcl[i] or "" }
  end
  for k, v in pairs(more or {}) do t[k] = v end
  return t
end

local function with_line(base, line) return base .. line .. "\n" end

obj.tests = {
  -- check, present
  {
    name = "a port of the type by the policy",
    files = SEL, exec = lists({ POLICY }, { LOCAL }),
    rule = { ports = 80, proto = "tcp", setype = "http_port_t" }, want = OK,
    want_out = "SELinux port tcp/80 is http_port_t by the policy definition 80, on target",
  },
  {
    name = "a list of ports of the type, as a string",
    files = SEL, exec = lists({ POLICY }, { LOCAL }),
    rule = { ports = "443, 8443,488", proto = "tcp", setype = "http_port_t", state = "present" }, want = OK,
    want_out = { "tcp/443 is http_port_t", "tcp/8443 is http_port_t", "tcp/488 is http_port_t" },
  },
  {
    name = "a list of ports of the type, as a list",
    files = SEL, exec = lists({ POLICY }, { LOCAL }),
    rule = { ports = { 81, "9000" }, proto = "tcp", setype = "http_port_t" }, want = OK,
  },
  {
    name = "a port inside a range of the type",
    files = SEL, exec = lists({ POLICY }, { LOCAL }),
    rule = { ports = "5901", proto = "tcp", setype = "vnc_port_t" }, want = OK,
    want_out = "tcp/5901 is vnc_port_t by the policy definition 5900-5983, on target",
  },
  {
    name = "a port inside a range, of the type of a narrower definition",
    files = SEL, exec = lists({ POLICY }, { LOCAL }),
    rule = { ports = "5988", proto = "tcp", setype = "vnc_port_t" }, want = NOK,
    want_out = "SELinux port tcp/5988 is pegasus_http_port_t by the policy definition 5988, target: vnc_port_t",
  },
  {
    name = "the narrower definition is on target",
    files = SEL, exec = lists({ POLICY }, { LOCAL }),
    rule = { ports = "5988", proto = "tcp", setype = "pegasus_http_port_t" }, want = OK,
  },
  {
    name = "a range as listed",
    files = SEL, exec = lists({ POLICY }, { LOCAL }),
    rule = { ports = "5900-5983", proto = "tcp", setype = "vnc_port_t" }, want = OK,
    want_out = "tcp/5900-5983 is vnc_port_t by the policy definition 5900-5983, on target",
  },
  {
    name = "a range inside a wider range of the type",
    files = SEL, exec = lists({ POLICY }, { LOCAL }),
    rule = { ports = "6000-6005", proto = "tcp", setype = "xserver_port_t" }, want = OK,
  },
  {
    name = "a range holding a port of another type",
    files = SEL, exec = lists({ POLICY }, { LOCAL }),
    rule = { ports = "5985-5995", proto = "tcp", setype = "vnc_port_t" }, want = NOK,
    want_out = "tcp/5985-5995: tcp/5988 is pegasus_http_port_t by the policy definition 5988, target: vnc_port_t",
  },
  {
    name = "a range across two definitions",
    files = SEL, exec = lists({ POLICY }, { LOCAL }),
    rule = { ports = "5980-5990", proto = "tcp", setype = "vnc_port_t" }, want = NOK,
    want_out = "tcp/5980-5990 is unreserved_port_t by the policy definition 1024-32767, target: vnc_port_t",
  },
  {
    name = "a range holding ports of the type, not defined as a whole",
    files = SEL, exec = lists({ POLICY }, { LOCAL }),
    rule = { ports = "100-500", proto = "tcp", setype = "http_port_t" }, want = NOK,
    want_out = "tcp/100-500 is not defined as a whole, target: http_port_t",
  },
  {
    name = "a port not defined",
    files = SEL, exec = lists({ POLICY }, { LOCAL }),
    rule = { ports = "100", proto = "tcp", setype = "http_port_t" }, want = NOK,
    want_out = "SELinux port tcp/100 is not defined, target: http_port_t",
  },
  {
    name = "a port of another type",
    files = SEL, exec = lists({ POLICY }, { LOCAL }),
    rule = { ports = "8080", proto = "tcp", setype = "http_port_t" }, want = NOK,
    want_out = "tcp/8080 is http_cache_port_t by the policy definition 8080, target: http_port_t",
  },
  {
    name = "a port of a wide range of another type",
    files = SEL, exec = lists({ POLICY }, { LOCAL }),
    rule = { ports = "8081", proto = "tcp", setype = "http_port_t" }, want = NOK,
    want_out = "tcp/8081 is unreserved_port_t by the policy definition 1024-32767",
  },
  {
    name = "one port of a list off target",
    files = SEL, exec = lists({ POLICY }, { LOCAL }),
    rule = { ports = "80,8080", proto = "tcp", setype = "http_port_t" }, want = NOK,
    want_out = { "tcp/80 is http_port_t by the policy definition 80, on target", "tcp/8080 is http_cache_port_t" },
  },
  {
    name = "a local definition on target",
    files = SEL, exec = lists({ POLICY }, { LOCAL }),
    rule = { ports = "2222", proto = "tcp", setype = "ssh_port_t" }, want = OK,
    want_out = "tcp/2222 is ssh_port_t by the local definition 2222, on target",
  },
  {
    name = "the protocols apart",
    files = SEL, exec = lists({ POLICY }, { LOCAL }),
    rule = { ports = "3130", proto = "tcp", setype = "http_cache_port_t" }, want = NOK,
    want_out = "tcp/3130 is unreserved_port_t",
  },
  {
    name = "a sctp port",
    files = SEL, exec = lists({ POLICY }, { LOCAL }),
    rule = { ports = "5000", proto = "sctp", setype = "unreserved_port_t" }, want = OK,
  },
  {
    name = "a port of the policy, overridden by a local definition listed twice",
    files = SEL,
    exec = lists({ with_line(POLICY, "http_port_t                    tcp      8080") },
      { "http_port_t                    tcp      8080\n" }),
    rule = { ports = "8080", proto = "tcp", setype = "http_port_t" }, want = OK,
    want_out = "tcp/8080 is http_port_t by the local definition 8080, on target",
  },
  {
    name = "a listing with its heading",
    files = SEL,
    exec = lists({ "SELinux Port Type              Proto    Port Number\n\n" .. POLICY }, { LOCAL }),
    rule = { ports = "22", proto = "tcp", setype = "ssh_port_t" }, want = OK,
  },
  {
    name = "reload true",
    files = SEL, exec = lists({ POLICY }, { LOCAL }),
    rule = { ports = "22", proto = "tcp", setype = "ssh_port_t", reload = "yes" }, want = OK,
  },
  -- check, absent
  {
    name = "absent, of another type",
    files = SEL, exec = lists({ POLICY }, { LOCAL }),
    rule = { ports = "8080", proto = "tcp", setype = "http_port_t", state = "absent" }, want = OK,
    want_out = "tcp/8080 is http_cache_port_t by the policy definition 8080, not http_port_t, on target",
  },
  {
    name = "absent, not defined",
    files = SEL, exec = lists({ POLICY }, { LOCAL }),
    rule = { ports = "100", proto = "tcp", setype = "http_port_t", state = "absent" }, want = OK,
  },
  {
    name = "absent, a local definition of the type",
    files = SEL, exec = lists({ POLICY }, { LOCAL }),
    rule = { ports = "2222", proto = "tcp", setype = "ssh_port_t", state = "absent" }, want = NOK,
    want_out = "tcp/2222 is ssh_port_t by the local definition 2222, target: absent",
  },
  {
    name = "absent, a definition of the policy",
    files = SEL, exec = lists({ POLICY }, { LOCAL }),
    rule = { ports = "80", proto = "tcp", setype = "http_port_t", state = "absent" }, want = NOK,
    want_out = "a definition of the policy can't be deleted",
  },
  {
    name = "absent, a range holding a local port of the type",
    files = SEL,
    exec = lists({ with_line(POLICY, "http_port_t                    tcp      6100") },
      { "http_port_t                    tcp      6100\n" }),
    rule = { ports = "6090-6110", proto = "tcp", setype = "http_port_t", state = "absent" }, want = NOK,
    want_out = "tcp/6090-6110 is http_port_t by the local definition 6100, target: absent; a rule of its own deletes it",
  },
  -- check, the host
  {
    name = "SELinux disabled",
    exec = lists({ POLICY }, { LOCAL }),
    rule = { ports = "80", proto = "tcp", setype = "http_port_t" }, want = NOK,
    want_out = "SELinux is disabled", want_not_ran = "semanage",
  },
  {
    name = "SELinux disabled, ignored",
    exec = lists({ POLICY }, { LOCAL }),
    rule = { ports = "80", proto = "tcp", setype = "http_port_t", ignore_selinux_state = true }, want = NA,
    want_not_ran = "semanage",
  },
  {
    name = "ignore_selinux_state on a host where SELinux is enabled",
    files = SEL, exec = lists({ POLICY }, { LOCAL }),
    rule = { ports = "80", proto = "tcp", setype = "http_port_t", ignore_selinux_state = true }, want = OK,
  },
  {
    name = "semanage not installed",
    files = SEL,
    rule = { ports = "80", proto = "tcp", setype = "http_port_t" }, want = NOK,
    want_out = "semanage is not installed",
  },
  {
    name = "semanage fails",
    files = SEL,
    exec = { [L_ALL] = { rc = 1, stderr = "ValueError: SELinux policy is not managed or store cannot be accessed.\n" } },
    rule = { ports = "80", proto = "tcp", setype = "http_port_t" }, want = NOK,
    want_out = "semanage port -l: ValueError: SELinux policy is not managed or store cannot be accessed.",
  },
  {
    name = "the listings read once a run",
    files = SEL, exec = lists({ POLICY }, { LOCAL }),
    rules = {
      { ports = "80", proto = "tcp", setype = "http_port_t" },
      { ports = "22", proto = "tcp", setype = "ssh_port_t" },
    },
    want = OK, want_ran = { L_ALL, L_LOCAL },
  },
  -- invalid rules
  {
    name = "port 0",
    rule = { ports = "0", proto = "tcp", setype = "http_port_t" }, want = NOK, want_out = "invalid port 0",
  },
  {
    name = "port 70000",
    rule = { ports = 70000, proto = "tcp", setype = "http_port_t" }, want = NOK, want_out = "invalid port 70000",
  },
  {
    name = "a reversed range",
    rule = { ports = "8010-8000", proto = "tcp", setype = "http_port_t" }, want = NOK, want_out = "invalid port 8010-8000",
  },
  {
    name = "a service name",
    rule = { ports = "http", proto = "tcp", setype = "http_port_t" }, want = NOK, want_out = "invalid port http",
  },
  {
    name = "an empty item in a list",
    rule = { ports = "80,,81", proto = "tcp", setype = "http_port_t" }, want = NOK, want_out = "invalid port",
  },
  {
    name = "no ports",
    rule = { proto = "tcp", setype = "http_port_t" }, want = NOK, want_out = "ports is mandatory",
  },
  {
    name = "an empty list of ports",
    rule = { ports = {}, proto = "tcp", setype = "http_port_t" }, want = NOK, want_out = "ports is mandatory",
  },
  {
    name = "a decimal port",
    rule = { ports = 80.5, proto = "tcp", setype = "http_port_t" }, want = NOK, want_out = "invalid ports",
  },
  {
    name = "no proto",
    rule = { ports = "80", setype = "http_port_t" }, want = NOK, want_out = "proto is mandatory",
  },
  {
    name = "an invalid proto",
    rule = { ports = "80", proto = "icmp", setype = "http_port_t" }, want = NOK, want_out = "proto must be",
  },
  {
    name = "no setype",
    rule = { ports = "80", proto = "tcp" }, want = NOK, want_out = "setype is mandatory",
  },
  {
    name = "an invalid setype",
    rule = { ports = "80", proto = "tcp", setype = "-t" }, want = NOK, want_out = "invalid setype",
  },
  {
    name = "an invalid state",
    rule = { ports = "80", proto = "tcp", setype = "http_port_t", state = "enabled" }, want = NOK,
    want_out = "state must be present or absent",
  },
  {
    name = "reload false refused",
    rule = { ports = "80", proto = "tcp", setype = "http_port_t", reload = false }, want = NOK,
    want_out = "reload false is not supported",
  },
  {
    name = "an invalid reload",
    rule = { ports = "80", proto = "tcp", setype = "http_port_t", reload = "maybe" }, want = NOK,
    want_out = "reload must be a boolean",
  },
  {
    name = "an unknown argument",
    rule = { ports = "80", proto = "tcp", setype = "http_port_t", serange = "s0" }, want = NOK,
    want_out = "unknown argument serange",
  },
  {
    name = "two types for a port",
    files = SEL, exec = lists({ POLICY }, { LOCAL }),
    rules = {
      { ports = "8080", proto = "tcp", setype = "http_port_t" },
      { ports = { "8081", "8080" }, proto = "tcp", setype = "http_cache_port_t" },
    },
    want = NOK, want_out = "port tcp/8080 is http_port_t in another rule", want_not_ran = "semanage",
  },
  {
    name = "a port present and absent",
    rules = {
      { ports = "8080", proto = "tcp", setype = "http_port_t", state = "absent" },
      { ports = "8080", proto = "tcp", setype = "http_port_t" },
    },
    want = NOK, want_out = "port tcp/8080 is absent http_port_t in another rule",
  },
  {
    name = "a port absent of a type and present of another",
    files = SEL, exec = lists({ POLICY }, { LOCAL }),
    rules = {
      { ports = "8080", proto = "tcp", setype = "http_port_t", state = "absent" },
      { ports = "8080", proto = "tcp", setype = "http_cache_port_t" },
    },
    want = OK,
  },
  {
    name = "the same port on two protocols",
    files = SEL, exec = lists({ POLICY }, { LOCAL }),
    rules = {
      { ports = "7001", proto = "tcp", setype = "afs3_callback_port_t" },
      { ports = "7001", proto = "udp", setype = "afs3_callback_port_t" },
    },
    want = OK,
  },
  -- fix
  {
    name = "fix adds a port not defined",
    action = "fix", files = SEL,
    exec = lists({ POLICY, with_line(POLICY, "http_port_t                    tcp      100") },
      { LOCAL, with_line(LOCAL, "http_port_t                    tcp      100") },
      { ["semanage port -a -t http_port_t -p tcp 100"] = {} }),
    rule = { ports = "100", proto = "tcp", setype = "http_port_t" }, want = OK,
    want_ran = { L_ALL, L_LOCAL, "semanage port -a -t http_port_t -p tcp 100", L_ALL, L_LOCAL },
    want_out = { "semanage port -a -t http_port_t -p tcp 100", "tcp/100 is http_port_t by the local definition 100, on target" },
  },
  {
    name = "fix adds a port inside a range of another type",
    action = "fix", files = SEL,
    exec = lists({ POLICY, with_line(POLICY, "http_port_t                    tcp      8081") },
      { LOCAL, with_line(LOCAL, "http_port_t                    tcp      8081") },
      { ["semanage port -a -t http_port_t -p tcp 8081"] = {} }),
    rule = { ports = "8081", proto = "tcp", setype = "http_port_t" }, want = OK,
    want_ran = { "semanage port -a -t http_port_t -p tcp 8081" }, want_not_ran = "semanage port -m",
  },
  {
    name = "fix modifies a port of the policy of another type",
    action = "fix", files = SEL,
    exec = lists({ POLICY, with_line(POLICY, "http_port_t                    tcp      8080") },
      { LOCAL, with_line(LOCAL, "http_port_t                    tcp      8080") },
      { ["semanage port -m -t http_port_t -p tcp 8080"] = {} }),
    rule = { ports = "8080", proto = "tcp", setype = "http_port_t" }, want = OK,
    want_ran = { "semanage port -m -t http_port_t -p tcp 8080" }, want_not_ran = "semanage port -a",
  },
  {
    name = "fix modifies a local port of another type",
    action = "fix", files = SEL,
    exec = lists({ POLICY, (POLICY:gsub("2222, ", "")) .. "http_port_t                    tcp      2222\n" },
      { LOCAL, "http_port_t                    tcp      2222\n" },
      { ["semanage port -m -t http_port_t -p tcp 2222"] = {} }),
    rule = { ports = "2222", proto = "tcp", setype = "http_port_t" }, want = OK,
    want_ran = { "semanage port -m -t http_port_t -p tcp 2222" },
  },
  {
    name = "fix modifies a range of the policy",
    action = "fix", files = SEL,
    exec = lists({ POLICY, (POLICY:gsub("6000%-6020", "6021")) .. "x11_port_t                     tcp      6000-6020\n" },
      { LOCAL, with_line(LOCAL, "x11_port_t                     tcp      6000-6020") },
      { ["semanage port -m -t x11_port_t -p tcp 6000-6020"] = {} }),
    rule = { ports = "6000-6020", proto = "tcp", setype = "x11_port_t" }, want = OK,
    want_ran = { "semanage port -m -t x11_port_t -p tcp 6000-6020" },
  },
  {
    name = "fix a list: only the ports off target",
    action = "fix", files = SEL,
    exec = lists({ POLICY, with_line(POLICY, "http_port_t                    tcp      8081"),
      with_line(POLICY, "http_port_t                    tcp      8081, 100") },
      { LOCAL, with_line(LOCAL, "http_port_t                    tcp      8081"),
        with_line(LOCAL, "http_port_t                    tcp      8081, 100") },
      {
        ["semanage port -a -t http_port_t -p tcp 8081"] = {},
        ["semanage port -a -t http_port_t -p tcp 100"] = {},
      }),
    rule = { ports = { "80", "8081", "100" }, proto = "tcp", setype = "http_port_t" }, want = OK,
    want_ran = { "semanage port -a -t http_port_t -p tcp 8081", L_ALL, L_LOCAL, "semanage port -a -t http_port_t -p tcp 100", L_ALL, L_LOCAL },
    want_not_ran = "semanage port -a -t http_port_t -p tcp 80",
  },
  {
    name = "fix on target, no change",
    action = "fix", files = SEL, exec = lists({ POLICY }, { LOCAL }),
    rule = { ports = "22,2222", proto = "tcp", setype = "ssh_port_t" }, want = OK,
    want_not_ran = { "semanage port -a", "semanage port -m", "semanage port -d" },
  },
  {
    name = "fix: an invalid type",
    action = "fix", files = SEL,
    exec = lists({ POLICY }, { LOCAL }, {
      ["semanage port -a -t foo_t -p tcp 100"] = { rc = 1, stderr = "ValueError: Type foo_t is invalid, must be a port type\n" },
    }),
    rule = { ports = "100", proto = "tcp", setype = "foo_t" }, want = NOK,
    want_out = "Type foo_t is invalid, must be a port type",
  },
  {
    name = "fix: semanage refuses a port already defined",
    action = "fix", files = SEL,
    exec = lists({ POLICY }, { "" }, {
      ["semanage port -a -t http_port_t -p tcp 100"] = { rc = 1, stderr = "ValueError: Port tcp/100 already defined\n" },
    }),
    rule = { ports = "100", proto = "tcp", setype = "http_port_t" }, want = NOK,
    want_out = "ValueError: Port tcp/100 already defined",
  },
  {
    name = "fix a range holding a port of another type changes nothing",
    action = "fix", files = SEL, exec = lists({ POLICY }, { LOCAL }),
    rule = { ports = "5985-5995", proto = "tcp", setype = "vnc_port_t" }, want = NOK,
    want_out = "a narrower definition takes over the range", want_not_ran = { "semanage port -a", "semanage port -m" },
  },
  {
    name = "fix a range holding a port of another type, of another type itself",
    action = "fix", files = SEL,
    exec = lists({ POLICY, with_line(POLICY, "http_port_t                    tcp      5985-5995") },
      { LOCAL, with_line(LOCAL, "http_port_t                    tcp      5985-5995") },
      { ["semanage port -a -t http_port_t -p tcp 5985-5995"] = {} }),
    rule = { ports = "5985-5995", proto = "tcp", setype = "http_port_t" }, want = NOK,
    want_ran = { "semanage port -a -t http_port_t -p tcp 5985-5995" },
    want_out = "tcp/5988 is pegasus_http_port_t by the policy definition 5988",
  },
  {
    name = "fix absent deletes a local definition",
    action = "fix", files = SEL,
    exec = lists({ POLICY, (POLICY:gsub("2222, ", "")) }, { LOCAL, "" },
      { ["semanage port -d -p tcp 2222"] = {} }),
    rule = { ports = "2222", proto = "tcp", setype = "ssh_port_t", state = "absent" }, want = OK,
    want_ran = { "semanage port -d -p tcp 2222", L_ALL },
    want_out = "tcp/2222 is unreserved_port_t by the policy definition 1024-32767, not ssh_port_t, on target",
  },
  {
    name = "fix absent: a local definition over a policy one of the type",
    action = "fix", files = SEL,
    exec = lists({ with_line(POLICY, "http_port_t                    tcp      80"), POLICY },
      { "http_port_t                    tcp      80\n", "" },
      { ["semanage port -d -p tcp 80"] = {} }),
    rule = { ports = "80", proto = "tcp", setype = "http_port_t", state = "absent" }, want = NOK,
    want_ran = { "semanage port -d -p tcp 80" },
    want_out = "a definition of the policy can't be deleted",
  },
  {
    name = "fix absent: a definition of the policy deletes nothing",
    action = "fix", files = SEL, exec = lists({ POLICY }, { LOCAL }),
    rule = { ports = "80", proto = "tcp", setype = "http_port_t", state = "absent" }, want = NOK,
    want_out = "a definition of the policy can't be deleted", want_not_ran = "semanage port -d",
  },
  {
    name = "fix absent: the deletion fails",
    action = "fix", files = SEL,
    exec = lists({ POLICY }, { LOCAL }, {
      ["semanage port -d -p tcp 2222"] = { rc = 1, stderr = "ValueError: Could not delete the port tcp/2222\n" },
    }),
    rule = { ports = "2222", proto = "tcp", setype = "ssh_port_t", state = "absent" }, want = NOK,
    want_out = "Could not delete the port tcp/2222",
  },
  {
    name = "fix with SELinux disabled",
    action = "fix", exec = lists({ POLICY }, { LOCAL }),
    rule = { ports = "100", proto = "tcp", setype = "http_port_t" }, want = NOK,
    want_out = "SELinux is disabled", want_not_ran = "semanage",
  },
  {
    name = "fix with SELinux disabled, ignored",
    action = "fix", exec = lists({ POLICY }, { LOCAL }),
    rule = { ports = "100", proto = "tcp", setype = "http_port_t", ignore_selinux_state = "yes" }, want = NA,
    want_not_ran = "semanage",
  },
  {
    name = "fixable",
    action = "fixable", files = SEL, exec = lists({ POLICY }, { LOCAL }),
    rule = { ports = "100", proto = "tcp", setype = "http_port_t" }, want = OK,
  },
}

return obj
