-- fcaps: the file capabilities of an executable, as getcap reads them and
-- setcap sets them.
local text = require("text")
local args = require("args")

local KNOWN = { path = true, capability = true, state = true }

-- The capabilities of Linux, in the order of their numbers: "all" names
-- them, and getcap writes "=ep" for a file holding them all.
local ALL = {
  "cap_chown", "cap_dac_override", "cap_dac_read_search", "cap_fowner", "cap_fsetid", "cap_kill", "cap_setgid",
  "cap_setuid", "cap_setpcap", "cap_linux_immutable", "cap_net_bind_service", "cap_net_broadcast", "cap_net_admin",
  "cap_net_raw", "cap_ipc_lock", "cap_ipc_owner", "cap_sys_module", "cap_sys_rawio", "cap_sys_chroot",
  "cap_sys_ptrace", "cap_sys_pacct", "cap_sys_admin", "cap_sys_boot", "cap_sys_nice", "cap_sys_resource",
  "cap_sys_time", "cap_sys_tty_config", "cap_mknod", "cap_lease", "cap_audit_write", "cap_audit_control",
  "cap_setfcap", "cap_mac_override", "cap_mac_admin", "cap_syslog", "cap_wake_alarm", "cap_block_suspend",
  "cap_audit_read", "cap_perfmon", "cap_bpf", "cap_checkpoint_restore",
}

local FLAGS = { "e", "i", "p" }

local obj = {
  class = "fcaps",
  prefix = "OSVC_COMP_FCAPS_",
  description = [[
* Verify the file capabilities of an executable, as getcap reads them
* capability: a capability in the text form of libcap, as cap_net_raw+ep, cap_net_raw,cap_net_admin=ep, or a list of them
* state present: the capabilities of the file, changed by the text as setcap would, are the ones of the file: + adds the flags (e, i, p) to the capabilities named, - removes them, = sets the flags of the capabilities named to these ones exactly; the other capabilities of the file are kept
* state absent: the capabilities named are not set on the file, whatever their flags; the other ones are kept
* The comparison is on the capabilities and their flags, not on the text: the case, the order of the names, and the forms of getcap of the versions of libcap ("/bin/ping = cap_net_raw+ep" before 2.30, "/bin/ping cap_net_raw=ep" after) don't matter
* all, or no name, names every capability: =ep, all+ep
* The effective flag of a file is one bit for all its capabilities: a target giving e to some capabilities and not to others is refused, setcap would fail
* The fix runs setcap with the whole set of the file, or setcap -r for an empty one
* Read with getcap, set with setcap (package libcap2-bin on Debian, libcap on Alpine and the RPM distributions)
* A missing file: NOK for state present, OK for state absent; the path must be a regular file
]],
  example = { path = "/usr/bin/ping", capability = "cap_net_raw+ep", state = "present" },
  form = {
    desc = "A rule setting file capabilities of an executable.",
    inputs = {
      { id = "path", label = "Path", type = "string", mandatory = true,
        help = "The absolute path of the executable." },
      { id = "capability", label = "Capability", type = "list of string", mandatory = true,
        help = "The capabilities, in the text form of libcap: cap_net_raw+ep, cap_net_admin,cap_net_raw=ep. For state absent, the names alone are enough." },
      { id = "state", label = "State", type = "string", mandatory = true, default = "present",
        candidates = { "present", "absent" },
        help = "present: the file holds the capabilities with their flags. absent: the file does not hold the capabilities named." },
    },
  },
}

local function state(rule) return rule.state or "present" end

-- clauses returns the clauses of the capability of the rule: the parts
-- separated by spaces of its strings.
local function clauses(v)
  local l = {}
  local list = type(v) == "table" and v or { v }
  for _, s in ipairs(list) do
    if type(s) ~= "string" then return nil end
    for _, c in ipairs(text.split(s)) do l[#l + 1] = c:lower() end
  end
  return l
end

-- parse returns the names and the operations of a clause: {names},
-- {{op=, flags=}}; nil and why for an invalid one. No name and "all" name
-- every capability.
local function parse(clause, need_ops)
  local names_s, ops_s = clause:match("^([%w_,]*)(.*)$")
  local names = {}
  if names_s == "" or names_s == "all" then
    names = ALL
  else
    for _, n in ipairs(text.split(names_s, ",")) do
      if not n:find("^cap_[%w_]+$") and not n:find("^%d+$") then return nil, "invalid capability name " .. n end
      names[#names + 1] = n
    end
  end
  local ops = {}
  local rest = ops_s:gsub("([=+%-])([eip]*)", function(op, flags)
    ops[#ops + 1] = { op = op, flags = flags }
    return ""
  end)
  if rest ~= "" then return nil, "invalid capability " .. clause .. ": <names><op><flags>, as cap_net_raw+ep" end
  for _, o in ipairs(ops) do
    if o.op ~= "=" and o.flags == "" then return nil, "invalid capability " .. clause .. ": no flag after " .. o.op end
  end
  if need_ops and #ops == 0 then
    return nil, "invalid capability " .. clause .. ": no flags, as cap_net_raw+ep, for state present"
  end
  return names, ops
end

-- apply changes the set {cap = {e=, i=, p=}} by the clauses, as libcap
-- reads its text form.
local function apply(set, list)
  for _, c in ipairs(list) do
    local names, ops = parse(c, false)
    for _, o in ipairs(ops) do
      for _, n in ipairs(names) do
        local f = set[n] or {}
        if o.op == "=" then f = {} end
        for _, x in ipairs(FLAGS) do
          if o.flags:find(x) then f[x] = o.op ~= "-" or nil end
        end
        set[n] = f
      end
    end
  end
  for n, f in pairs(set) do
    if next(f) == nil then set[n] = nil end
  end
  return set
end

local function flags(f)
  local s = ""
  for _, x in ipairs(FLAGS) do
    if f[x] then s = s .. x end
  end
  return s
end

-- groups returns the text form of a set, the capabilities of the same
-- flags together, sorted: cap_net_admin,cap_net_raw=ep.
local function groups(set)
  local by, keys = {}, {}
  for n, f in pairs(set) do
    local s = flags(f)
    if by[s] == nil then
      by[s] = {}
      keys[#keys + 1] = s
    end
    table.insert(by[s], n)
  end
  table.sort(keys)
  local parts = {}
  for _, s in ipairs(keys) do
    table.sort(by[s])
    parts[#parts + 1] = table.concat(by[s], ",") .. "=" .. s
  end
  return table.concat(parts, " ")
end

local IS_ALL = {}
for _, n in ipairs(ALL) do IS_ALL[n] = true end

-- format returns the text form of a set, as groups does, or for a set
-- holding most of the capabilities with the same flags, the form getcap
-- writes then: =ep cap_chown-ep.
local function format(set)
  local count = {}
  for _, n in ipairs(ALL) do
    local f = set[n] and flags(set[n]) or ""
    count[f] = (count[f] or 0) + 1
  end
  local base
  for f, c in pairs(count) do
    if f ~= "" and c > #ALL / 2 then base = f end
  end
  if base == nil then return groups(set) end
  local rest, missing = {}, {}
  for n, f in pairs(set) do
    if not (IS_ALL[n] and flags(f) == base) then rest[n] = f end
  end
  for _, n in ipairs(ALL) do
    if set[n] == nil then missing[#missing + 1] = n end
  end
  table.sort(missing)
  local parts = { "=" .. base }
  if #missing > 0 then parts[#parts + 1] = table.concat(missing, ",") .. "-" .. base end
  if next(rest) ~= nil then parts[#parts + 1] = groups(rest) end
  return table.concat(parts, " ")
end

local function same(a, b)
  for n, f in pairs(a) do
    if b[n] == nil or flags(f) ~= flags(b[n]) then return false end
  end
  for n in pairs(b) do
    if a[n] == nil then return false end
  end
  return true
end

-- invalid returns why the set can't be set on a file, nil when it can:
-- the effective flag is one for all the capabilities, and an effective
-- capability is permitted or inheritable.
local function invalid(set)
  local e, ne = nil, nil
  for n, f in pairs(set) do
    if f.e then e = e or n else ne = ne or n end
    if f.e and not f.p and not f.i then
      return "the effective capability " .. n .. " is neither permitted nor inheritable"
    end
  end
  if e and ne then
    return string.format("the effective flag of a file is one for all its capabilities: %s is effective, %s is not", e, ne)
  end
end

-- The rules seen by validate: the capabilities absent of a path, and the
-- ones present.
local seen = {}

function obj.validate(rule)
  if type(rule) ~= "table" then return "a rule is a dict" end
  local err = args.check_keys(rule, KNOWN)
  if err then return err end
  if type(rule.path) ~= "string" or rule.path:sub(1, 1) ~= "/" or rule.path:find("%c") then
    return "path must be an absolute path"
  end
  if rule.state ~= nil and rule.state ~= "present" and rule.state ~= "absent" then
    return "state must be present or absent"
  end
  if rule.capability == nil then return "capability is mandatory" end
  local list = clauses(rule.capability)
  if list == nil then return "capability must be a string or a list of strings" end
  if #list == 0 then return "capability is mandatory" end
  local names = {}
  for _, c in ipairs(list) do
    local l, why = parse(c, state(rule) == "present")
    if l == nil then return why end
    for _, n in ipairs(l) do names[#names + 1] = n end
  end
  local s = seen[rule.path] or {}
  seen[rule.path] = s
  for _, n in ipairs(names) do
    local prev = s[n]
    if prev ~= nil and prev ~= state(rule) then
      return string.format("conflicting rules for the capability %s of %s: present and absent", n, rule.path)
    end
    s[n] = state(rule)
  end
end

local function output(r) return text.trim(r.stderr .. r.stdout) end

local function package()
  local osr = sys.os_release()
  local ids = " " .. (osr.ID or "") .. " " .. (osr.ID_LIKE or "") .. " "
  if ids:find("[ ]debian[ ]") or ids:find("[ ]ubuntu[ ]") then return "libcap2-bin" end
  return "libcap"
end

-- current returns the capabilities of the file, nil and why on failure.
local function current(path)
  local r = cmd.read({ "getcap", path })
  if r.rc == 127 then return nil, "getcap is not installed (package " .. package() .. ")" end
  if r.rc ~= 0 then return nil, "getcap: " .. output(r) end
  local line
  for _, l in ipairs(text.lines(r.stdout)) do
    if text.startswith(l, path .. " ") then line = l end
  end
  if line == nil then
    if text.trim(r.stdout) ~= "" or text.trim(r.stderr) ~= "" then return nil, "getcap: " .. output(r) end
    return {}
  end
  local s = line:sub(#path + 2)
  -- "path = caps" before libcap 2.30, "path caps" after
  if text.startswith(s, "= ") then s = s:sub(3) end
  local list = clauses(s)
  for _, c in ipairs(list) do
    if parse(c, false) == nil then return nil, "unexpected getcap output: " .. line end
  end
  return apply({}, list)
end

-- target returns the capabilities the file must hold, from the current
-- ones.
local function target(rule, cur)
  local set = {}
  for n, f in pairs(cur) do
    set[n] = {}
    for x in pairs(f) do set[n][x] = true end
  end
  local list = clauses(rule.capability)
  if state(rule) == "present" then return apply(set, list) end
  for _, c in ipairs(list) do
    for _, n in ipairs((parse(c, false))) do set[n] = nil end
  end
  return set
end

local function show(set)
  if next(set) == nil then return "no capability" end
  return format(set)
end

-- status returns the exit code of the check, and the target set when it
-- differs.
local function status(rule)
  local st = fs.stat(rule.path)
  if st == nil then
    if state(rule) == "absent" then
      log.info("%s does not exist: no capability", rule.path)
      return OK
    end
    log.err("%s does not exist", rule.path)
    return NOK
  end
  if st.type ~= "file" then
    log.err("%s is not a regular file: no file capabilities", rule.path)
    return NOK
  end
  local cur, err = current(rule.path)
  if cur == nil then
    log.err("%s: %s", rule.path, err)
    return NOK
  end
  local want = target(rule, cur)
  if same(cur, want) then
    log.info("%s holds %s, on target", rule.path, show(cur))
    return OK
  end
  log.err("%s holds %s, target: %s", rule.path, show(cur), show(want))
  local why = invalid(want)
  if why then
    log.err("%s: can't set %s: %s", rule.path, show(want), why)
    return NOK
  end
  return NOK, want
end

function obj.check(rule)
  return (status(rule))
end

function obj.fixable(rule)
  return NA
end

function obj.fix(rule)
  local ret, want = status(rule)
  if want == nil then return ret end
  local argv
  if next(want) == nil then
    argv = { "setcap", "-r", rule.path }
  else
    argv = { "setcap", format(want), rule.path }
  end
  local r = cmd.change(argv)
  if r.rc ~= 0 then
    if r.rc == 127 then
      log.err("%s: setcap is not installed (package %s)", rule.path, package())
    else
      log.err("%s: setcap: %s", rule.path, output(r))
    end
    return NOK
  end
  log.info("set the capabilities of %s: %s", rule.path, show(want))
  return OK
end

local F = "/usr/bin/ping"
local GET = "getcap " .. F
local FILE = { [F] = { content = "ELF", mode = "0755" } }

local function on(stdout) return { [GET] = { stdout = stdout } } end

obj.tests = {
  -- check
  {
    name = "on target, new getcap form",
    files = FILE, exec = on(F .. " cap_net_raw=ep\n"),
    rule = { path = F, capability = "cap_net_raw+ep" }, want = OK,
    want_out = "/usr/bin/ping holds cap_net_raw=ep, on target",
  },
  {
    name = "on target, old getcap form",
    files = FILE, exec = on(F .. " = cap_net_raw+ep\n"),
    rule = { path = F, capability = "cap_net_raw+ep", state = "present" }, want = OK,
  },
  {
    name = "case and order do not matter",
    files = FILE, exec = on(F .. " cap_net_admin,cap_net_raw=ep\n"),
    rule = { path = F, capability = "CAP_NET_RAW,cap_net_admin+pe" }, want = OK,
  },
  {
    name = "a list",
    files = FILE, exec = on(F .. " cap_net_admin,cap_net_raw=ep\n"),
    rule = { path = F, capability = { "cap_net_raw+ep", "cap_net_admin+ep" } }, want = OK,
  },
  {
    name = "+ is satisfied by more flags",
    files = FILE, exec = on(F .. " cap_net_raw=eip\n"),
    rule = { path = F, capability = "cap_net_raw+ep" }, want = OK,
  },
  {
    name = "= is not",
    files = FILE, exec = on(F .. " cap_net_raw=eip\n"),
    rule = { path = F, capability = "cap_net_raw=ep" }, want = NOK,
    want_out = "/usr/bin/ping holds cap_net_raw=eip, target: cap_net_raw=ep",
  },
  {
    name = "the other capabilities are kept",
    files = FILE, exec = on(F .. " cap_chown,cap_net_raw=ep\n"),
    rule = { path = F, capability = "cap_net_raw=ep" }, want = OK,
  },
  {
    name = "no capability",
    files = FILE, exec = on(""),
    rule = { path = F, capability = "cap_net_raw+ep" }, want = NOK,
    want_out = "/usr/bin/ping holds no capability, target: cap_net_raw=ep",
  },
  {
    name = "all the capabilities but one",
    files = FILE, exec = on(F .. " =ep cap_chown-ep\n"),
    rule = { path = F, capability = "cap_net_raw+ep" }, want = OK,
  },
  {
    name = "all the capabilities but one, absent",
    files = FILE, exec = on(F .. " =ep cap_chown-ep\n"),
    rule = { path = F, capability = "cap_chown", state = "absent" }, want = OK,
  },
  {
    name = "absent, on target",
    files = FILE, exec = on(F .. " cap_chown=ep\n"),
    rule = { path = F, capability = "cap_net_raw+ep", state = "absent" }, want = OK,
  },
  {
    name = "absent, whatever the flags",
    files = FILE, exec = on(F .. " cap_chown,cap_net_raw=p\n"),
    rule = { path = F, capability = "cap_net_raw+ep", state = "absent" }, want = NOK,
    want_out = "/usr/bin/ping holds cap_chown,cap_net_raw=p, target: cap_chown=p",
  },
  {
    name = "effective for some capabilities only",
    files = FILE, exec = on(F .. " cap_chown=p\n"),
    rule = { path = F, capability = "cap_net_raw+ep" }, want = NOK,
    want_out = "the effective flag of a file is one for all its capabilities",
  },
  {
    name = "effective alone, permitted by the file",
    files = FILE, exec = on(F .. " cap_net_raw=p\n"),
    rule = { path = F, capability = "cap_net_raw+e" }, want = NOK,
    want_out = "/usr/bin/ping holds cap_net_raw=p, target: cap_net_raw=ep",
  },
  {
    name = "effective alone, nothing permitted",
    files = FILE, exec = on(""),
    rule = { path = F, capability = "cap_net_raw+e" }, want = NOK,
    want_out = "the effective capability cap_net_raw is neither permitted nor inheritable",
  },
  {
    name = "missing file, present",
    rule = { path = F, capability = "cap_net_raw+ep" }, want = NOK,
    want_out = "/usr/bin/ping does not exist", want_not_ran = "getcap",
  },
  {
    name = "missing file, absent",
    rule = { path = F, capability = "cap_net_raw", state = "absent" }, want = OK,
  },
  {
    name = "a directory",
    files = { [F] = { type = "dir" } },
    rule = { path = F, capability = "cap_net_raw+ep" }, want = NOK, want_out = "is not a regular file",
  },
  {
    name = "getcap not installed, Debian",
    files = { [F] = "ELF", ["/etc/os-release"] = "ID=debian\n" }, paths = { getcap = "" },
    rule = { path = F, capability = "cap_net_raw+ep" }, want = NOK,
    want_out = "getcap is not installed (package libcap2-bin)",
  },
  {
    name = "getcap not installed, Ubuntu",
    files = { [F] = "ELF", ["/etc/os-release"] = "ID=ubuntu\nID_LIKE=debian\n" }, paths = { getcap = "" },
    rule = { path = F, capability = "cap_net_raw+ep" }, want = NOK,
    want_out = "package libcap2-bin",
  },
  {
    name = "getcap not installed, Alpine",
    files = { [F] = "ELF", ["/etc/os-release"] = "ID=alpine\n" }, paths = { getcap = "" },
    rule = { path = F, capability = "cap_net_raw+ep" }, want = NOK,
    want_out = "getcap is not installed (package libcap)",
  },
  {
    name = "getcap not installed, RHEL",
    files = { [F] = "ELF", ["/etc/os-release"] = "ID=\"rhel\"\nID_LIKE=\"fedora\"\n" }, paths = { getcap = "" },
    rule = { path = F, capability = "cap_net_raw+ep" }, want = NOK,
    want_out = "(package libcap)",
  },
  {
    name = "getcap fails",
    files = FILE, exec = { [GET] = { rc = 1, stderr = "Failed to get capabilities of file\n" } },
    rule = { path = F, capability = "cap_net_raw+ep" }, want = NOK, want_out = "getcap: Failed to get capabilities",
  },
  {
    name = "getcap error on stdout",
    files = FILE, exec = on(F .. " (Permission denied)\n"),
    rule = { path = F, capability = "cap_net_raw+ep" }, want = NOK, want_out = "unexpected getcap output",
  },
  -- invalid rules
  { name = "no path", rule = { capability = "cap_net_raw+ep" }, want = NOK, want_out = "path must be an absolute path" },
  { name = "relative path", rule = { path = "ping", capability = "cap_net_raw+ep" }, want = NOK, want_out = "path must be an absolute path" },
  { name = "no capability", rule = { path = F }, want = NOK, want_out = "capability is mandatory" },
  { name = "empty capability", rule = { path = F, capability = " " }, want = NOK, want_out = "capability is mandatory" },
  { name = "invalid capability type", rule = { path = F, capability = { 1 } }, want = NOK, want_out = "capability must be a string or a list of strings" },
  { name = "invalid name", rule = { path = F, capability = "net_raw+ep" }, want = NOK, want_out = "invalid capability name net_raw" },
  { name = "invalid flags", rule = { path = F, capability = "cap_net_raw+ex" }, want = NOK, want_out = "invalid capability cap_net_raw+ex" },
  { name = "no flag after +", rule = { path = F, capability = "cap_net_raw+" }, want = NOK, want_out = "no flag after +" },
  { name = "present without flags", rule = { path = F, capability = "cap_net_raw" }, want = NOK, want_out = "no flags, as cap_net_raw+ep, for state present" },
  { name = "invalid state", rule = { path = F, capability = "cap_net_raw+ep", state = "query" }, want = NOK, want_out = "state must be present or absent" },
  { name = "unknown argument", rule = { path = F, capability = "cap_net_raw+ep", recursive = true }, want = NOK, want_out = "unknown argument recursive" },
  {
    name = "conflicting rules",
    rules = {
      { path = F, capability = "cap_net_raw+ep" },
      { path = F, capability = "cap_chown,cap_net_raw", state = "absent" },
    },
    want = NOK, want_out = "conflicting rules for the capability cap_net_raw of /usr/bin/ping",
  },
  -- fix
  {
    name = "fix: add a capability",
    action = "fix",
    files = FILE, exec = { [GET] = { stdout = "" }, ["setcap cap_net_raw=ep " .. F] = {} },
    rule = { path = F, capability = "cap_net_raw+ep" }, want = OK,
    want_ran = { GET, "setcap cap_net_raw=ep " .. F }, want_out = "set the capabilities of /usr/bin/ping: cap_net_raw=ep",
  },
  {
    name = "fix: merged with the capabilities of the file",
    action = "fix",
    files = FILE, exec = { [GET] = { stdout = F .. " = cap_chown+ep\n" }, ["setcap cap_chown,cap_net_admin,cap_net_raw=ep " .. F] = {} },
    rule = { path = F, capability = "cap_net_raw,cap_net_admin+ep" }, want = OK,
    want_ran = { "setcap cap_chown,cap_net_admin,cap_net_raw=ep " .. F },
  },
  {
    name = "fix: = replaces the flags",
    action = "fix",
    files = FILE, exec = { [GET] = { stdout = F .. " cap_chown=ep cap_net_raw=eip\n" }, ["setcap cap_chown,cap_net_raw=ep " .. F] = {} },
    rule = { path = F, capability = "cap_net_raw=ep" }, want = OK,
    want_ran = { "setcap cap_chown,cap_net_raw=ep " .. F },
  },
  {
    name = "fix: flags grouped",
    action = "fix",
    files = FILE, exec = { [GET] = { stdout = F .. " cap_chown=ip\n" }, ["setcap cap_chown=ip cap_net_raw=p " .. F] = {} },
    rule = { path = F, capability = "cap_net_raw+p" }, want = OK,
    want_ran = { "setcap cap_chown=ip cap_net_raw=p " .. F },
  },
  {
    name = "fix: remove one capability",
    action = "fix",
    files = FILE, exec = { [GET] = { stdout = F .. " cap_chown,cap_net_raw=ep\n" }, ["setcap cap_chown=ep " .. F] = {} },
    rule = { path = F, capability = "cap_net_raw", state = "absent" }, want = OK,
    want_ran = { "setcap cap_chown=ep " .. F },
  },
  {
    name = "fix: remove the last capability",
    action = "fix",
    files = FILE, exec = { [GET] = { stdout = F .. " cap_net_raw=ep\n" }, ["setcap -r " .. F] = {} },
    rule = { path = F, capability = "cap_net_raw+ep", state = "absent" }, want = OK,
    want_ran = { "setcap -r " .. F }, want_out = "set the capabilities of /usr/bin/ping: no capability",
  },
  {
    name = "fix: all the capabilities but one",
    action = "fix",
    files = FILE, exec = { [GET] = { stdout = F .. " =ep\n" }, ["setcap =ep cap_chown-ep " .. F] = {} },
    rule = { path = F, capability = "cap_chown", state = "absent" }, want = OK,
    want_ran = { "setcap =ep cap_chown-ep " .. F },
  },
  {
    name = "fix: all the capabilities, one more flag for one",
    action = "fix",
    files = FILE, exec = { [GET] = { stdout = F .. " =ep cap_chown,cap_kill-ep\n" }, ["setcap =ep cap_chown-ep cap_kill=eip " .. F] = {} },
    rule = { path = F, capability = "cap_kill+eip" }, want = OK,
    want_ran = { "setcap =ep cap_chown-ep cap_kill=eip " .. F },
  },
  {
    name = "fix: all",
    action = "fix",
    files = FILE, exec = { [GET] = { stdout = F .. " cap_chown=ep\n" }, ["setcap =ep " .. F] = {} },
    rule = { path = F, capability = "all+ep" }, want = OK,
    want_ran = { "setcap =ep " .. F },
  },
  {
    name = "fix on target changes nothing",
    action = "fix",
    files = FILE, exec = on(F .. " cap_net_raw=ep\n"),
    rule = { path = F, capability = "cap_net_raw+ep" }, want = OK, want_not_ran = "setcap",
  },
  {
    name = "fix: a target setcap would refuse is not tried",
    action = "fix",
    files = FILE, exec = on(F .. " cap_chown=p\n"),
    rule = { path = F, capability = "cap_net_raw+ep" }, want = NOK, want_not_ran = "setcap",
  },
  {
    name = "fix: setcap fails",
    action = "fix",
    files = FILE, exec = { [GET] = { stdout = "" }, ["setcap cap_net_raw=ep " .. F] = { rc = 1, stderr = "Failed to set capabilities on file `/usr/bin/ping' (Operation not supported)\n" } },
    rule = { path = F, capability = "cap_net_raw+ep" }, want = NOK, want_out = "Operation not supported",
  },
  {
    name = "fix: setcap not installed",
    action = "fix",
    files = { [F] = "ELF", ["/etc/os-release"] = "ID=alpine\n" }, exec = { [GET] = { stdout = "" } }, paths = { setcap = "" },
    rule = { path = F, capability = "cap_net_raw+ep" }, want = NOK, want_out = "setcap is not installed (package libcap)",
  },
  {
    name = "fix: two rules on the same file",
    action = "fix",
    files = FILE,
    exec = {
      [GET] = { { stdout = "" }, { stdout = F .. " cap_net_raw=ep\n" } },
      ["setcap cap_net_raw=ep " .. F] = {},
      ["setcap cap_net_admin,cap_net_raw=ep " .. F] = {},
    },
    rules = {
      { path = F, capability = "cap_net_raw+ep" },
      { path = F, capability = "cap_net_admin+ep" },
    },
    want = OK, want_ran = { "setcap cap_net_raw=ep " .. F, "setcap cap_net_admin,cap_net_raw=ep " .. F },
  },
  {
    name = "fix: a missing file is not created",
    action = "fix",
    rule = { path = F, capability = "cap_net_raw+ep" }, want = NOK, want_not_ran = "setcap",
  },
  { name = "fixable", action = "fixable", files = FILE, rule = { path = F, capability = "cap_net_raw+ep" }, want = NA },
}

return obj
