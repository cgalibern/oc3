-- pkglock: a package kept from upgrading, or not, by the lock of the
-- package manager: a hold of apt, a versionlock of dnf or yum, a lock of
-- zypper, a version pinned in the world of apk.
local text = require("text")
local args = require("args")
local pkgmgr = require("pkgmgr")

local KNOWN = { name = true, state = true }

local UNSUPPORTED = {
  version = "a lock keeps the version installed when the fix runs: install the version wanted first, with the package class",
}

-- The packages of the plugins giving the versionlock command.
local PLUGINS = { dnf = "python3-dnf-plugin-versionlock", yum = "yum-plugin-versionlock" }

local WORLD = "/etc/apk/world"
local APK_DB = "/lib/apk/db/installed"

local obj = {
  class = "pkglock",
  prefix = "OSVC_COMP_PKGLOCK_",
  description = [[
* Verify a package is locked, kept at its installed version by the package manager, or not
* Debian family: a hold of apt-mark (apt-mark hold, unhold, showhold)
* Red Hat family: a versionlock of dnf, or of yum on the older releases; the plugin of the command is needed (python3-dnf-plugin-versionlock, yum-plugin-versionlock): without it the rule is NOK, with the package to install
* SUSE family: a lock of zypper (addlock, removelock, locks); a lock of zypper also prevents the install and the removal of the package
* Alpine: the version installed pinned in /etc/apk/world (apk add name=version), the unlock back to the name alone (apk add name); a pin adds a package installed as a dependency only to the world
* The lock keeps the version installed when the fix runs: the version argument is refused, install the version wanted first
* A fix locks a package not installed on apt, dnf, yum and zypper as these commands do; on Alpine the package must be installed
* The fix verifies the lock list after its change
]],
  example = { name = "tzdata", state = "locked" },
  form = {
    desc = "A rule keeping a package at its installed version, or letting it upgrade.",
    inputs = {
      { id = "name", label = "Package", type = "string", mandatory = true,
        help = "The package name, as kernel or openssl. No wildcard, no version." },
      { id = "state", label = "State", type = "string", default = "locked", candidates = { "locked", "unlocked" },
        help = "locked: the package is kept at its installed version. unlocked: the package upgrades as the others." },
    },
  },
}

-- The rules of the run, by package: the state, for the conflicts.
local wanted = {}

local function state(rule) return rule.state or "locked" end

function obj.validate(rule)
  if type(rule) ~= "table" then return "a rule is a dict" end
  local err = args.check_keys(rule, KNOWN, UNSUPPORTED)
  if err then return err end
  if rule.name == nil then return "name is mandatory" end
  if not args.is_word(rule.name, "%w%+%-%._:") then
    return "invalid package name " .. tostring(rule.name) .. ": no space, no wildcard, not starting with -"
  end
  if rule.state ~= nil and rule.state ~= "locked" and rule.state ~= "unlocked" then
    return "state must be locked or unlocked"
  end
  local prev = wanted[rule.name]
  if prev ~= nil and prev ~= state(rule) then
    return string.format("package %s is both locked and unlocked by the rules", rule.name)
  end
  wanted[rule.name] = state(rule)
end

-- The host.

local host

-- backend returns the package manager of the host: { mgr }; nil, why and
-- the exit code: NA for a host the class does not know, NOK for a package
-- manager missing.
local function backend()
  if host ~= nil then return host.mgr and host or nil, host.err, host.code end
  local family, err = pkgmgr.family()
  host = { code = NOK }
  if family == nil then
    host.err, host.code = err, NA
    return nil, err, NA
  end
  if family == "debian" then
    if cmd.which("apt-mark") then host.mgr = "apt" else host.err = "apt-mark is not installed" end
  elseif family == "redhat" then
    if cmd.which("dnf") then host.mgr = "dnf"
    elseif cmd.which("yum") then host.mgr = "yum"
    else host.err = "neither dnf nor yum is installed" end
  elseif family == "suse" then
    if cmd.which("zypper") then host.mgr = "zypper" else host.err = "zypper is not installed" end
  elseif family == "alpine" then
    if cmd.which("apk") then host.mgr = "apk" else host.err = "apk is not installed" end
  end
  if host.mgr == nil then return nil, host.err, host.code end
  return host
end

local function failure(r)
  local s = text.trim(r.stderr)
  if s == "" then s = text.trim(r.stdout) end
  return s
end

-- The lock lists, each returning the locks: { [name] = { entries } }, or
-- nil and why.
local LIST = {}

function LIST.apt()
  local r = cmd.read({ "apt-mark", "showhold" })
  if r.rc ~= 0 then return nil, string.format("apt-mark showhold: exit %d: %s", r.rc, failure(r)) end
  local set = {}
  for _, line in ipairs(text.lines(r.stdout)) do
    local name = text.trim(line)
    if name ~= "" then
      set[name] = { name }
      -- a package of a foreign architecture: name:arch
      set[(name:gsub(":.*$", ""))] = { name }
    end
  end
  return set
end

-- versionlock lists the locks of dnf or yum: the entries name-[epoch:]
-- version-release.arch of dnf 4, [epoch:]name-version-release.arch of yum,
-- the "Package name:" lines of dnf 5; the exclusions (!) are no lock.
local function versionlock(mgr)
  local r = cmd.read({ mgr, "-q", "versionlock", "list" })
  if r.rc ~= 0 then
    local out = r.stderr .. r.stdout
    if r.rc == 127 then return nil, mgr .. " is not installed" end
    if out:lower():find("no such command") or out:lower():find("unknown argument") then
      return nil, string.format("the versionlock command of %s is not installed: install the package %s", mgr, PLUGINS[mgr])
    end
    return nil, string.format("%s versionlock list: exit %d: %s", mgr, r.rc, failure(r))
  end
  local set = {}
  local function add(name, entry)
    set[name] = set[name] or {}
    table.insert(set[name], entry)
  end
  for _, line in ipairs(text.lines(r.stdout)) do
    local s = text.trim(line)
    local n = s:match("^Package name:%s*(%S+)$")
    if n then
      add(n, n)
    elseif s ~= "" and not s:find("%s") and s:sub(1, 1) ~= "#" and s:sub(1, 1) ~= "!" then
      local name = s:gsub("^%d+:", ""):match("^(.+)%-[^-]+%-[^-]+$")
      if name then add(name, s) end
    end
  end
  return set
end

function LIST.dnf() return versionlock("dnf") end
function LIST.yum() return versionlock("yum") end

-- zypper lists its locks as a table: # | Name | Type | Repository; the
-- locks of a package, or of no type.
function LIST.zypper()
  local r = cmd.read({ "zypper", "--non-interactive", "locks" })
  if r.rc ~= 0 then return nil, string.format("zypper locks: exit %d: %s", r.rc, failure(r)) end
  local set = {}
  local iname, itype
  for _, line in ipairs(text.lines(r.stdout)) do
    if line:find("|", 1, true) then
      local cells = text.split(line, "|")
      for i, c in ipairs(cells) do cells[i] = text.trim(c) end
      if iname == nil then
        for i, c in ipairs(cells) do
          if c == "Name" then iname = i elseif c == "Type" then itype = i end
        end
      elseif cells[iname] ~= nil and cells[iname] ~= "" then
        local t = itype and cells[itype] or ""
        if t == "" or t == "package" then set[cells[iname]] = { cells[iname] } end
      end
    end
  end
  return set
end

-- world returns the entries of /etc/apk/world: { name, pin, line }, pin
-- the version constraint (=1.2-r0), "" for none.
local function world()
  local content, err = fs.read(WORLD)
  if content == nil then return nil, string.format("can't read %s: %s", WORLD, tostring(err)) end
  local l = {}
  for _, w in ipairs(text.split(content)) do
    local name, rest = w:match("^([^=<>~@]+)(.*)$")
    if name then
      local pin = rest:gsub("^@%S-([=<>~])", "%1"):match("^[=<>~].*$") or ""
      l[#l + 1] = { name = name, pin = pin, line = w }
    end
  end
  return l
end

-- An apk lock is a pin to a version: name=version.
function LIST.apk()
  local l, err = world()
  if l == nil then return nil, err end
  local set = {}
  for _, e in ipairs(l) do
    if e.pin:sub(1, 1) == "=" then set[e.name] = { e.line } end
  end
  return set
end

-- installed_version returns the version of the package apk installed, nil
-- when not installed.
local function installed_version(name)
  local content = fs.read(APK_DB)
  if content == nil then return nil end
  local cur
  for _, line in ipairs(text.lines(content)) do
    local k, v = line:match("^(%a):(.*)$")
    if k == "P" then
      cur = v
    elseif k == "V" and cur == name then
      return v
    elseif line == "" then
      cur = nil
    end
  end
  return nil
end

-- The locks, read once a run, read again after a change.
local cache

local function locks()
  if cache ~= nil then return cache end
  local b, err = backend()
  if b == nil then return nil, err end
  local set
  set, err = LIST[b.mgr]()
  if set == nil then return nil, err end
  cache = set
  return set
end

local function summary(locked) return locked and "locked" or "not locked" end

-- assess returns whether the package is on target, its lock entries, or
-- nil, the exit code and why when it can't tell.
local function assess(rule)
  local b, err, code = backend()
  if b == nil then return nil, code, err end
  local set
  set, err = locks()
  if set == nil then return nil, NOK, err end
  local entries = set[rule.name]
  return (entries ~= nil) == (state(rule) == "locked"), entries
end

function obj.check(rule)
  local ok, entries, err = assess(rule)
  if ok == nil then
    log.err("package %s: %s", rule.name, err)
    return entries
  end
  local locked = entries ~= nil
  if ok then
    log.info("package %s is %s, on target", rule.name, summary(locked))
    return OK
  end
  log.err("package %s is %s, target: %s", rule.name, summary(locked), state(rule))
  return NOK
end

function obj.fixable(rule)
  local ok, entries, err = assess(rule)
  if ok == nil then
    log.err("package %s: %s", rule.name, err)
    return entries
  end
  if not ok and host.mgr == "apk" and state(rule) == "locked" and installed_version(rule.name) == nil then
    log.err("package %s is not installed: apk can't pin its version", rule.name)
    return NOK
  end
  return OK
end

-- change returns the command of the change of the lock, nil and why.
local function change(rule, entries)
  local name, mgr = rule.name, host.mgr
  local lock = state(rule) == "locked"
  if mgr == "apt" then return { { "apt-mark", lock and "hold" or "unhold", name } } end
  if mgr == "dnf" then return { { "dnf", "-q", "versionlock", lock and "add" or "delete", name } } end
  if mgr == "yum" then
    if lock then return { { "yum", "-q", "versionlock", "add", name } } end
    -- the yum plugin deletes the entries as it lists them
    local argv = { "yum", "-q", "versionlock", "delete" }
    for _, e in ipairs(entries) do argv[#argv + 1] = e end
    return { argv }
  end
  if mgr == "zypper" then return { { "zypper", "--non-interactive", lock and "addlock" or "removelock", name } } end
  if lock then
    local v = installed_version(name)
    if v == nil then return nil, "the package is not installed: apk can't pin its version" end
    return { { "apk", "add", name .. "=" .. v } }
  end
  return { { "apk", "add", name } }
end

function obj.fix(rule)
  local ok, entries, err = assess(rule)
  if ok == nil then
    log.err("package %s: %s", rule.name, err)
    return entries
  end
  if ok then return OK end
  local what = state(rule) == "locked" and "lock" or "unlock"
  local l
  l, err = change(rule, entries)
  if l == nil then
    log.err("package %s: %s: %s", rule.name, what, err)
    return NOK
  end
  for _, argv in ipairs(l) do
    local r = cmd.change(argv)
    cache = nil
    if r.rc ~= 0 then
      log.err("package %s: %s: exit %d: %s", rule.name, table.concat(argv, " "), r.rc, failure(r))
      return NOK
    end
    log.info("package %s: %s", rule.name, table.concat(argv, " "))
  end
  ok, entries, err = assess(rule)
  if ok == nil then
    log.err("package %s: %s", rule.name, err)
    return NOK
  end
  if not ok then
    log.err("package %s is still %s after the %s", rule.name, summary(entries ~= nil), what)
    return NOK
  end
  log.info("package %s is %s", rule.name, summary(entries ~= nil))
  return OK
end

-- The tests.

local DEB = { OSVC_COMP_NODES_OS_NAME = "Linux", OSVC_COMP_NODES_OS_VENDOR = "Debian" }
local RH = { OSVC_COMP_NODES_OS_NAME = "Linux", OSVC_COMP_NODES_OS_VENDOR = "Red Hat" }
local SUSE = { OSVC_COMP_NODES_OS_NAME = "Linux", OSVC_COMP_NODES_OS_VENDOR = "SuSE" }
local ALPINE = { OSVC_COMP_NODES_OS_NAME = "Linux", OSVC_COMP_NODES_OS_VENDOR = "Alpine" }

local SHOWHOLD = "apt-mark showhold"
local DNFLIST = "dnf -q versionlock list"
local YUMLIST = "yum -q versionlock list"
local ZLOCKS = "zypper --non-interactive locks"

local DNF4_OUT = "bash-0:5.1.8-6.el9.*\nkernel-core-0:5.14.0-362.8.1.el9_3.*\n!tzdata-0:2023c-1.el9.*\n"
local DNF5_OUT = "# Added by 'versionlock add' command on 2024-03-01 10:00:00\nPackage name: bash\nevr = 5.2.26-3.fc40\n"
local YUM_OUT = "0:bash-4.2.46-34.el7.*\n1:openssl-libs-1.0.2k-26.el7_9.*\n"
local ZYPPER_OUT = [[

# | Name  | Type    | Repository | Comment
--+-------+---------+------------+--------
1 | bash  | package | (any)      |
2 | patch | patch   | (any)      |
]]

local WORLD_PINNED = "alpine-base\nbusybox=1.36.1-r29\ntzdata@edge\n"
local APK_INSTALLED = "C:Q1x\nP:busybox\nV:1.36.1-r29\nA:x86_64\n\nC:Q1y\nP:tzdata\nV:2024a-r1\nA:x86_64\n\n"

obj.tests = {
  -- apt
  {
    name = "apt: held, on target",
    env = DEB, exec = { [SHOWHOLD] = { stdout = "tzdata\nlibc6:amd64\n" } },
    rule = { name = "tzdata" }, want = OK,
    want_out = "package tzdata is locked, on target",
  },
  {
    name = "apt: a held package of a foreign architecture",
    env = DEB, exec = { [SHOWHOLD] = { stdout = "libc6:i386\n" } },
    rule = { name = "libc6", state = "locked" }, want = OK,
  },
  {
    name = "apt: not held, target locked",
    env = DEB, exec = { [SHOWHOLD] = { stdout = "" } },
    rule = { name = "tzdata", state = "locked" }, want = NOK,
    want_out = "package tzdata is not locked, target: locked",
  },
  {
    name = "apt: held, target unlocked",
    env = DEB, exec = { [SHOWHOLD] = { stdout = "tzdata\n" } },
    rule = { name = "tzdata", state = "unlocked" }, want = NOK,
    want_out = "package tzdata is locked, target: unlocked",
  },
  {
    name = "apt: not held, unlocked on target",
    env = DEB, exec = { [SHOWHOLD] = { stdout = "bash\n" } },
    rule = { name = "tzdata", state = "unlocked" }, want = OK,
    want_out = "package tzdata is not locked, on target",
  },
  {
    name = "apt: the hold list read once for several rules",
    env = DEB, exec = { [SHOWHOLD] = { { stdout = "bash\n" }, { rc = 1, stderr = "read twice" } } },
    rules = { { name = "bash" }, { name = "tzdata", state = "unlocked" } }, want = OK,
  },
  {
    name = "apt: showhold fails",
    env = DEB, exec = { [SHOWHOLD] = { rc = 100, stderr = "E: Could not open lock file\n" } },
    rule = { name = "tzdata" }, want = NOK,
    want_out = "apt-mark showhold: exit 100: E: Could not open lock file",
  },
  {
    name = "apt: no apt-mark",
    env = DEB,
    rule = { name = "tzdata" }, want = NOK,
    want_out = "apt-mark is not installed",
  },
  {
    name = "fix apt: hold, verified",
    action = "fix", env = DEB,
    exec = { [SHOWHOLD] = { { stdout = "" }, { stdout = "tzdata\n" } }, ["apt-mark hold tzdata"] = { stdout = "tzdata set on hold.\n" } },
    rule = { name = "tzdata" }, want = OK,
    want_ran = { SHOWHOLD, "apt-mark hold tzdata", SHOWHOLD },
    want_out = { "package tzdata: apt-mark hold tzdata", "package tzdata is locked" },
  },
  {
    name = "fix apt: unhold",
    action = "fix", env = DEB,
    exec = { [SHOWHOLD] = { { stdout = "tzdata\nbash\n" }, { stdout = "bash\n" } }, ["apt-mark unhold tzdata"] = {} },
    rule = { name = "tzdata", state = "unlocked" }, want = OK,
    want_ran = { "apt-mark unhold tzdata" },
  },
  {
    name = "fix apt: on target changes nothing",
    action = "fix", env = DEB,
    exec = { [SHOWHOLD] = { stdout = "tzdata\n" } },
    rule = { name = "tzdata" }, want = OK,
    want_not_ran = { "apt-mark hold" },
  },
  {
    name = "fix apt: hold fails",
    action = "fix", env = DEB,
    exec = { [SHOWHOLD] = { stdout = "" }, ["apt-mark hold nope"] = { rc = 100, stderr = "E: Unable to locate package nope\n" } },
    rule = { name = "nope" }, want = NOK,
    want_out = "apt-mark hold nope: exit 100: E: Unable to locate package nope",
  },
  {
    name = "fix apt: the hold did not stick",
    action = "fix", env = DEB,
    exec = { [SHOWHOLD] = { stdout = "" }, ["apt-mark hold ghost"] = {} },
    rule = { name = "ghost" }, want = NOK,
    want_out = "package ghost is still not locked after the lock",
  },
  {
    name = "fixable apt: OK",
    action = "fixable", env = DEB, exec = { [SHOWHOLD] = { stdout = "" } },
    rule = { name = "tzdata" }, want = OK,
  },
  {
    name = "os-release tells the family",
    files = { ["/etc/os-release"] = 'ID=ubuntu\nID_LIKE="debian"\n' },
    exec = { [SHOWHOLD] = { stdout = "tzdata\n" } },
    rule = { name = "tzdata" }, want = OK,
  },
  -- dnf and yum
  {
    name = "dnf 4: locked, on target",
    env = RH, exec = { [DNFLIST] = { stdout = DNF4_OUT } },
    rules = { { name = "bash" }, { name = "kernel-core" } }, want = OK,
  },
  {
    name = "dnf 4: an exclusion is no lock",
    env = RH, exec = { [DNFLIST] = { stdout = DNF4_OUT } },
    rule = { name = "tzdata" }, want = NOK,
    want_out = "package tzdata is not locked, target: locked",
  },
  {
    name = "dnf 5: locked, on target",
    env = RH, exec = { [DNFLIST] = { stdout = DNF5_OUT } },
    rule = { name = "bash" }, want = OK,
  },
  {
    name = "dnf: no versionlock plugin",
    env = RH,
    exec = { [DNFLIST] = { rc = 2, stderr = "No such command: versionlock. Please use /usr/bin/dnf --help\nIt could be a DNF plugin command, try: \"dnf install 'dnf-command(versionlock)'\"\n" } },
    rule = { name = "bash" }, want = NOK,
    want_out = "the versionlock command of dnf is not installed: install the package python3-dnf-plugin-versionlock",
  },
  {
    name = "yum: no versionlock plugin",
    env = RH, paths = { dnf = "" },
    exec = { [YUMLIST] = { rc = 1, stderr = "No such command: versionlock. Please use /usr/bin/yum --help\n" } },
    rule = { name = "bash" }, want = NOK,
    want_out = "install the package yum-plugin-versionlock",
  },
  {
    name = "yum: locked with an epoch, on target",
    env = RH, paths = { dnf = "" }, exec = { [YUMLIST] = { stdout = YUM_OUT } },
    rules = { { name = "bash" }, { name = "openssl-libs" } }, want = OK,
  },
  {
    name = "fix dnf: versionlock add",
    action = "fix", env = RH,
    exec = { [DNFLIST] = { { stdout = "" }, { stdout = "kernel-0:5.14.0-362.el9.*\n" } }, ["dnf -q versionlock add kernel"] = {} },
    rule = { name = "kernel" }, want = OK,
    want_ran = { DNFLIST, "dnf -q versionlock add kernel", DNFLIST },
  },
  {
    name = "fix dnf: versionlock delete",
    action = "fix", env = RH,
    exec = { [DNFLIST] = { { stdout = DNF4_OUT }, { stdout = "kernel-core-0:5.14.0-362.8.1.el9_3.*\n" } }, ["dnf -q versionlock delete bash"] = {} },
    rule = { name = "bash", state = "unlocked" }, want = OK,
    want_ran = { "dnf -q versionlock delete bash" },
  },
  {
    name = "fix dnf: no plugin, nothing run",
    action = "fix", env = RH,
    exec = { [DNFLIST] = { rc = 2, stderr = "No such command: versionlock.\n" } },
    rule = { name = "bash" }, want = NOK,
    want_not_ran = { "dnf -q versionlock add" },
    want_out = "python3-dnf-plugin-versionlock",
  },
  {
    name = "fix yum: delete the entries as listed",
    action = "fix", env = RH, paths = { dnf = "" },
    exec = { [YUMLIST] = { { stdout = YUM_OUT }, { stdout = "1:openssl-libs-1.0.2k-26.el7_9.*\n" } }, ["yum -q versionlock delete 0:bash-4.2.46-34.el7.*"] = {} },
    rule = { name = "bash", state = "unlocked" }, want = OK,
    want_ran = { "yum -q versionlock delete 0:bash-4.2.46-34.el7.*" },
  },
  {
    name = "fix yum: versionlock add",
    action = "fix", env = RH, paths = { dnf = "" },
    exec = { [YUMLIST] = { { stdout = "" }, { stdout = "0:tar-1.26-35.el7.*\n" } }, ["yum -q versionlock add tar"] = {} },
    rule = { name = "tar" }, want = OK,
    want_ran = { "yum -q versionlock add tar" },
  },
  {
    name = "red hat: neither dnf nor yum",
    env = RH, paths = { dnf = "", yum = "" },
    rule = { name = "bash" }, want = NOK,
    want_out = "neither dnf nor yum is installed",
  },
  -- zypper
  {
    name = "zypper: locked, on target; a patch lock is no package lock",
    env = SUSE, exec = { [ZLOCKS] = { stdout = ZYPPER_OUT } },
    rules = { { name = "bash" }, { name = "patch", state = "unlocked" } }, want = OK,
  },
  {
    name = "zypper: no lock",
    env = SUSE, exec = { [ZLOCKS] = { stdout = "There are no package locks defined.\n" } },
    rule = { name = "bash" }, want = NOK,
  },
  {
    name = "fix zypper: addlock",
    action = "fix", env = SUSE,
    exec = { [ZLOCKS] = { { stdout = "There are no package locks defined.\n" }, { stdout = ZYPPER_OUT } },
      ["zypper --non-interactive addlock bash"] = { stdout = "Specified lock has been successfully added.\n" } },
    rule = { name = "bash" }, want = OK,
    want_ran = { "zypper --non-interactive addlock bash" },
  },
  {
    name = "fix zypper: removelock",
    action = "fix", env = SUSE,
    exec = { [ZLOCKS] = { { stdout = ZYPPER_OUT }, { stdout = "There are no package locks defined.\n" } },
      ["zypper --non-interactive removelock bash"] = {} },
    rule = { name = "bash", state = "unlocked" }, want = OK,
    want_ran = { "zypper --non-interactive removelock bash" },
  },
  -- apk
  {
    name = "apk: pinned, on target",
    env = ALPINE, paths = { apk = "/sbin/apk" }, files = { [WORLD] = WORLD_PINNED },
    rule = { name = "busybox" }, want = OK,
  },
  {
    name = "apk: a tag is no pin",
    env = ALPINE, paths = { apk = "/sbin/apk" }, files = { [WORLD] = WORLD_PINNED },
    rule = { name = "tzdata" }, want = NOK,
    want_out = "package tzdata is not locked, target: locked",
  },
  {
    name = "apk: no world",
    env = ALPINE, paths = { apk = "/sbin/apk" },
    rule = { name = "busybox" }, want = NOK,
    want_out = "can't read /etc/apk/world",
  },
  {
    name = "fix apk: pin the installed version",
    action = "fix", env = ALPINE,
    files = { [WORLD] = WORLD_PINNED, [APK_DB] = APK_INSTALLED },
    exec = { ["apk add tzdata=2024a-r1"] = { files = { [WORLD] = "alpine-base\nbusybox=1.36.1-r29\ntzdata=2024a-r1\n" } } },
    rule = { name = "tzdata" }, want = OK,
    want_ran = { "apk add tzdata=2024a-r1" },
  },
  {
    name = "fix apk: unpin",
    action = "fix", env = ALPINE,
    files = { [WORLD] = WORLD_PINNED, [APK_DB] = APK_INSTALLED },
    exec = { ["apk add busybox"] = { files = { [WORLD] = "alpine-base\nbusybox\ntzdata@edge\n" } } },
    rule = { name = "busybox", state = "unlocked" }, want = OK,
    want_ran = { "apk add busybox" },
  },
  {
    name = "fix apk: not installed",
    action = "fix", env = ALPINE, paths = { apk = "/sbin/apk" },
    files = { [WORLD] = WORLD_PINNED, [APK_DB] = APK_INSTALLED },
    rule = { name = "curl" }, want = NOK,
    want_not_ran = { "apk" },
    want_out = "the package is not installed: apk can't pin its version",
  },
  {
    name = "fixable apk: not installed",
    action = "fixable", env = ALPINE, paths = { apk = "/sbin/apk" },
    files = { [WORLD] = WORLD_PINNED, [APK_DB] = APK_INSTALLED },
    rule = { name = "curl" }, want = NOK,
  },
  -- other hosts
  {
    name = "an unsupported os is not applicable",
    env = { OSVC_COMP_NODES_OS_NAME = "SunOS", OSVC_COMP_NODES_OS_VENDOR = "Oracle" },
    rule = { name = "bash" }, want = NA,
    want_out = "unsupported os",
  },
  {
    name = "an unknown distribution is not applicable",
    env = { OSVC_COMP_NODES_OS_NAME = "Linux", OSVC_COMP_NODES_OS_VENDOR = "Gentoo" },
    rule = { name = "bash" }, want = NA,
    want_out = "unsupported distribution gentoo",
  },
  -- invalid rules
  { name = "no name", env = DEB, rule = { state = "locked" }, want = NOK, want_out = "name is mandatory" },
  { name = "an option as a name", env = DEB, rule = { name = "-a" }, want = NOK, want_out = "invalid package name" },
  { name = "a wildcard", env = DEB, rule = { name = "kernel*" }, want = NOK, want_out = "no wildcard" },
  { name = "an invalid state", env = DEB, rule = { name = "bash", state = "held" }, want = NOK, want_out = "state must be locked or unlocked" },
  { name = "a version", env = DEB, rule = { name = "bash", version = "5.1" }, want = NOK, want_out = "version is not supported: a lock keeps the version installed" },
  { name = "an unknown argument", env = DEB, rule = { name = "bash", force = true }, want = NOK, want_out = "unknown argument force" },
  { name = "a rule is a dict", env = DEB, rule = "bash", want = NOK, want_out = "a rule is a dict" },
  {
    name = "locked and unlocked by two rules",
    env = DEB, exec = { [SHOWHOLD] = { stdout = "" } },
    rules = { { name = "bash" }, { name = "bash", state = "unlocked" } }, want = NOK,
    want_out = "package bash is both locked and unlocked by the rules",
    want_not_ran = { "apt-mark" },
  },
}

return obj
