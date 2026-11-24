-- package: packages installed or removed, through the package manager of
-- the distribution: dpkg and apt, rpm and dnf, yum or zypper, apk.
local text = require("text")

local obj = {
  class = "package",
  prefix = "OSVC_COMP_PACKAGES_",
  description = [[
* Verify a list of packages is installed or removed
* A '-' prefix before the package name means the package should be removed
* No prefix before the package name means the package should be installed
* The package version is not checked
]],
  example = { "bzip2", "-zip", "zip" },
  form = {
    desc = "A rule defining a set of packages, fed to the 'packages' compliance object for it to check each package installed or not-installed status.",
    format = "list",
    inputs = {
      { id = "pkgname", label = "Package name", type = "string", mandatory = true,
        help = "Use '-' as a prefix to set 'not installed' as the target state. Use '*' as a wildcard for package name expansion for operating systems able to list packages available for installation." },
    },
  },
}

-- The distributions, by the vendor the collector knows (lower case) or the
-- ID and ID_LIKE of /etc/os-release.
local FAMILIES = {
  ubuntu = "debian", debian = "debian",
  ["red hat"] = "redhat", redhat = "redhat", centos = "redhat", oracle = "redhat",
  rhel = "redhat", fedora = "redhat", rocky = "redhat", almalinux = "redhat", ol = "redhat",
  suse = "suse", sles = "suse", opensuse = "suse", ["opensuse-leap"] = "suse", ["opensuse-tumbleweed"] = "suse",
  alpine = "alpine",
}

local I386 = { i386 = true, i586 = true, i686 = true, ia32 = true }

-- The state of a run: the names of the rules, the conflicts, the
-- installed packages, the changes of a fix.
local wanted = {}
local blacklisted = {}
local installed, load_err, load_logged
local family
local adds, dels, queued = {}, {}, {}

-- names returns the package names of a rule: a name, or a list of names.
local function names(rule)
  if type(rule) == "string" then return { rule } end
  if type(rule) ~= "table" then return nil end
  for k in pairs(rule) do
    if type(k) ~= "number" then return nil end
  end
  return rule
end

-- parse returns the bare name of a rule name, and whether the package is
-- to be removed: "+zip", "zip" and "-zip" name zip. The blanks around a
-- name are dropped, as a form may keep them.
local function parse(s)
  s = text.trim(s):gsub("^%+", "")
  if s:sub(1, 1) == "-" then return s:sub(2), true end
  return s, false
end

function obj.validate(rule)
  local l = names(rule)
  if l == nil then return "a rule is a package name or a list of package names" end
  for _, s in ipairs(l) do
    if type(s) ~= "string" then return "a package name is a string" end
    local name = parse(s)
    -- a name is an operand of the package manager: no option, one word
    if text.trim(s) ~= "" and (name == "" or name:sub(1, 1) == "-" or name:find("[%s%c]")) then
      return "invalid package name " .. string.format("%q", s)
    end
  end
  for _, s in ipairs(l) do
    if text.trim(s) == "" then
      log.err("one of the package name is empty")
    else
      local name, del = parse(s)
      if not blacklisted[name] then
        if wanted[name] ~= nil and wanted[name] ~= del then
          log.err("conflict with the package %s: trying to add the package and del the package at the same time the package is now blacklisted", name)
          blacklisted[name] = true
        end
        wanted[name] = del
      end
    end
  end
end

local function lower_env(name)
  local v = sys.getenv(name)
  if v == nil or v == "" then return nil end
  return v:lower()
end

-- detect returns the family of the distribution, or nil and why not.
local function detect()
  local os_name = lower_env("OSVC_COMP_NODES_OS_NAME") or sys.os
  if os_name ~= "linux" then return nil, "unsupported os" end
  local vendor = lower_env("OSVC_COMP_NODES_OS_VENDOR")
  local candidates = { vendor }
  local release = sys.os_release()
  if release.ID ~= nil then candidates[#candidates + 1] = release.ID:lower() end
  for _, w in ipairs(text.split((release.ID_LIKE or ""):lower())) do candidates[#candidates + 1] = w end
  for _, v in ipairs(candidates) do
    if FAMILIES[v] ~= nil then return FAMILIES[v] end
  end
  if vendor == nil then return nil, "the OSVC_COMP_NODES_OS_VENDOR env var is not set" end
  return nil, "unsupported os"
end

-- the base of a name.arch, as rpm and yum list them
local function base(name)
  return name:match("^(.*)%.[^%.]*$") or name
end

local function query(argv)
  local r = cmd.read(argv)
  if r.rc ~= 0 then
    return nil, string.format("can not fetch installed packages list: %s: exit %d: %s",
      argv[1], r.rc, text.trim(r.stderr))
  end
  return r.stdout
end

-- load returns the set of the installed packages, read once a run.
local function load()
  if installed ~= nil or load_err ~= nil then return installed, load_err end
  local f, err = detect()
  if f == nil then
    load_err = err
    return nil, err
  end
  family = f
  local set, out = {}, nil
  if f == "debian" and cmd.which("dpkg-query") then
    out, err = query({ "dpkg-query", "-W", "--showformat=${db:Status-Abbrev} ${binary:Package}\n" })
    for _, line in ipairs(text.lines(out or "")) do
      local status, name = line:match("^(%S+)%s+(%S+)")
      -- the second letter of the status: i for installed
      if status ~= nil and status:sub(2, 2) == "i" then
        set[name] = true
        set[(name:gsub(":.*$", ""))] = true
      end
    end
  elseif (f == "redhat" or f == "suse") and cmd.which("rpm") then
    out, err = query({ "rpm", "-qa", "--qf", "%{NAME}.%{ARCH}\n" })
    for _, name in ipairs(text.lines(out or "")) do
      name = text.trim(name)
      if name ~= "" then
        set[name] = true
        set[base(name)] = true
      end
    end
  elseif f == "alpine" and cmd.which("apk") then
    out, err = query({ "apk", "info" })
    for _, name in ipairs(text.lines(out or "")) do
      name = text.trim(name)
      if name ~= "" then set[name] = true end
    end
  else
    err = "unsupported os"
  end
  if out == nil then
    load_err = err
    return nil, err
  end
  installed = set
  return installed
end

-- loaded returns the installed packages, the error logged once a run.
local function loaded()
  local set, err = load()
  if set == nil and not load_logged then
    log.err(err)
    load_logged = true
  end
  return set
end

-- is_installed tells whether the package is installed; a name with *
-- for an install is installed when one of the installed names matches.
local function is_installed(set, name, del)
  if set[name] then return true end
  if del or not name:find("*", 1, true) then return false end
  local pattern = "^" .. text.escape(name):gsub("%%%*", ".*") .. "$"
  for k in pairs(set) do
    if k:match(pattern) then return true end
  end
  return false
end

local function merge(a, b)
  if a == NOK or b == NOK then return NOK end
  if a == OK or b == OK then return OK end
  return NA
end

function obj.check(rule)
  local set = loaded()
  if set == nil then return NA end
  local ret = OK
  for _, s in ipairs(names(rule)) do
    local name, del = parse(s)
    if s ~= "" and not blacklisted[name] then
      if del then
        if is_installed(set, name, del) then
          log.err("package %s is installed, but should not be", name)
          ret = NOK
        else
          log.info("package %s is not installed", name)
        end
      elseif is_installed(set, name, del) then
        log.info("package %s is installed", name)
      else
        log.err("package %s is not installed, but should be", name)
        ret = NOK
      end
    end
  end
  return ret
end

function obj.fixable(rule)
  return NA
end

-- fix queues the packages to install and remove: finish removes then
-- installs them, each in one command.
function obj.fix(rule)
  local set = loaded()
  if set == nil then return NA end
  for _, s in ipairs(names(rule)) do
    local name, del = parse(s)
    if s ~= "" and not blacklisted[name] and not queued[name] and is_installed(set, name, del) == del then
      queued[name] = true
      if del then dels[#dels + 1] = name else adds[#adds + 1] = name end
    end
  end
  return NA
end

local function sorted_keys(set)
  local l = {}
  for k in pairs(set) do l[#l + 1] = k end
  table.sort(l)
  return l
end

local function concat(a, b)
  local l = {}
  for _, x in ipairs(a) do l[#l + 1] = x end
  for _, x in ipairs(b) do l[#l + 1] = x end
  return l
end

-- filter_arch keeps, of the name.arch of a name listed more than once,
-- the noarch and the arch of the node: the i386 one alone on a 32 bits
-- node.
local function filter_arch(set, name, arch)
  local keys = sorted_keys(set)
  local n = 0
  for _, k in ipairs(keys) do
    if base(k) == name then n = n + 1 end
  end
  if n < 2 then return end
  if I386[arch] then
    local n32, last = 0, nil
    for _, k in ipairs(keys) do
      local a = k:sub(#name + 2)
      if base(k) == name and I386[a] then
        n32, last = n32 + 1, k
        set[k] = nil
      elseif base(k) == name and k ~= name .. ".noarch" then
        set[k] = nil
      end
    end
    if n32 == 1 then set[last] = true end
    return
  end
  for _, k in ipairs(keys) do
    if base(k) == name and k ~= name .. ".noarch" and k ~= name .. "." .. arch then set[k] = nil end
  end
end

local ARCHS = { amd64 = "x86_64", arm64 = "aarch64" }

-- expand returns the names the package manager lists for the names, the
-- wildcards expanded, of the arch of the node for yum and dnf.
local function expand(manager, l)
  local r = cmd.read(concat({ manager, "list" }, l))
  if r.rc ~= 0 then
    return nil, string.format("%s list: exit %d: %s", manager, r.rc, text.trim(r.stderr))
  end
  local set = {}
  for _, line in ipairs(text.lines(r.stdout)) do
    if manager == "apt" then
      local parts = text.split(line, "/")
      if #parts >= 2 then set[parts[1]] = true end
    else
      local f = text.split(line)
      if #f == 3 then set[f[1]] = true end
    end
  end
  if manager ~= "apt" then
    local arch = lower_env("OSVC_COMP_NODES_OS_ARCH") or ARCHS[sys.arch] or sys.arch
    for _, name in ipairs(l) do filter_arch(set, name, arch) end
  end
  local expanded = sorted_keys(set)
  if #expanded == 0 then return nil, "no package matches " .. table.concat(l, " ") end
  return expanded
end

-- manager returns the package manager installing and removing packages.
local function manager()
  if family == "debian" and cmd.which("apt") then return "apt" end
  if family == "redhat" and cmd.which("dnf") then return "dnf" end
  if family == "redhat" and cmd.which("yum") then return "yum" end
  if family == "suse" and cmd.which("zypper") then return "zypper" end
  if family == "alpine" and cmd.which("apk") then return "apk" end
  return nil
end

local COMMANDS = {
  apt = { add = { "apt-get", "install", "--allow-unauthenticated", "-y" }, del = { "apt-get", "remove", "-y" } },
  dnf = { add = { "dnf", "-y", "install" }, del = { "dnf", "-y", "remove" } },
  yum = { add = { "yum", "-y", "install" }, del = { "yum", "-y", "remove" } },
  zypper = { add = { "zypper", "install", "-y" }, del = { "zypper", "remove", "-y" } },
  apk = { add = { "apk", "add" }, del = { "apk", "del" } },
}

local function change(what, l)
  local m = manager()
  if m == nil then
    log.err("no package manager to %s %s", what == "add" and "install" or "remove", table.concat(l, " "))
    return NA
  end
  local failure = what == "add" and "package install" or "package uninstall"
  if what == "add" and (m == "apt" or m == "dnf" or m == "yum") then
    local expanded, err = expand(m, l)
    if expanded == nil then
      log.err("%s: %s", failure, err)
      return NOK
    end
    l = expanded
  end
  local argv = concat(COMMANDS[m][what], l)
  log.info(table.concat(argv, " "))
  local opts
  if m == "apt" then opts = { env = { DEBIAN_FRONTEND = "noninteractive" } } end
  local r = cmd.change(argv, opts)
  if text.trim(r.stdout) ~= "" then log.info(text.trim(r.stdout)) end
  if r.rc ~= 0 then
    log.err("%s: %s: exit %d: %s", failure, argv[1], r.rc, text.trim(r.stderr))
    return NOK
  end
  if what == "add" then
    log.info("adding the following packages: %s", table.concat(l, " "))
  else
    log.info("delete the following packages: %s", table.concat(l, " "))
  end
  return OK
end

-- finish removes then installs the packages a fix queued, and fails a run
-- whose conflicting packages were left aside.
function obj.finish(action)
  if action == "fixable" or installed == nil then return nil end
  local ret = NA
  if action == "fix" then
    if #dels > 0 then ret = merge(ret, change("del", dels)) end
    if #adds > 0 then ret = merge(ret, change("add", adds)) end
  end
  if next(blacklisted) ~= nil then
    log.err("some packages are blacklisted can't do a full %s", action)
    ret = NOK
  end
  return ret
end

local DEB = { OSVC_COMP_NODES_OS_NAME = "Linux", OSVC_COMP_NODES_OS_VENDOR = "Ubuntu" }
local RH = { OSVC_COMP_NODES_OS_NAME = "Linux", OSVC_COMP_NODES_OS_VENDOR = "Red Hat", OSVC_COMP_NODES_OS_ARCH = "amd64" }
local RH586 = { OSVC_COMP_NODES_OS_NAME = "Linux", OSVC_COMP_NODES_OS_VENDOR = "redhat", OSVC_COMP_NODES_OS_ARCH = "i586" }
local DPKG = "dpkg-query -W --showformat=${db:Status-Abbrev} ${binary:Package}\n"
local DPKG_OUT = { stdout = "ii  accountsservice\nii  acl\nii  acpi-support\nii  bind9-dnsutils\n"
  .. "rc  zip\nii  libc6:amd64\nhi  tar\n" }
local RPM = "rpm -qa --qf %{NAME}.%{ARCH}\n"
local RPM_OUT = { stdout = "make.x86_64\nyum-metadata-parser.x86_64\nnss-tools.x86_64\ntar.x86_64\npython3.11.x86_64" }
local YUM_LIST = { stdout = [[
Installed Packages
bash.x86_64                                          5.1.8-6.el9_1                       @rhel-9-for-x86_64-baseos-rpms
Available Packages
bash-completion.noarch                               1:2.11-4.el9                        @anaconda
bash-completion.amd64                                1:2.11-4.el9                        @anaconda
systemd-container.i686                               252-14.el9_2.3                      rhel-9-for-x86_64-baseos-rpms
systemd-container.i586                               252-14.el9_2.3                      rhel-9-for-x86_64-baseos-rpms
systemd-container.noarch                             252-14.el9_2.3                      rhel-9-for-x86_64-baseos-rpms
systemd-container.x86_64                             252-14.el9_2.3                      rhel-9-for-x86_64-baseos-rpms
iproute.amd64                                        6.1.0-1.el9                         @rhel-9-for-x86_64-baseos-rpms
iproute.x86_64                                       6.1.0-1.el9                         @rhel-9-for-x86_64-baseos-rpms
]] }
local YUM_LIST_SPECIFIED = { stdout = [[
bash.x86_64                                          5.1.8-6.el9_1                       @rhel-9-for-x86_64-baseos-rpms
bash-completion.amd64                                1:2.11-4.el9                        @anaconda
systemd-container.i686                               252-14.el9_2.3                      rhel-9-for-x86_64-baseos-rpms
systemd-container.amd64                              252-14.el9_2.3                      rhel-9-for-x86_64-baseos-rpms
iproute.amd64                                        6.1.0-1.el9                         @rhel-9-for-x86_64-baseos-rpms
]] }

obj.tests = {
  {
    name = "dpkg: all the packages installed",
    env = DEB, exec = { [DPKG] = DPKG_OUT },
    rule = { "acl", "acpi-support", "bind9-dnsutils" }, want = OK,
    want_out = { "package acl is installed", "package bind9-dnsutils is installed" },
  },
  {
    name = "dpkg: a package missing, one removed with its configuration left",
    env = DEB, exec = { [DPKG] = DPKG_OUT },
    rule = { "acl", "foo", "zip" }, want = NOK,
    want_out = { "package foo is not installed, but should be", "package zip is not installed, but should be" },
  },
  {
    name = "dpkg: a multiarch name, a held package, a removed package",
    env = DEB, exec = { [DPKG] = DPKG_OUT },
    rules = { "libc6", "libc6:amd64", "tar", "-zip", "-foo" }, want = OK,
    want_out = { "package zip is not installed", "package foo is not installed" },
  },
  {
    name = "dpkg: a package installed, but should not be",
    env = DEB, exec = { [DPKG] = DPKG_OUT },
    rule = { "-acpi-support", "acl", "-zip" }, want = NOK,
    want_out = "package acpi-support is installed, but should not be",
  },
  {
    name = "a wildcard install matches the installed names",
    env = DEB, exec = { [DPKG] = DPKG_OUT },
    rule = { "bind9-*", "acpi*" }, want = OK,
  },
  {
    name = "rpm: the names with and without arch",
    env = RH, exec = { [RPM] = RPM_OUT },
    rules = { "make", "make.x86_64", "nss-tools", "python3.11", "-zip" }, want = OK,
  },
  {
    name = "rpm: packages to remove installed",
    env = RH, exec = { [RPM] = RPM_OUT },
    rule = { "-make", "tar", "-yum-metadata-parser" }, want = NOK,
    want_out = { "package make is installed, but should not be", "package yum-metadata-parser is installed, but should not be" },
  },
  {
    name = "the family of os-release without the vendor of the collector",
    files = { ["/etc/os-release"] = 'ID="rocky"\nID_LIKE="rhel centos fedora"\n' },
    exec = { [RPM] = RPM_OUT },
    rule = "tar", want = OK,
  },
  {
    name = "no vendor: not applicable",
    exec = { [RPM] = RPM_OUT, [DPKG] = DPKG_OUT },
    rule = "tar", want = NA, want_out = "the OSVC_COMP_NODES_OS_VENDOR env var is not set",
  },
  {
    name = "not linux: not applicable",
    env = { OSVC_COMP_NODES_OS_NAME = "SunOS", OSVC_COMP_NODES_OS_VENDOR = "Oracle" },
    rule = "tar", want = NA, want_out = "unsupported os", want_not_ran = "rpm",
  },
  {
    name = "no rpm: not applicable",
    env = RH, paths = { rpm = "" },
    rule = "tar", want = NA, want_out = "unsupported os",
  },
  {
    name = "the list fails: not applicable",
    env = RH, exec = { [RPM] = { rc = 1, stderr = "rpmdb: locked" } },
    rules = { "tar", "make" }, want = NA, want_out = "can not fetch installed packages list",
  },
  {
    name = "a package added and removed is blacklisted",
    env = DEB, exec = { [DPKG] = DPKG_OUT },
    rules = { { "acl", "foo" }, { "-foo" } }, want = NOK,
    want_out = { "conflict with the package foo", "package acl is installed",
                 "some packages are blacklisted can't do a full check" },
  },
  {
    name = "an option as a name runs none",
    env = DEB, exec = { [DPKG] = DPKG_OUT },
    rules = { "acl", "--force-yes" }, want = NOK, want_out = "invalid package name", want_not_ran = "dpkg-query",
  },
  {
    name = "an empty name is ignored",
    env = DEB, exec = { [DPKG] = DPKG_OUT },
    rule = { "", "acl" }, want = OK, want_out = "one of the package name is empty",
  },
  {
    name = "fixable",
    action = "fixable", env = DEB, exec = { [DPKG] = DPKG_OUT },
    rule = "acl", want = NA,
  },
  {
    name = "fix with apt: one removal, then one install of the expanded names",
    action = "fix", env = DEB,
    exec = {
      [DPKG] = DPKG_OUT,
      ["apt list xsol zip zzuf"] = { stdout = "Listing... Done\nxsol/lunar 0.31-15 amd64\nzip/lunar,now 3.0-13 amd64 [installed,automatic]\nzip/lunar 3.0-13 i386\nzzuf/lunar 0.15-2build1 amd64\n" },
      ["apt-get remove -y acl acpi-support"] = {},
      ["apt-get install --allow-unauthenticated -y xsol zip zzuf"] = {},
    },
    rules = { { "xsol", "-acl", "zip", "bind9-dnsutils" }, { "zzuf", "-acpi-support", "-foo" } }, want = OK,
    want_ran = { "apt-get remove -y acl acpi-support", "apt list xsol zip zzuf",
                 "apt-get install --allow-unauthenticated -y xsol zip zzuf" },
    want_out = { "adding the following packages: xsol zip zzuf", "delete the following packages: acl acpi-support" },
  },
  {
    name = "fix with yum, of the arch of the node",
    action = "fix", env = RH, paths = { dnf = "" },
    exec = {
      [RPM] = RPM_OUT,
      ["yum list bash systemd-container bash-completion iproute"] = YUM_LIST,
      ["yum -y install bash-completion.amd64 bash-completion.noarch bash.x86_64 iproute.amd64 systemd-container.noarch"] = {},
    },
    rule = { "bash", "systemd-container", "bash-completion", "iproute" }, want = OK,
    want_ran = "yum -y install bash-completion.amd64 bash-completion.noarch bash.x86_64 iproute.amd64 systemd-container.noarch",
  },
  {
    name = "fix with dnf on a 32 bits node",
    action = "fix", env = RH586,
    exec = {
      [RPM] = RPM_OUT,
      ["dnf list bash systemd-container bash-completion iproute"] = YUM_LIST,
      ["dnf -y install bash-completion.noarch bash.x86_64 systemd-container.noarch"] = {},
    },
    rule = { "bash", "systemd-container", "bash-completion", "iproute" }, want = OK,
    want_ran = "dnf -y install bash-completion.noarch bash.x86_64 systemd-container.noarch",
    want_not_ran = "yum",
  },
  {
    name = "fix with dnf: the names with an arch, the 32 bits one alone",
    action = "fix", env = RH586,
    exec = {
      [RPM] = RPM_OUT,
      ["dnf list bash.x86_64 systemd-container bash-completion.amd64 iproute.amd64"] = YUM_LIST_SPECIFIED,
      ["dnf -y install bash-completion.amd64 bash.x86_64 iproute.amd64 systemd-container.i686"] = {},
    },
    rule = { "bash.x86_64", "systemd-container", "bash-completion.amd64", "iproute.amd64" }, want = OK,
    want_ran = "dnf -y install bash-completion.amd64 bash.x86_64 iproute.amd64 systemd-container.i686",
  },
  {
    name = "fix with zypper",
    action = "fix", env = { OSVC_COMP_NODES_OS_NAME = "Linux", OSVC_COMP_NODES_OS_VENDOR = "SuSE" },
    exec = {
      [RPM] = RPM_OUT,
      ["zypper remove -y tar"] = {},
      ["zypper install -y vim"] = {},
    },
    rule = { "vim", "-tar", "make" }, want = OK,
    want_ran = { "zypper remove -y tar", "zypper install -y vim" },
  },
  {
    name = "fix with apk",
    action = "fix", env = { OSVC_COMP_NODES_OS_NAME = "Linux", OSVC_COMP_NODES_OS_VENDOR = "Alpine" },
    exec = {
      ["apk info"] = { stdout = "musl\nbusybox\ncurl\n" },
      ["apk del curl"] = {},
      ["apk add bash"] = {},
    },
    rule = { "bash", "-curl", "musl" }, want = OK,
    want_ran = { "apk info", "apk del curl", "apk add bash" },
  },
  {
    name = "fix on target changes nothing",
    action = "fix", env = DEB, exec = { [DPKG] = DPKG_OUT, ["apt list"] = {} },
    rule = { "acl", "-zip" }, want = NA, want_not_ran = { "apt-get", "apt" },
  },
  {
    name = "fix: the install fails",
    action = "fix", env = DEB,
    exec = {
      [DPKG] = DPKG_OUT,
      ["apt list foo"] = { stdout = "Listing... Done\nfoo/lunar 1.0 amd64\n" },
      ["apt-get install --allow-unauthenticated -y foo"] = { rc = 100, stderr = "E: Unable to locate package foo" },
    },
    rule = "foo", want = NOK, want_out = "package install: apt-get: exit 100: E: Unable to locate package foo",
  },
  {
    name = "fix: no package matches",
    action = "fix", env = DEB,
    exec = { [DPKG] = DPKG_OUT, ["apt list foo"] = { stdout = "Listing... Done\n" } },
    rule = "foo", want = NOK, want_out = "no package matches foo", want_not_ran = "apt-get",
  },
  {
    name = "fix without a package manager",
    action = "fix", env = DEB, exec = { [DPKG] = DPKG_OUT },
    rule = "foo", want = NA, want_out = "no package manager to install foo",
  },
  {
    name = "fix leaves the blacklisted packages aside",
    action = "fix", env = DEB,
    exec = {
      [DPKG] = DPKG_OUT,
      ["apt list bar"] = { stdout = "bar/lunar 1.0 amd64\n" },
      ["apt-get install --allow-unauthenticated -y bar"] = {},
    },
    rules = { "foo", "bar", "-foo" }, want = NOK,
    want_ran = "apt-get install --allow-unauthenticated -y bar",
    want_out = "some packages are blacklisted can't do a full fix",
  },
  {
    name = "historical form: a list of names, an add, a removal, a wildcard",
    env = { OSVC_COMP_NODES_OS_NAME = "Linux", OSVC_COMP_NODES_OS_VENDOR = "Ubuntu",
            OSVC_COMP_PACKAGES_1 = '["acl", "-zip", "bind9-*"]' },
    exec = { [DPKG] = DPKG_OUT }, want = OK,
    want_out = { "package acl is installed", "package zip is not installed" },
  },
  {
    name = "historical form: the blanks around a name are dropped",
    env = { OSVC_COMP_NODES_OS_NAME = "Linux", OSVC_COMP_NODES_OS_VENDOR = "Ubuntu",
            OSVC_COMP_PACKAGES_1 = '[" acl", "-zip ", " foo "]' },
    exec = { [DPKG] = DPKG_OUT }, want = NOK,
    want_out = { "package acl is installed", "package foo is not installed, but should be" },
  },
  {
    name = "historical form: an empty list is no rule",
    env = { OSVC_COMP_NODES_OS_NAME = "Linux", OSVC_COMP_NODES_OS_VENDOR = "Ubuntu",
            OSVC_COMP_PACKAGES_1 = '[]' },
    want = NA, want_not_ran = "dpkg-query",
  },
}

return obj
