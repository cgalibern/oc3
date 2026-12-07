-- repo: a package repository present or absent, enabled or disabled, and
-- its signing key: a deb822 .sources file or a one-line .list file of apt,
-- a section of a .repo file of dnf, yum or zypper.
local text = require("text")
local args = require("args")
local backup = require("backup")
local pkgmgr = require("pkgmgr")

local APT_DIR = "/etc/apt/sources.list.d"
local KEYRINGS = "/etc/apt/keyrings"
local RPM_KEYS = "/etc/pki/rpm-gpg"
local REPO_DIRS = { redhat = "/etc/yum.repos.d", suse = "/etc/zypp/repos.d" }
local ARMOR = "-----BEGIN PGP PUBLIC KEY BLOCK-----"
local ARMOR_END = "-----END PGP PUBLIC KEY BLOCK-----"

-- The arguments of both families, then the ones of each family: a rule
-- naming one of these is of the family.
local COMMON = {
  name = true, state = true, family = true, enabled = true, file = true, options = true,
  key = true, key_url = true, key_file = true, update_cache = true,
}
local DEB = { "types", "uris", "suites", "components", "architectures", "signed_by", "format" }
local RPM = { "description", "baseurl", "mirrorlist", "metalink", "gpgcheck", "gpgkey" }

local KNOWN = {}
for k in pairs(COMMON) do KNOWN[k] = true end
for _, k in ipairs(DEB) do KNOWN[k] = true end
for _, k in ipairs(RPM) do KNOWN[k] = true end

-- The arguments a rule of state absent takes.
local ABSENT = { name = true, state = true, family = true, file = true, format = true,
  key = true, key_url = true, key_file = true, update_cache = true }

-- The fields of a deb822 stanza and the options of a .repo section the
-- class sets from its arguments, not through options.
local DEB_FIELDS = { types = true, uris = true, suites = true, components = true, architectures = true,
  ["signed-by"] = true, enabled = true }
local LIST_OPTIONS = { arch = true, ["signed-by"] = true }
local RPM_KEYS_SET = { name = true, baseurl = true, mirrorlist = true, metalink = true, enabled = true,
  gpgcheck = true, gpgkey = true }

-- The options of a .repo section holding a boolean, 1 and yes the same.
local RPM_BOOLS = {
  enabled = true, gpgcheck = true, repo_gpgcheck = true, pkg_gpgcheck = true, skip_if_unavailable = true,
  autorefresh = true, keeppackages = true, module_hotfixes = true, sslverify = true, countme = true,
  enabled_metadata = true, gpgautoimport = true, deltarpm = true, fastestmirror = true,
}
-- The options of a .repo section holding a list of urls.
local RPM_LISTS = { baseurl = true, gpgkey = true }

local CACHE = {
  apt = { "apt-get", "update" },
  dnf = { "dnf", "-q", "makecache" },
  yum = { "yum", "-q", "makecache" },
  zypper = { "zypper", "--non-interactive", "refresh" },
}

local obj = {
  class = "repo",
  prefix = "OSVC_COMP_REPO_",
  description = [[
* Verify a package repository is defined (state present) or not (state absent), enabled or disabled, and its signing key installed
* One class for both families of package managers, the family of a rule told by its arguments, or by family: deb (apt) or rpm (dnf, yum, zypper)
* The arguments of the deb family: types, uris, suites, components, architectures, signed_by, format; of the rpm family: description, baseurl, mirrorlist, metalink, gpgcheck, gpgkey; a rule mixing them is invalid
* A rule of one family is not applicable (NA) on a host of the other family, so a rule set can define the same repository for both; a rule of no family applies on both
* Debian family: a file of /etc/apt/sources.list.d, <name>.sources in the deb822 format (the default) or <name>.list with one line an entry (format list); the file is the repository: one stanza holding the fields of the rule and no other, or the lines of the rule and no other; a file of the same name in the other format is removed
* Rpm family: the section [name] of a .repo file of /etc/yum.repos.d (/etc/zypp/repos.d on SUSE), <name>.repo by default; the section holds the options of the rule and no other; the other sections of the file are kept; a section of the same name in another .repo file of the directory is removed
* A repository the rule defines belongs to the rule: a field or an option added by hand is reported, and removed by the next fix
* Without uris (deb) nor baseurl, mirrorlist or metalink (rpm), a rule sets enabled and options on a repository defined elsewhere: the deb822 file <name>.sources (or file), the sections [name] of the .repo files of the directory (or of file); a repository not defined is not enabled
* enabled: true by default for a repository defined by the rule; a one-line .list entry has no enabled field, and is refused
* options: the other fields of the stanza (as Check-Valid-Until), the other options of the line (as trusted), the other options of the section (as priority, exclude, skip_if_unavailable); a dict, or key=value lines; they need the family
* The key: key (the ASCII-armored key) or key_url (fetched by the fix when the key file is missing, not fetched again by a check), installed as key_file: /etc/apt/keyrings/<name>.asc by default (.gpg for a key_url ending so, a binary key), /etc/pki/rpm-gpg/RPM-GPG-KEY-<name> for the rpm family; Signed-By (or the signed-by option of a line) defaults to the key file, gpgkey to file://<key file>; dnf imports the key at the first use of the repository
* signed_by is a list of key files or fingerprints, or the ASCII-armored key itself, embedded in the stanza of a deb822 file
* State absent removes the file of a deb repository (<name>.sources and <name>.list without file), the sections [name] of the .repo files of the directory (or of file), a file left without section with them; and the key file when the rule names key, key_url or key_file
* update_cache: after a fix that changed something, refresh the metadata of the package manager, once a run (apt-get update, dnf makecache, yum makecache, zypper refresh)
* A copy of a file is kept before the fix changes or removes it, in the backup directory of the agent session
]],
  example = {
    name = "docker", uris = "https://download.docker.com/linux/debian", suites = "bookworm", components = "stable",
    key_url = "https://download.docker.com/linux/debian/gpg",
  },
  form = {
    desc = "A rule defining a package repository, deb or rpm, or enabling, disabling or removing one. Fill the inputs of the family of the repository only.",
    inputs = {
      { id = "name", label = "Name", type = "string", mandatory = true,
        help = "The repository: the base name of its file for the deb family, the id of its section for the rpm family. Letters, digits, '.', '_' and '-'." },
      { id = "state", label = "State", type = "string", default = "present", candidates = { "present", "absent" },
        help = "present: the repository is defined. absent: it is not." },
      { id = "family", label = "Family", type = "string", candidates = { "deb", "rpm" },
        help = "The family of the repository, told by the other arguments when empty: a rule of a family is not applicable on a host of the other family." },
      { id = "enabled", label = "Enabled", type = "boolean",
        help = "Whether the repository is enabled. Default true for a repository the rule defines; empty leaves a repository defined elsewhere as it is." },
      { id = "file", label = "File", type = "string",
        help = "The file name, in the directory of the family: <name>.sources, <name>.list or <name>.repo by default." },
      { id = "options", label = "Options", type = "text",
        help = "The other fields of the deb822 stanza, options of the one-line entry, or options of the .repo section: a dict, or key=value lines, as priority=10." },
      -- deb
      { id = "uris", label = "URIs (deb)", type = "list of string",
        help = "The URIs of the repository, as https://deb.debian.org/debian." },
      { id = "suites", label = "Suites (deb)", type = "list of string",
        help = "The suites, as bookworm, or a path ending with / for a flat repository." },
      { id = "components", label = "Components (deb)", type = "list of string",
        help = "The components, as main contrib; none for a flat repository." },
      { id = "types", label = "Types (deb)", type = "list of string", default = "deb", candidates = { "deb", "deb-src" },
        help = "deb, deb-src, or both." },
      { id = "architectures", label = "Architectures (deb)", type = "list of string",
        help = "The architectures to fetch, as amd64. Empty: the ones of apt." },
      { id = "signed_by", label = "Signed by (deb)", type = "string",
        help = "The key files or fingerprints the repository is signed by, or the ASCII-armored key (deb822 only). Default: the key file of key or key_url." },
      { id = "format", label = "Format (deb)", type = "string", default = "deb822", candidates = { "deb822", "list" },
        help = "deb822: a .sources file. list: a .list file, one line an entry." },
      -- rpm
      { id = "description", label = "Description (rpm)", type = "string",
        help = "The name= option of the section. Default: the name of the rule." },
      { id = "baseurl", label = "Base URL (rpm)", type = "list of string",
        help = "The URLs of the repository." },
      { id = "mirrorlist", label = "Mirror list (rpm)", type = "string",
        help = "The URL of a list of mirrors." },
      { id = "metalink", label = "Metalink (rpm)", type = "string",
        help = "The URL of a metalink." },
      { id = "gpgcheck", label = "GPG check (rpm)", type = "boolean",
        help = "Whether the signatures of the packages are verified. Empty: not set, the default of the package manager." },
      { id = "gpgkey", label = "GPG key (rpm)", type = "list of string",
        help = "The URLs of the keys. Default: file://<key file> with key or key_url." },
      -- key
      { id = "key", label = "Key", type = "text",
        help = "The ASCII-armored public key signing the repository, installed as key_file." },
      { id = "key_url", label = "Key URL", type = "string",
        help = "The URL of the key, fetched by the fix when the key file is missing." },
      { id = "key_file", label = "Key file", type = "string",
        help = "The path of the key file. Default: /etc/apt/keyrings/<name>.asc (.gpg for a binary key_url ending so), /etc/pki/rpm-gpg/RPM-GPG-KEY-<name>." },
      { id = "update_cache", label = "Update cache", type = "boolean", default = false,
        help = "Refresh the metadata of the package manager after a fix that changed something." },
    },
  },
}

-- Arguments.

local function has(rule, keys)
  for _, k in ipairs(keys) do
    if rule[k] ~= nil then return k end
  end
end

local function state(rule) return rule.state or "present" end

-- words returns the words of a string, or of a list of strings; nil when
-- the value is none or a word holds a control character.
local function words(v)
  local l
  if type(v) == "string" then
    l = text.split(v)
  elseif type(v) == "table" then
    l = {}
    for k, x in pairs(v) do
      if type(k) ~= "number" or type(x) ~= "string" then return nil end
    end
    for _, x in ipairs(v) do
      for _, w in ipairs(text.split(x)) do l[#l + 1] = w end
    end
  else
    return nil
  end
  for _, w in ipairs(l) do
    if w:find("%c") then return nil end
  end
  return l
end

-- urls returns the urls of a string or a list, split on spaces and commas
-- as dnf reads them.
local function urls(v)
  local l = {}
  local src = type(v) == "table" and v or { v }
  for _, x in ipairs(src) do
    for u in tostring(x):gmatch("[^%s,]+") do l[#l + 1] = u end
  end
  return l
end

local function is_url(s) return s:find("^[%a][%w+.%-]*:%S+$") ~= nil end

local function is_inline(s) return type(s) == "string" and s:find(ARMOR, 1, true) ~= nil end

local function line_str(v)
  return type(v) == "string" and not v:find("[%c]")
end

-- family returns the family of the rule: its family argument, or the one
-- its arguments or file tell; nil for a rule of both; nil and why for a
-- rule mixing them.
local function rule_family(rule)
  local d, r = has(rule, DEB), has(rule, RPM)
  if d and r then
    return nil, string.format("%s is an argument of the deb family, %s of the rpm family: a rule is of one family", d, r)
  end
  local f = (d and "deb") or (r and "rpm")
  if type(rule.file) == "string" then
    local ff
    if rule.file:find("%.repo$") then ff = "rpm" elseif rule.file:find("%.sources$") or rule.file:find("%.list$") then ff = "deb" end
    if f and ff and f ~= ff then return nil, string.format("file %s is not a file of the %s family", rule.file, f) end
    f = f or ff
  end
  if rule.family ~= nil then
    if f and rule.family ~= f then
      return nil, string.format("%s is an argument of the %s family, not of the %s family", d or r or "file", f, rule.family)
    end
    f = rule.family
  end
  return f
end

local function has_key(rule) return rule.key ~= nil or rule.key_url ~= nil end

-- deb_format returns the format of a deb repository: deb822 or list.
local function deb_format(rule)
  if rule.format then return rule.format end
  if type(rule.file) == "string" and rule.file:find("%.list$") then return "list" end
  return "deb822"
end

local function deb_file(rule)
  if rule.file then return rule.file end
  return rule.name .. (deb_format(rule) == "list" and ".list" or ".sources")
end

local function is_deb_def(rule) return rule.uris ~= nil end
local function is_rpm_def(rule) return has(rule, { "baseurl", "mirrorlist", "metalink" }) ~= nil end

-- signed_paths returns the key file signed_by names, when it names one.
local function signed_path(rule)
  if type(rule.signed_by) ~= "string" or is_inline(rule.signed_by) then return nil end
  local l = text.split(rule.signed_by)
  if #l == 1 and l[1]:sub(1, 1) == "/" then return l[1] end
end

-- key_path returns the key file of the rule on a host of the family.
local function key_path(rule, fam)
  if rule.key_file then return rule.key_file end
  if fam == "deb" then
    local p = has_key(rule) and signed_path(rule)
    if p then return p end
    local ext = (type(rule.key_url) == "string" and rule.key_url:find("%.gpg$")) and ".gpg" or ".asc"
    return KEYRINGS .. "/" .. rule.name .. ext
  end
  return RPM_KEYS .. "/RPM-GPG-KEY-" .. rule.name
end

-- parse_options returns the options of the rule as a dict: a dict, or the
-- key=value lines of a text, as the form gives them; nil and why.
local function parse_options(v)
  if type(v) ~= "string" then return v end
  local d = {}
  for _, line in ipairs(text.lines(v)) do
    if text.trim(line) ~= "" then
      local k, x = line:match("^%s*([^=]-)%s*=%s*(.-)%s*$")
      if k == nil or k == "" then return nil, "options must be a dict, or key=value lines" end
      d[k] = x
    end
  end
  return d
end

local function check_options(rule, fam)
  if rule.options == nil then return nil end
  local o, err = parse_options(rule.options)
  if o == nil then return err end
  if type(o) ~= "table" then return "options must be a dict" end
  rule.options = o
  if fam == nil then return "options needs the family of the repository: set family" end
  local list = fam == "deb" and deb_format(rule) == "list"
  for k, v in pairs(o) do
    if type(k) ~= "string" then return "options must be a dict" end
    local ok
    if fam == "rpm" then ok = k:find("^[%a][%w_.%-]*$") else ok = k:find("^[%a][%w%-]*$") end
    if not ok then return "invalid option name " .. k end
    local lk = k:lower()
    if fam == "rpm" and RPM_KEYS_SET[lk] then return string.format("option %s is set by an argument of the class", k) end
    if fam == "deb" and not list and DEB_FIELDS[lk] then return string.format("option %s is set by an argument of the class", k) end
    if list and LIST_OPTIONS[lk] then return string.format("option %s is set by an argument of the class", k) end
    if type(v) == "string" then
      if v:find("%c") then return "option " .. k .. " must be on one line" end
      if list and (v == "" or v:find("[%s%]]")) then return "option " .. k .. " of a one-line entry must be one word" end
    elseif type(v) == "number" then
      if v ~= v or v == math.huge or v == -math.huge then return "invalid value of option " .. k end
    elseif type(v) ~= "boolean" then
      return "option " .. k .. " must be a string, a number or a boolean"
    end
  end
end

local function check_deb(rule)
  if rule.format ~= nil and rule.format ~= "deb822" and rule.format ~= "list" then
    return "format must be deb822 or list"
  end
  if rule.format and rule.file then
    local want = rule.format == "list" and "%.list$" or "%.sources$"
    if not rule.file:find(want) then return string.format("file %s is not a file of the %s format", rule.file, rule.format) end
  end
  local list = deb_format(rule) == "list"
  if rule.enabled ~= nil and list then
    return "enabled is not supported by the one-line format: use the deb822 format"
  end
  if not is_deb_def(rule) then
    local k = has(rule, { "types", "suites", "components", "architectures", "signed_by" })
    if k then return string.format("%s defines a repository: uris is mandatory", k) end
    return nil
  end
  for _, k in ipairs({ "types", "uris", "suites", "components", "architectures" }) do
    if rule[k] ~= nil and words(rule[k]) == nil then return k .. " must be a string or a list of strings" end
  end
  local l = words(rule.uris)
  if #l == 0 then return "uris is empty" end
  for _, u in ipairs(l) do
    if not is_url(u) then return "invalid uri " .. u end
  end
  for _, t in ipairs(words(rule.types or "deb")) do
    if t ~= "deb" and t ~= "deb-src" then return "invalid type " .. t .. ": deb or deb-src" end
  end
  local suites = words(rule.suites or "")
  if #suites == 0 then return "suites is mandatory with uris" end
  local flat = 0
  for _, s in ipairs(suites) do
    if s:sub(-1) == "/" then flat = flat + 1 end
  end
  local comps = words(rule.components or "")
  if flat > 0 and #comps > 0 then return "a suite ending with / is a flat repository: it has no components" end
  if flat == 0 and #comps == 0 then return "components is mandatory, unless the suite is a path ending with /" end
  for _, a in ipairs(words(rule.architectures or "")) do
    if not a:find("^[%w%-]+$") then return "invalid architecture " .. a end
  end
  local sb = rule.signed_by
  if sb ~= nil then
    if type(sb) ~= "string" or sb == "" then return "signed_by must be a string" end
    if is_inline(sb) then
      if list then return "an inline key in signed_by needs the deb822 format" end
      if has_key(rule) then return "signed_by holds a key: key and key_url are for a key file" end
      if not sb:find(ARMOR_END, 1, true) then return "signed_by holds an incomplete key" end
    elseif sb:find("%c") then
      return "signed_by must be key files or fingerprints, or an ASCII-armored key"
    else
      if list and sb:find("[%]]") then return "invalid signed_by" end
      local p = signed_path(rule)
      if has_key(rule) and rule.key_file and p and p ~= rule.key_file then
        return string.format("signed_by %s is not key_file %s", p, rule.key_file)
      end
    end
  end
end

local function check_rpm(rule)
  if not is_rpm_def(rule) then
    local k = has(rule, { "description", "gpgcheck", "gpgkey" })
    if k then return string.format("%s defines a repository: baseurl, mirrorlist or metalink is mandatory", k) end
    return nil
  end
  if rule.baseurl ~= nil then
    if words(rule.baseurl) == nil then return "baseurl must be a string or a list of strings" end
    local l = urls(rule.baseurl)
    if #l == 0 then return "baseurl is empty" end
    for _, u in ipairs(l) do
      if not is_url(u) then return "invalid baseurl " .. u end
    end
  end
  for _, k in ipairs({ "mirrorlist", "metalink" }) do
    if rule[k] ~= nil and not (type(rule[k]) == "string" and is_url(rule[k])) then return k .. " must be an url" end
  end
  if rule.description ~= nil and not line_str(rule.description) then return "description must be a string, on one line" end
  if rule.gpgkey ~= nil then
    if words(rule.gpgkey) == nil then return "gpgkey must be a string or a list of strings" end
    for _, u in ipairs(urls(rule.gpgkey)) do
      if not is_url(u) then return "invalid gpgkey " .. u end
    end
  end
end

-- The rules of the run: the families of the repositories by name, the
-- repositories of the deb files, the keys of the key files.
local seen, deb_files, key_files = {}, {}, {}

function obj.validate(rule)
  if type(rule) ~= "table" then return "a rule is a dict" end
  local err = args.check_keys(rule, KNOWN)
  if err then
    if err:find("^unknown argument") then err = err .. ": an option of the repository goes in options" end
    return err
  end
  if rule.name == nil then return "name is mandatory" end
  if not args.is_word(rule.name, "%w._%-") or rule.name:sub(1, 1) == "." then
    return "invalid name " .. tostring(rule.name) .. ": letters, digits, '.', '_' and '-'"
  end
  if rule.state ~= nil and rule.state ~= "present" and rule.state ~= "absent" then return "state must be present or absent" end
  if rule.family ~= nil and rule.family ~= "deb" and rule.family ~= "rpm" then return "family must be deb or rpm" end
  err = args.check_bools(rule, { "enabled", "gpgcheck", "update_cache" })
  if err then return err end
  if rule.file ~= nil then
    if type(rule.file) ~= "string" or not rule.file:find("^[%w_][%w._%-]*$") then
      return "file must be a file name, without directory: letters, digits, '.', '_' and '-'"
    end
    if not (rule.file:find("%.repo$") or rule.file:find("%.sources$") or rule.file:find("%.list$")) then
      return "file must end with .sources or .list (deb), .repo (rpm)"
    end
  end
  local fam
  fam, err = rule_family(rule)
  if err then return err end
  -- the key
  if rule.key ~= nil and rule.key_url ~= nil then return "key and key_url are mutually exclusive" end
  if rule.key ~= nil then
    if type(rule.key) ~= "string" or not rule.key:find(ARMOR, 1, true) or not rule.key:find(ARMOR_END, 1, true) then
      return "key must be an ASCII-armored public key"
    end
  end
  if rule.key_url ~= nil and not (type(rule.key_url) == "string" and rule.key_url:find("^https?://%S+$")) then
    return "key_url must be an http or https url"
  end
  if rule.key_file ~= nil then
    local p = rule.key_file
    if type(p) ~= "string" or p:sub(1, 1) ~= "/" or p:find("%c") or p:find("%s") or p:sub(-1) == "/"
      or p:find("/%.%.?/") or p:find("/%.%.?$") then
      return "key_file must be an absolute path of a file"
    end
    if fam == "deb" and not (p:find("%.asc$") or p:find("%.gpg$")) then
      return "key_file must end with .asc (an ASCII-armored key) or .gpg (a binary key), as apt reads them"
    end
    if rule.key ~= nil and p:find("%.gpg$") then return "key is ASCII-armored: key_file must not end with .gpg" end
  end
  if state(rule) == "absent" then
    local l = {}
    for k in pairs(rule) do
      if not ABSENT[k] then l[#l + 1] = k end
    end
    table.sort(l)
    if #l > 0 then return string.format("%s has no meaning with state absent", table.concat(l, ", ")) end
  end
  if fam == "deb" or (fam == nil and has(rule, DEB)) then
    err = check_deb(rule)
    if err then return err end
  end
  if fam == "rpm" then
    err = check_rpm(rule)
    if err then return err end
  end
  err = check_options(rule, fam)
  if err then return err end
  if state(rule) == "present" and not is_deb_def(rule) and not is_rpm_def(rule)
    and rule.enabled == nil and rule.options == nil and not has_key(rule) then
    return "nothing to verify: uris (deb) or baseurl, mirrorlist, metalink (rpm) to define the repository, enabled, options, key or key_url"
  end
  -- the rules of the same repository, file or key file
  for _, f in ipairs(seen[rule.name] or {}) do
    if f == "any" or fam == nil or f == fam then
      return string.format("repository %s is set by two rules", rule.name)
    end
  end
  seen[rule.name] = seen[rule.name] or {}
  table.insert(seen[rule.name], fam or "any")
  if fam == "deb" then
    local f = deb_file(rule)
    if deb_files[f] and deb_files[f] ~= rule.name then
      return string.format("file %s holds the repositories %s and %s", f, deb_files[f], rule.name)
    end
    deb_files[f] = rule.name
  end
  if rule.key_file then
    local src = rule.key or rule.key_url or ""
    if key_files[rule.key_file] ~= nil and key_files[rule.key_file] ~= src then
      return string.format("key_file %s holds two different keys", rule.key_file)
    end
    key_files[rule.key_file] = src
  end
end

-- Host.

local host_detail, host_err

-- host_family returns the family of the host, deb or rpm, and the family
-- of its distribution; nil and why for a host the class does not support.
local function host_family()
  if host_detail == nil and host_err == nil then
    host_detail, host_err = pkgmgr.family()
    if host_detail == "alpine" then host_detail, host_err = nil, "the repositories of apk are not supported" end
  end
  if host_detail == nil then return nil, host_err end
  return host_detail == "debian" and "deb" or "rpm", host_detail
end

-- Files.

local function exists(p)
  local st = fs.stat(p)
  return st ~= nil and st.type == "file"
end

local function dirname(p) return p:match("^(.*)/[^/]*$") or "/" end

-- edit returns the lines with the operations applied: { from, to, lines },
-- the lines from..to replaced by the lines, an insertion before from when
-- to is from - 1. The operations do not overlap.
local function edit(lines, ops)
  table.sort(ops, function(a, b) return a.from > b.from end)
  local out = {}
  for i, l in ipairs(lines) do out[i] = l end
  for _, op in ipairs(ops) do
    for _ = op.from, op.to do table.remove(out, op.from) end
    for k, l in ipairs(op.lines or {}) do table.insert(out, op.from + k - 1, l) end
  end
  return out
end

local function is_void(line) return line:find("^%s*$") ~= nil or line:find("^%s*[#;]") ~= nil end

-- The deb822 format.

-- parse_deb822 returns the stanzas of a deb822 file: { first, last,
-- fields = { name, lname, first, last, value } }, a value continued on the
-- lines starting with a space, " ." an empty line.
local function parse_deb822(lines)
  local stanzas, cur, field = {}, nil, nil
  for i, line in ipairs(lines) do
    if line:find("^%s*$") then
      cur, field = nil, nil
    elseif line:sub(1, 1) == "#" then
      -- a comment, inside a stanza or not
    elseif line:find("^[ \t]") then
      if field then
        local v = text.trim(line)
        if v == "." then v = "" end
        field.value = field.value .. "\n" .. v
        field.last, cur.last = i, i
      end
    else
      local n, v = line:match("^([^:%s]+):(.*)$")
      if n then
        if cur == nil then
          cur = { first = i, last = i, fields = {} }
          stanzas[#stanzas + 1] = cur
        end
        field = { name = n, lname = n:lower(), first = i, last = i, value = text.trim(v) }
        cur.fields[#cur.fields + 1] = field
        cur.last = i
      else
        field = nil
      end
    end
  end
  return stanzas
end

local function sorted_words(s, slash)
  local l = text.split(s)
  if slash then
    for i, w in ipairs(l) do l[i] = (w:gsub("/+$", "")) end
  end
  table.sort(l)
  return table.concat(l, " ")
end

-- norm_deb returns the value of a deb822 field as compared.
local function norm_deb(lname, v)
  if lname == "uris" then return sorted_words(v, true) end
  if lname == "types" or lname == "suites" or lname == "components" or lname == "architectures" then
    return sorted_words(v)
  end
  if lname == "signed-by" then
    if is_inline(v) then
      local l = {}
      for _, x in ipairs(text.lines(v)) do
        x = text.trim(x)
        if x ~= "" then l[#l + 1] = x end
      end
      return table.concat(l, "\n")
    end
    return sorted_words(v)
  end
  if lname == "enabled" then
    local b = args.bool(text.trim(v))
    if b ~= nil then return b and "yes" or "no" end
  end
  return text.trim(v)
end

local function opt_str(v, fam)
  if type(v) == "boolean" then
    if fam == "rpm" then return v and "1" or "0" end
    return v and "yes" or "no"
  end
  if type(v) == "number" and v % 1 == 0 then return string.format("%d", v) end
  return tostring(v)
end

local function sorted_keys(t)
  local l = {}
  for k in pairs(t or {}) do l[#l + 1] = k end
  table.sort(l)
  return l
end

local function joined(v) return table.concat(words(v) or {}, " ") end

-- signed_by returns the Signed-By of a deb repository, nil for none.
local function signed_by(rule)
  if rule.signed_by then return rule.signed_by end
  if has_key(rule) then return key_path(rule, "deb") end
end

-- deb822_fields returns the fields of the stanza of the rule: { name,
-- value }, in their order.
local function deb822_fields(rule)
  local l = {}
  local function add(n, v) l[#l + 1] = { name = n, lname = n:lower(), value = v } end
  add("Types", joined(rule.types or "deb"))
  add("URIs", joined(rule.uris))
  add("Suites", joined(rule.suites))
  if rule.components then add("Components", joined(rule.components)) end
  if rule.architectures then add("Architectures", joined(rule.architectures)) end
  local sb = signed_by(rule)
  if sb then add("Signed-By", is_inline(sb) and text.trim(sb) or joined(sb)) end
  if args.bool(rule.enabled) == false then add("Enabled", "no") end
  for _, k in ipairs(sorted_keys(rule.options)) do add(k, opt_str(rule.options[k], "deb")) end
  return l
end

local function field_lines(name, value)
  local l = text.lines(value)
  if #l <= 1 then return { name .. ": " .. value } end
  local out = { name .. ":" }
  for _, x in ipairs(l) do
    x = text.trim(x)
    out[#out + 1] = " " .. (x == "" and "." or x)
  end
  return out
end

local function render_deb822(rule)
  local out = {}
  for _, f in ipairs(deb822_fields(rule)) do
    for _, x in ipairs(field_lines(f.name, f.value)) do out[#out + 1] = x end
  end
  return text.join(out)
end

local function show(v)
  if is_inline(v) then return "an inline key" end
  if v == "" then return "empty" end
  return v
end

-- diff_deb822 returns the differences of the stanza with the rule.
local function diff_deb822(rule, stanza)
  local l = {}
  local by = {}
  for _, f in ipairs(stanza.fields) do
    if by[f.lname] == nil then by[f.lname] = f end
  end
  local wanted = {}
  for _, w in ipairs(deb822_fields(rule)) do
    wanted[w.lname] = true
    local f = by[w.lname]
    if w.lname ~= "enabled" then
      if f == nil then
        l[#l + 1] = string.format("%s is not set, target: %s", w.name, show(w.value))
      elseif norm_deb(w.lname, f.value) ~= norm_deb(w.lname, w.value) then
        l[#l + 1] = string.format("%s is %s, target: %s", w.name, show(f.value), show(w.value))
      end
    end
  end
  local en = by.enabled and norm_deb("enabled", by.enabled.value) or "yes"
  local want = args.bool(rule.enabled) == false and "no" or "yes"
  if en ~= want then
    l[#l + 1] = en == "no" and "is disabled, target: enabled" or "is enabled, target: disabled"
  end
  for _, f in ipairs(stanza.fields) do
    if not wanted[f.lname] and f.lname ~= "enabled" then
      l[#l + 1] = string.format("%s is set, not by the rule", f.name)
    end
  end
  return l
end

-- The one-line format.

-- norm_entry returns an entry of a .list file as compared, nil for a line
-- that is no entry.
local function norm_entry(line)
  local s = text.trim(line)
  if s == "" or s:sub(1, 1) == "#" then return nil end
  local t, rest = s:match("^(%S+)%s+(.*)$")
  if t == nil then return nil end
  local opts = {}
  if rest:sub(1, 1) == "[" then
    local o, r = rest:match("^%[([^%]]*)%]%s*(.*)$")
    if o == nil then return nil end
    opts = text.split(o)
    rest = r
  end
  table.sort(opts)
  local w = text.split(rest)
  if #w < 2 then return nil end
  local comps = {}
  for i = 3, #w do comps[#comps + 1] = w[i] end
  table.sort(comps)
  return string.format("%s [%s] %s %s %s", t, table.concat(opts, " "), (w[1]:gsub("/+$", "")), w[2], table.concat(comps, " "))
end

-- list_lines returns the lines of the one-line entries of the rule.
local function list_lines(rule)
  local opts = {}
  if rule.architectures then opts[#opts + 1] = "arch=" .. table.concat(words(rule.architectures), ",") end
  local sb = signed_by(rule)
  if sb then opts[#opts + 1] = "signed-by=" .. table.concat(words(sb), ",") end
  for _, k in ipairs(sorted_keys(rule.options)) do opts[#opts + 1] = k .. "=" .. opt_str(rule.options[k], "deb") end
  local o = #opts > 0 and (" [" .. table.concat(opts, " ") .. "]") or ""
  local comps = rule.components and (" " .. joined(rule.components)) or ""
  local l = {}
  for _, t in ipairs(words(rule.types or "deb")) do
    for _, u in ipairs(words(rule.uris)) do
      for _, s in ipairs(words(rule.suites)) do
        l[#l + 1] = t .. o .. " " .. u .. " " .. s .. comps
      end
    end
  end
  return l
end

local function diff_list(rule, lines)
  local want, got = {}, {}
  for _, x in ipairs(list_lines(rule)) do want[norm_entry(x)] = x end
  for _, x in ipairs(lines) do
    local n = norm_entry(x)
    if n then got[n] = text.trim(x) end
  end
  local l = {}
  for _, n in ipairs(sorted_keys(want)) do
    if got[n] == nil then l[#l + 1] = string.format("has no line '%s'", want[n]) end
  end
  for _, n in ipairs(sorted_keys(got)) do
    if want[n] == nil then l[#l + 1] = string.format("has the line '%s', not by the rule", got[n]) end
  end
  return l
end

-- The INI format of the .repo files.

-- parse_ini returns the sections of a .repo file: { name, header, last,
-- body, keys = { name, lname, first, last, value } }, last the line before
-- the next section, body the last line neither blank nor a comment.
local function parse_ini(lines)
  local sections, cur, key = {}, nil, nil
  for i, line in ipairs(lines) do
    local name = line:match("^%s*%[([^%]]*)%]")
    if name then
      cur = { name = text.trim(name), header = i, last = i, body = i, keys = {} }
      sections[#sections + 1] = cur
      key = nil
    elseif cur then
      cur.last = i
      if line:find("^%s*$") then
        key = nil
      elseif line:find("^%s*[#;]") then
        -- a comment
      elseif line:find("^[ \t]") then
        if key then
          key.value = key.value .. "\n" .. text.trim(line)
          key.last, cur.body = i, i
        end
      else
        local k, v = line:match("^([^=]-)%s*=(.*)$")
        if k and k ~= "" then
          key = { name = k, lname = k:lower(), first = i, last = i, value = text.trim(v) }
          cur.keys[#cur.keys + 1] = key
        else
          key = nil
        end
        cur.body = i
      end
    end
  end
  return sections
end

local function norm_rpm(lname, v)
  if RPM_LISTS[lname] then return table.concat(urls(v), "\n") end
  v = text.trim(v)
  if RPM_BOOLS[lname] then
    local b = args.bool(v)
    if b ~= nil then return b and "1" or "0" end
  end
  return v
end

local function gpgkey(rule)
  if rule.gpgkey then return urls(rule.gpgkey) end
  if has_key(rule) then return { "file://" .. key_path(rule, "rpm") } end
end

-- rpm_keys returns the options of the section of the rule: { name, value
-- }, a list of values for baseurl and gpgkey.
local function rpm_keys(rule)
  local l = {}
  local function add(n, v) l[#l + 1] = { name = n, lname = n:lower(), value = v } end
  add("name", rule.description or rule.name)
  if rule.baseurl then add("baseurl", urls(rule.baseurl)) end
  if rule.mirrorlist then add("mirrorlist", rule.mirrorlist) end
  if rule.metalink then add("metalink", rule.metalink) end
  add("enabled", args.bool(rule.enabled) == false and "0" or "1")
  if rule.gpgcheck ~= nil then add("gpgcheck", args.bool(rule.gpgcheck) and "1" or "0") end
  local gk = gpgkey(rule)
  if gk then add("gpgkey", gk) end
  for _, k in ipairs(sorted_keys(rule.options)) do add(k, opt_str(rule.options[k], "rpm")) end
  return l
end

local function key_lines(name, value)
  if type(value) ~= "table" then return { name .. "=" .. value } end
  local out = { name .. "=" .. (value[1] or "") }
  for i = 2, #value do out[#out + 1] = "        " .. value[i] end
  return out
end

local function render_section(rule)
  local out = { "[" .. rule.name .. "]" }
  for _, k in ipairs(rpm_keys(rule)) do
    for _, x in ipairs(key_lines(k.name, k.value)) do out[#out + 1] = x end
  end
  return out
end

local function flat(v)
  if type(v) == "table" then return table.concat(v, " ") end
  return v
end

local function diff_section(rule, sec)
  local l = {}
  local by = {}
  for _, k in ipairs(sec.keys) do
    if by[k.lname] then
      l[#l + 1] = string.format("%s is set twice", k.name)
    else
      by[k.lname] = k
    end
  end
  local wanted = {}
  for _, w in ipairs(rpm_keys(rule)) do
    wanted[w.lname] = true
    local k = by[w.lname]
    local want = norm_rpm(w.lname, flat(w.value))
    if k == nil then
      if not (w.lname == "enabled" and want == "1") then
        l[#l + 1] = string.format("%s is not set, target: %s", w.name, flat(w.value))
      end
    elseif norm_rpm(w.lname, k.value) ~= want then
      l[#l + 1] = string.format("%s is %s, target: %s", w.name, (k.value:gsub("\n", " ")), flat(w.value))
    end
  end
  for _, k in ipairs(sec.keys) do
    if not wanted[k.lname] then l[#l + 1] = string.format("%s is set, not by the rule", k.name) end
  end
  return l
end

-- remove_sections returns the lines without the sections of the name:
-- from their header to their last line neither blank nor a comment, and
-- the blank lines after it.
local function remove_sections(lines, sections, name)
  local ops = {}
  for _, s in ipairs(sections) do
    if s.name == name then
      local to = s.body
      while to < s.last and lines[to + 1]:find("^%s*$") do to = to + 1 end
      ops[#ops + 1] = { from = s.header, to = to }
    end
  end
  return edit(lines, ops)
end

local function only_void(lines)
  for _, l in ipairs(lines) do
    if not is_void(l) then return false end
  end
  return true
end

-- Assessment: the deviations of the host from the rule, { msg, why } when
-- the fix can't, and the changes of the fix, in their order: { path,
-- content | remove | url, what }.

local function new_plan(rule)
  local p = { devs = {}, writes = {} }
  function p.dev(msg, why) p.devs[#p.devs + 1] = { msg = msg, why = why } end
  function p.write(w) p.writes[#p.writes + 1] = w end
  return p
end

local function read_lines(path)
  local content = fs.read(path)
  if content == nil then return nil end
  return text.lines(content)
end

local function assess_key(rule, fam, plan)
  if state(rule) == "absent" then
    if rule.key == nil and rule.key_url == nil and rule.key_file == nil then return end
    local p = key_path(rule, fam)
    if fs.exists(p) then
      plan.dev(string.format("key file %s exists, target: absent", p))
      plan.write({ path = p, remove = true })
    end
    return
  end
  if not has_key(rule) then return end
  local p = key_path(rule, fam)
  local cur = fs.read(p)
  if rule.key then
    local want = text.trim(rule.key) .. "\n"
    if cur == nil then
      plan.dev(string.format("key file %s does not exist", p))
      plan.write({ path = p, content = want, mode = "0644" })
    elseif text.trim(cur) ~= text.trim(rule.key) then
      plan.dev(string.format("key file %s holds another key", p))
      plan.write({ path = p, content = want })
    end
  elseif cur == nil or cur == "" then
    plan.dev(string.format("key file %s does not exist", p))
    plan.write({ path = p, url = rule.key_url, mode = "0644" })
  end
end

-- assess_deb_def: the file of the repository holds the stanza or the
-- lines of the rule, and no file of the other format.
local function assess_deb_def(rule, plan)
  local format = deb_format(rule)
  local path = APT_DIR .. "/" .. deb_file(rule)
  local want = format == "list" and text.join(list_lines(rule)) or render_deb822(rule)
  local lines = read_lines(path)
  if lines == nil then
    plan.dev(string.format("%s does not exist", path))
    plan.write({ path = path, content = want, mode = "0644" })
  else
    local l
    if format == "list" then
      l = diff_list(rule, lines)
    else
      local stanzas = parse_deb822(lines)
      if #stanzas ~= 1 then
        l = { string.format("has %d stanzas, target: 1", #stanzas) }
      else
        l = diff_deb822(rule, stanzas[1])
      end
    end
    for _, msg in ipairs(l) do plan.dev(path .. ": " .. msg) end
    if #l > 0 then plan.write({ path = path, content = want }) end
  end
  local base = deb_file(rule):gsub("%.[^.]*$", "")
  local other = APT_DIR .. "/" .. base .. (format == "list" and ".sources" or ".list")
  if exists(other) then
    plan.dev(string.format("%s defines it too, in the other format", other))
    plan.write({ path = other, remove = true })
  end
end

-- assess_deb_set: enabled and options set on a deb822 file defined
-- elsewhere.
local function assess_deb_set(rule, plan)
  local path
  if rule.file then
    path = APT_DIR .. "/" .. rule.file
  else
    for _, ext in ipairs({ ".sources", ".list" }) do
      if path == nil and exists(APT_DIR .. "/" .. rule.name .. ext) then path = APT_DIR .. "/" .. rule.name .. ext end
    end
  end
  local lines = path and read_lines(path)
  local enabled = args.bool(rule.enabled)
  if lines == nil then
    local where = path or (APT_DIR .. "/" .. rule.name .. ".sources")
    if enabled == false and rule.options == nil then
      plan.info = string.format("not defined (no %s), so not enabled", where)
      return
    end
    plan.dev(string.format("is not defined: no %s", where), "uris, suites and components define a repository")
    return
  end
  if path:find("%.list$") then
    local active = false
    for _, x in ipairs(lines) do
      if norm_entry(x) then active = true end
    end
    if enabled == false and active then
      plan.dev(string.format("%s is enabled, target: disabled", path), "a one-line entry has no Enabled field: define the repository in the deb822 format")
    elseif enabled and not active then
      plan.dev(string.format("%s has no entry, target: enabled", path), "a one-line entry has no Enabled field: define the repository in the deb822 format")
    end
    if rule.options then
      plan.dev(string.format("%s: options are not set on the entries of a one-line file", path), "define the repository in the deb822 format")
    end
    return
  end
  local ops = {}
  for _, st in ipairs(parse_deb822(lines)) do
    local by = {}
    for _, f in ipairs(st.fields) do
      if by[f.lname] == nil then by[f.lname] = f end
    end
    local add = {}
    local function set(name, value, cur, msg)
      plan.dev(string.format("%s: %s", path, msg))
      if cur then
        ops[#ops + 1] = { from = cur.first, to = cur.last, lines = { name .. ": " .. value } }
      else
        add[#add + 1] = name .. ": " .. value
      end
    end
    if enabled ~= nil then
      local en = by.enabled and norm_deb("enabled", by.enabled.value) or "yes"
      local want = enabled and "yes" or "no"
      if en ~= want then
        set(by.enabled and by.enabled.name or "Enabled", want, by.enabled,
          string.format("the stanza of line %d is %s, target: %s", st.first, en == "yes" and "enabled" or "disabled", enabled and "enabled" or "disabled"))
      end
    end
    for _, k in ipairs(sorted_keys(rule.options)) do
      local v = opt_str(rule.options[k], "deb")
      local cur = by[k:lower()]
      if cur == nil then
        set(k, v, nil, string.format("%s is not set in the stanza of line %d, target: %s", k, st.first, v))
      elseif text.trim(cur.value) ~= v then
        set(cur.name, v, cur, string.format("%s is %s in the stanza of line %d, target: %s", cur.name, cur.value, st.first, v))
      end
    end
    if #add > 0 then ops[#ops + 1] = { from = st.last + 1, to = st.last, lines = add } end
  end
  if #ops > 0 then plan.write({ path = path, content = text.join(edit(lines, ops)) }) end
end

local function assess_deb_absent(rule, plan)
  local paths = rule.file and { rule.file } or { rule.name .. ".sources", rule.name .. ".list" }
  for _, f in ipairs(paths) do
    local p = APT_DIR .. "/" .. f
    if fs.exists(p) then
      plan.dev(string.format("%s exists, target: absent", p))
      plan.write({ path = p, remove = true })
    end
  end
end

-- repo_files returns the .repo files the rule looks into: file, or all.
local function repo_files(rule, dir)
  if rule.file then return { dir .. "/" .. rule.file } end
  local l = {}
  for _, n in ipairs(fs.list(dir) or {}) do
    if n:find("%.repo$") and exists(dir .. "/" .. n) then l[#l + 1] = dir .. "/" .. n end
  end
  return l
end

local function has_section(sections, name)
  for _, s in ipairs(sections) do
    if s.name == name then return s end
  end
end

-- assess_rpm_def: the section of the file holds the options of the rule,
-- and no other file of the directory defines it.
local function assess_rpm_def(rule, dir, plan)
  local path = dir .. "/" .. (rule.file or (rule.name .. ".repo"))
  local lines = read_lines(path)
  if lines == nil then
    plan.dev(string.format("%s does not exist", path))
    plan.write({ path = path, content = text.join(render_section(rule)), mode = "0644" })
  else
    local sections = parse_ini(lines)
    local first
    local l = {}
    for _, s in ipairs(sections) do
      if s.name == rule.name then
        if first == nil then first = s else l[#l + 1] = string.format("[%s] is defined twice", rule.name) end
      end
    end
    local new
    if first == nil then
      l[#l + 1] = string.format("has no section [%s]", rule.name)
      new = {}
      for _, x in ipairs(lines) do new[#new + 1] = x end
      if #new > 0 and not new[#new]:find("^%s*$") then new[#new + 1] = "" end
      for _, x in ipairs(render_section(rule)) do new[#new + 1] = x end
    else
      for _, msg in ipairs(diff_section(rule, first)) do l[#l + 1] = string.format("[%s] %s", rule.name, msg) end
      if #l > 0 then
        local ops = { { from = first.header, to = first.body, lines = render_section(rule) } }
        for _, s in ipairs(sections) do
          if s ~= first and s.name == rule.name then
            local to = s.body
            while to < s.last and lines[to + 1]:find("^%s*$") do to = to + 1 end
            ops[#ops + 1] = { from = s.header, to = to }
          end
        end
        new = edit(lines, ops)
      end
    end
    for _, msg in ipairs(l) do plan.dev(path .. ": " .. msg) end
    if new then plan.write({ path = path, content = text.join(new) }) end
  end
  for _, p in ipairs(repo_files({}, dir)) do
    if p ~= path then
      local ls = read_lines(p) or {}
      local sections = parse_ini(ls)
      if has_section(sections, rule.name) then
        plan.dev(string.format("%s defines [%s] too", p, rule.name))
        local rest = remove_sections(ls, sections, rule.name)
        if #parse_ini(rest) == 0 and only_void(rest) then
          plan.write({ path = p, remove = true })
        else
          plan.write({ path = p, content = text.join(rest) })
        end
      end
    end
  end
end

-- assess_rpm_set: enabled and options set on the sections defined
-- elsewhere.
local function assess_rpm_set(rule, dir, plan)
  local enabled = args.bool(rule.enabled)
  local found = false
  for _, path in ipairs(repo_files(rule, dir)) do
    local lines = read_lines(path)
    local ops = {}
    for _, s in ipairs(parse_ini(lines or {})) do
      if s.name == rule.name then
        found = true
        local by = {}
        for _, k in ipairs(s.keys) do
          if by[k.lname] == nil then by[k.lname] = k end
        end
        local add = {}
        local function set(name, value, msg)
          plan.dev(string.format("%s: [%s] %s", path, rule.name, msg))
          local cur = by[name:lower()]
          if cur then
            ops[#ops + 1] = { from = cur.first, to = cur.last, lines = { cur.name .. "=" .. value } }
            for _, k in ipairs(s.keys) do
              if k ~= cur and k.lname == cur.lname then ops[#ops + 1] = { from = k.first, to = k.last } end
            end
          else
            add[#add + 1] = name .. "=" .. value
          end
        end
        if enabled ~= nil then
          local en = by.enabled and norm_rpm("enabled", by.enabled.value) or "1"
          local want = enabled and "1" or "0"
          if en ~= want then
            set("enabled", want, en == "1" and "is enabled, target: disabled" or "is disabled, target: enabled")
          end
        end
        for _, k in ipairs(sorted_keys(rule.options)) do
          local v = opt_str(rule.options[k], "rpm")
          local cur = by[k:lower()]
          if cur == nil then
            set(k, v, string.format("%s is not set, target: %s", k, v))
          elseif norm_rpm(cur.lname, cur.value) ~= norm_rpm(cur.lname, v) then
            set(k, v, string.format("%s is %s, target: %s", cur.name, cur.value, v))
          end
        end
        if #add > 0 then ops[#ops + 1] = { from = s.body + 1, to = s.body, lines = add } end
      end
    end
    if #ops > 0 then plan.write({ path = path, content = text.join(edit(lines, ops)) }) end
  end
  if not found then
    if enabled == false and rule.options == nil then
      plan.info = string.format("not defined in %s, so not enabled", rule.file and (dir .. "/" .. rule.file) or dir)
      return
    end
    plan.dev(string.format("is not defined in %s", rule.file and (dir .. "/" .. rule.file) or dir),
      "baseurl, mirrorlist or metalink defines a repository")
  end
end

local function assess_rpm_absent(rule, dir, plan)
  for _, path in ipairs(repo_files(rule, dir)) do
    local lines = read_lines(path)
    if lines then
      local sections = parse_ini(lines)
      if has_section(sections, rule.name) then
        plan.dev(string.format("%s defines [%s], target: absent", path, rule.name))
        local rest = remove_sections(lines, sections, rule.name)
        if #parse_ini(rest) == 0 and only_void(rest) then
          plan.write({ path = path, remove = true })
        else
          plan.write({ path = path, content = text.join(rest) })
        end
      end
    end
  end
end

-- assess returns the plan of the rule, nil and why when the rule is not
-- applicable on the host.
local function assess(rule)
  if rule.options ~= nil then rule.options = parse_options(rule.options) end
  local hf, detail = host_family()
  if hf == nil then return nil, detail end
  local fam = rule_family(rule)
  if fam ~= nil and fam ~= hf then
    return nil, string.format("a repository of the %s family, the host is of the %s family", fam, hf)
  end
  local plan = new_plan(rule)
  local present = state(rule) == "present"
  -- the key first: the repository a fix writes refers to it
  if present then assess_key(rule, hf, plan) end
  if hf == "deb" then
    if not present then
      assess_deb_absent(rule, plan)
    elseif is_deb_def(rule) then
      assess_deb_def(rule, plan)
    elseif rule.enabled ~= nil or rule.options ~= nil then
      assess_deb_set(rule, plan)
    end
  else
    local dir = REPO_DIRS[detail]
    if not present then
      assess_rpm_absent(rule, dir, plan)
    elseif is_rpm_def(rule) then
      assess_rpm_def(rule, dir, plan)
    elseif rule.enabled ~= nil or rule.options ~= nil then
      assess_rpm_set(rule, dir, plan)
    end
  end
  if not present then assess_key(rule, hf, plan) end
  plan.family = hf
  plan.detail = detail
  return plan
end

local function summary(rule, plan)
  if state(rule) == "absent" then return "absent" end
  if plan.info then return plan.info end
  local l = {}
  if is_deb_def(rule) or is_rpm_def(rule) then l[#l + 1] = "defined" end
  local en = args.bool(rule.enabled)
  if en == nil and (is_deb_def(rule) or is_rpm_def(rule)) then en = true end
  if en ~= nil then l[#l + 1] = en and "enabled" or "disabled" end
  if rule.options and not (is_deb_def(rule) or is_rpm_def(rule)) then l[#l + 1] = "with its options" end
  if has_key(rule) then l[#l + 1] = "its key installed" end
  return table.concat(l, ", ")
end

function obj.check(rule)
  local plan, why = assess(rule)
  if plan == nil then
    log.info("repo %s: not applicable: %s", rule.name, why)
    return NA
  end
  if #plan.devs == 0 then
    log.info("repo %s is %s, on target", rule.name, summary(rule, plan))
    return OK
  end
  for _, d in ipairs(plan.devs) do log.err("repo %s: %s", rule.name, d.msg) end
  return NOK
end

function obj.fixable(rule)
  local plan, why = assess(rule)
  if plan == nil then
    log.info("repo %s: not applicable: %s", rule.name, why)
    return NA
  end
  local ret = OK
  for _, d in ipairs(plan.devs) do
    if d.why then
      log.err("repo %s: %s: %s", rule.name, d.msg, d.why)
      ret = NOK
    end
  end
  return ret
end

-- Fix.

-- The managers whose cache a fix refreshes once the rules run.
local refresh = {}

-- fetch returns the key of the url, verified for the key file: an
-- ASCII-armored key, or a binary one for a .gpg file of apt; nil and why.
local function fetch(url, path, fam)
  local body, err = http.get(url, { timeout = 60, max_size = 1048576 })
  if body == nil then return nil, string.format("fetch %s: %s", url, tostring(err)) end
  local armored = body:find(ARMOR, 1, true) ~= nil
  if fam == "deb" and path:find("%.gpg$") then
    if armored then return nil, string.format("%s is an ASCII-armored key: key_file must end with .asc", url) end
    if body == "" then return nil, url .. " is empty" end
    return body
  end
  if not armored then
    if fam == "deb" then return nil, string.format("%s is not an ASCII-armored key: set a key_file ending with .gpg for a binary key", url) end
    return nil, string.format("%s is not an ASCII-armored key", url)
  end
  return body
end

local function apply(rule, w, fam)
  local ok, err = backup.save(w.path)
  if not ok then return nil, err end
  if w.remove then
    ok, err = pcall(fs.remove, w.path)
    if not ok then return nil, tostring(err) end
    log.info("repo %s: removed %s", rule.name, w.path)
    return true
  end
  local content = w.content
  if w.url then
    content, err = fetch(w.url, w.path, fam)
    if content == nil then return nil, err end
  end
  local dir = dirname(w.path)
  if not fs.exists(dir) then
    ok, err = pcall(fs.mkdir, dir, "0755")
    if not ok then return nil, string.format("create the directory %s: %s", dir, tostring(err)) end
  end
  local opts
  if not fs.exists(w.path) then opts = { mode = w.mode or "0644" } end
  ok, err = pcall(fs.write, w.path, content, opts)
  if not ok then return nil, tostring(err) end
  log.info("repo %s: wrote %s%s", rule.name, w.path, w.url and (" from " .. w.url) or "")
  return true
end

function obj.fix(rule)
  local plan, why = assess(rule)
  if plan == nil then
    log.info("repo %s: not applicable: %s", rule.name, why)
    return NA
  end
  if #plan.devs == 0 then
    log.info("repo %s is %s, on target", rule.name, summary(rule, plan))
    return OK
  end
  local ret = OK
  for _, d in ipairs(plan.devs) do
    if d.why then
      log.err("repo %s: %s: %s", rule.name, d.msg, d.why)
      ret = NOK
    else
      log.info("repo %s: %s", rule.name, d.msg)
    end
  end
  local changed = false
  for _, w in ipairs(plan.writes) do
    local ok, err = apply(rule, w, plan.family)
    if not ok then
      log.err("repo %s: %s", rule.name, err)
      return NOK
    end
    changed = true
  end
  if changed and args.bool(rule.update_cache) then
    local m = pkgmgr.manager(plan.detail)
    if m and CACHE[m] then
      refresh[m] = true
    else
      log.err("repo %s: no package manager to refresh the cache of", rule.name)
      ret = NOK
    end
  end
  return ret
end

-- finish refreshes the cache of the package manager once, after the fixes
-- that changed a repository of a rule asking for it.
function obj.finish(action)
  if action ~= "fix" then return nil end
  local ret
  for _, m in ipairs(sorted_keys(refresh)) do
    local argv = CACHE[m]
    local opts
    if m == "apt" then opts = { env = { DEBIAN_FRONTEND = "noninteractive" } } end
    local r = cmd.change(argv, opts)
    if r.rc ~= 0 then
      log.err("%s: exit %d: %s", table.concat(argv, " "), r.rc, text.trim(r.stderr ~= "" and r.stderr or r.stdout))
      ret = NOK
    else
      log.info("%s", table.concat(argv, " "))
    end
  end
  return ret
end

-- The tests.
local DEBENV = { OSVC_COMP_NODES_OS_NAME = "Linux", OSVC_COMP_NODES_OS_VENDOR = "Debian" }
local RHENV = { OSVC_COMP_NODES_OS_NAME = "Linux", OSVC_COMP_NODES_OS_VENDOR = "Red Hat" }
local SUSEENV = { OSVC_COMP_NODES_OS_NAME = "Linux", OSVC_COMP_NODES_OS_VENDOR = "SuSE" }
local SESSION = {
  OSVC_COMP_NODES_OS_NAME = "Linux", OSVC_COMP_NODES_OS_VENDOR = "Debian",
  OSVC_SESSION_UUID = "s1", OSVC_PATH_VAR = "/var/lib/opensvc",
}
local RHSESSION = {
  OSVC_COMP_NODES_OS_NAME = "Linux", OSVC_COMP_NODES_OS_VENDOR = "Red Hat",
  OSVC_SESSION_UUID = "s1", OSVC_PATH_VAR = "/var/lib/opensvc",
}
local BK = "/var/lib/opensvc/compliance_backup/s1"

local KEY = "-----BEGIN PGP PUBLIC KEY BLOCK-----\n\nmQINBFit2ioBEADhWpZ8\n=0YYh\n-----END PGP PUBLIC KEY BLOCK-----\n"
local KEY2 = "-----BEGIN PGP PUBLIC KEY BLOCK-----\n\nmQGiBEOtherKey\n=abcd\n-----END PGP PUBLIC KEY BLOCK-----\n"

local DOCKER = { name = "docker", uris = "https://download.docker.com/linux/debian", suites = "bookworm", components = "stable", key = KEY }
local DOCKER_SRC = "Types: deb\nURIs: https://download.docker.com/linux/debian\nSuites: bookworm\nComponents: stable\nSigned-By: /etc/apt/keyrings/docker.asc\n"
local SRC = "/etc/apt/sources.list.d/docker.sources"
local DKEY = "/etc/apt/keyrings/docker.asc"

local DEBIAN_SOURCES = [[
Types: deb
URIs: http://deb.debian.org/debian
Suites: bookworm bookworm-updates
Components: main
Signed-By: /usr/share/keyrings/debian-archive-keyring.gpg

Types: deb
URIs: http://deb.debian.org/debian-security
Suites: bookworm-security
Components: main
Signed-By: /usr/share/keyrings/debian-archive-keyring.gpg
]]

local PGDG = {
  name = "pgdg", format = "list", uris = "https://apt.postgresql.org/pub/repos/apt", suites = "bookworm-pgdg",
  components = "main", architectures = "amd64", key_url = "https://www.postgresql.org/media/keys/ACCC4CF8.asc",
}
local PGDG_LIST = "deb [arch=amd64 signed-by=/etc/apt/keyrings/pgdg.asc] https://apt.postgresql.org/pub/repos/apt bookworm-pgdg main\n"

local EPEL = {
  name = "epel", description = "Extra Packages", gpgcheck = true, key = KEY,
  metalink = "https://mirrors.fedoraproject.org/metalink?repo=epel-9&arch=$basearch",
}
local EPEL_REPO = "[epel]\nname=Extra Packages\nmetalink=https://mirrors.fedoraproject.org/metalink?repo=epel-9&arch=$basearch\n"
  .. "enabled=1\ngpgcheck=1\ngpgkey=file:///etc/pki/rpm-gpg/RPM-GPG-KEY-epel\n"
local EKEY = "/etc/pki/rpm-gpg/RPM-GPG-KEY-epel"

local CENTOS_REPO = [[
# CentOS Stream repositories
[baseos]
name=CentOS Stream $releasever - BaseOS
metalink=https://mirrors.centos.org/metalink?repo=centos-baseos-$stream&arch=$basearch
gpgcheck=1
enabled=1

[crb]
name=CentOS Stream $releasever - CRB
metalink=https://mirrors.centos.org/metalink?repo=centos-crb-$stream&arch=$basearch
gpgcheck=1
enabled=1
]]

local INTERNAL = { name = "internal", baseurl = { "https://repo1.example.com/el9", "https://repo2.example.com/el9" }, gpgcheck = false }
local INTERNAL_REPO = "[internal]\nname=internal\nbaseurl=https://repo1.example.com/el9\n        https://repo2.example.com/el9\nenabled=1\ngpgcheck=0\n"

obj.tests = {
  -- deb822
  {
    name = "deb822: fix defines the repository and its key",
    action = "fix", env = DEBENV, rule = DOCKER, want = OK,
    want_files = {
      [SRC] = { content = DOCKER_SRC, mode = "0644" },
      [DKEY] = { content = KEY, mode = "0644" },
    },
    want_out = { "docker.sources does not exist", "key file /etc/apt/keyrings/docker.asc does not exist" },
  },
  {
    name = "deb822: on target",
    env = DEBENV, files = { [SRC] = DOCKER_SRC, [DKEY] = KEY }, rule = DOCKER, want = OK,
    want_out = "repo docker is defined, enabled, its key installed, on target",
  },
  {
    name = "deb822: on target, written otherwise",
    env = DEBENV,
    files = {
      [SRC] = "# docker\nuris: https://download.docker.com/linux/debian/\ntypes:   deb\nsuites: bookworm\nSigned-By: /etc/apt/keyrings/docker.asc\nComponents: stable\nEnabled: yes\n",
      [DKEY] = KEY:gsub("\n$", ""),
    },
    rule = DOCKER, want = OK,
  },
  {
    name = "deb822: another uri",
    env = DEBENV, files = { [SRC] = DOCKER_SRC:gsub("download", "mirror"), [DKEY] = KEY }, rule = DOCKER, want = NOK,
    want_out = "URIs is https://mirror.docker.com/linux/debian, target: https://download.docker.com/linux/debian",
  },
  {
    name = "deb822: a field not set by the rule",
    env = DEBENV, files = { [SRC] = DOCKER_SRC .. "Trusted: yes\n", [DKEY] = KEY }, rule = DOCKER, want = NOK,
    want_out = "Trusted is set, not by the rule",
  },
  {
    name = "deb822: a field missing",
    env = DEBENV, files = { [SRC] = DOCKER_SRC:gsub("Components: stable\n", ""), [DKEY] = KEY }, rule = DOCKER, want = NOK,
    want_out = "Components is not set, target: stable",
  },
  {
    name = "deb822: disabled, target enabled",
    env = DEBENV, files = { [SRC] = DOCKER_SRC .. "Enabled: no\n", [DKEY] = KEY }, rule = DOCKER, want = NOK,
    want_out = "is disabled, target: enabled",
  },
  {
    name = "deb822: disabled, on target",
    env = DEBENV, files = { [SRC] = DOCKER_SRC .. "Enabled: no\n", [DKEY] = KEY },
    rule = { name = "docker", uris = "https://download.docker.com/linux/debian", suites = "bookworm", components = "stable", key = KEY, enabled = false },
    want = OK,
  },
  {
    name = "deb822: enabled, target disabled",
    env = DEBENV, files = { [SRC] = DOCKER_SRC, [DKEY] = KEY },
    rule = { name = "docker", uris = "https://download.docker.com/linux/debian", suites = "bookworm", components = "stable", key = KEY, enabled = "no" },
    want = NOK, want_out = "is enabled, target: disabled",
  },
  {
    name = "deb822: two stanzas",
    env = DEBENV, files = { [SRC] = DOCKER_SRC .. "\n" .. DOCKER_SRC, [DKEY] = KEY }, rule = DOCKER, want = NOK,
    want_out = "has 2 stanzas, target: 1",
  },
  {
    name = "deb822: another key",
    env = DEBENV, files = { [SRC] = DOCKER_SRC, [DKEY] = KEY2 }, rule = DOCKER, want = NOK,
    want_out = "key file /etc/apt/keyrings/docker.asc holds another key",
  },
  {
    name = "fix deb822: the file and the key replaced, with a copy, the .list of the same name removed",
    action = "fix", env = SESSION,
    files = {
      [SRC] = "Types: deb\nURIs: http://old.example.com\nSuites: bullseye\nComponents: stable\n",
      [DKEY] = KEY2,
      ["/etc/apt/sources.list.d/docker.list"] = "deb http://old.example.com bullseye stable\n",
    },
    rule = DOCKER, want = OK,
    want_files = {
      [SRC] = DOCKER_SRC, [DKEY] = KEY,
      ["/etc/apt/sources.list.d/docker.list"] = false,
      [BK .. SRC] = "Types: deb\nURIs: http://old.example.com\nSuites: bullseye\nComponents: stable\n",
      [BK .. "/etc/apt/sources.list.d/docker.list"] = "deb http://old.example.com bullseye stable\n",
      [BK .. DKEY] = KEY2,
    },
    want_out = "docker.list defines it too, in the other format",
  },
  {
    name = "fix deb822: on target changes nothing",
    action = "fix", env = SESSION, files = { [SRC] = DOCKER_SRC, [DKEY] = KEY }, rule = DOCKER, want = OK,
    want_files = { [BK .. SRC] = false, [SRC] = DOCKER_SRC },
  },
  {
    name = "fix deb822: all the fields, options, a flat repository, a signed_by path",
    action = "fix", env = DEBENV,
    rule = {
      name = "local", types = { "deb", "deb-src" }, uris = "file:///srv/repo", suites = "./", architectures = "amd64 arm64",
      signed_by = "/usr/share/keyrings/local.gpg", options = { ["Check-Valid-Until"] = false, ["Valid-Until-Max"] = 86400 },
    },
    want = OK,
    want_files = {
      ["/etc/apt/sources.list.d/local.sources"] = "Types: deb deb-src\nURIs: file:///srv/repo\nSuites: ./\nArchitectures: amd64 arm64\n"
        .. "Signed-By: /usr/share/keyrings/local.gpg\nCheck-Valid-Until: no\nValid-Until-Max: 86400\n",
    },
  },
  {
    name = "fix deb822: an inline key, then on target",
    action = "fix", env = DEBENV,
    rule = { name = "inline", uris = "https://repo.example.com", suites = "stable", components = "main", signed_by = KEY },
    want = OK,
    want_files = {
      ["/etc/apt/sources.list.d/inline.sources"] = "Types: deb\nURIs: https://repo.example.com\nSuites: stable\nComponents: main\n"
        .. "Signed-By:\n -----BEGIN PGP PUBLIC KEY BLOCK-----\n .\n mQINBFit2ioBEADhWpZ8\n =0YYh\n -----END PGP PUBLIC KEY BLOCK-----\n",
    },
  },
  {
    name = "deb822: an inline key, on target",
    env = DEBENV,
    files = { ["/etc/apt/sources.list.d/inline.sources"] = "Types: deb\nURIs: https://repo.example.com\nSuites: stable\nComponents: main\n"
      .. "Signed-By:\n -----BEGIN PGP PUBLIC KEY BLOCK-----\n .\n mQINBFit2ioBEADhWpZ8\n =0YYh\n -----END PGP PUBLIC KEY BLOCK-----\n" },
    rule = { name = "inline", uris = "https://repo.example.com", suites = "stable", components = "main", signed_by = KEY },
    want = OK,
  },
  {
    name = "deb822: another inline key",
    env = DEBENV,
    files = { ["/etc/apt/sources.list.d/inline.sources"] = "Types: deb\nURIs: https://repo.example.com\nSuites: stable\nComponents: main\n"
      .. "Signed-By:\n -----BEGIN PGP PUBLIC KEY BLOCK-----\n .\n mQGiBEOtherKey\n =abcd\n -----END PGP PUBLIC KEY BLOCK-----\n" },
    rule = { name = "inline", uris = "https://repo.example.com", suites = "stable", components = "main", signed_by = KEY },
    want = NOK, want_out = "Signed-By is an inline key, target: an inline key",
  },
  {
    name = "fix deb822: a file named by file",
    action = "fix", env = DEBENV,
    rule = { name = "docker", file = "docker-ce.sources", uris = "https://download.docker.com/linux/debian", suites = "bookworm", components = "stable" },
    want = OK,
    want_files = { ["/etc/apt/sources.list.d/docker-ce.sources"] = "Types: deb\nURIs: https://download.docker.com/linux/debian\nSuites: bookworm\nComponents: stable\n" },
  },
  -- the key of an url
  {
    name = "fix: the key fetched from key_url",
    action = "fix", env = DEBENV, urls = { ["https://www.postgresql.org/media/keys/ACCC4CF8.asc"] = KEY },
    rule = PGDG, want = OK,
    want_files = {
      ["/etc/apt/sources.list.d/pgdg.list"] = { content = PGDG_LIST, mode = "0644" },
      ["/etc/apt/keyrings/pgdg.asc"] = { content = KEY, mode = "0644" },
    },
    want_out = "wrote /etc/apt/keyrings/pgdg.asc from https://www.postgresql.org/media/keys/ACCC4CF8.asc",
  },
  {
    name = "the key of key_url is not fetched again by a check",
    env = DEBENV, files = { ["/etc/apt/sources.list.d/pgdg.list"] = PGDG_LIST, ["/etc/apt/keyrings/pgdg.asc"] = KEY2 },
    rule = PGDG, want = OK,
  },
  {
    name = "fix: a binary key of a .gpg url",
    action = "fix", env = DEBENV, urls = { ["https://repo.example.com/key.gpg"] = "\x99\x01\x0dbinary" },
    rule = { name = "bin", key_url = "https://repo.example.com/key.gpg" }, want = OK,
    want_files = { ["/etc/apt/keyrings/bin.gpg"] = "\x99\x01\x0dbinary" },
  },
  {
    name = "fix: a binary key for a .asc file",
    action = "fix", env = DEBENV, urls = { ["https://repo.example.com/key"] = "\x99\x01\x0dbinary" },
    rule = { name = "bin", key_url = "https://repo.example.com/key" }, want = NOK,
    want_files = { ["/etc/apt/keyrings/bin.asc"] = false },
    want_out = "is not an ASCII-armored key: set a key_file ending with .gpg",
  },
  {
    name = "fix: an armored key for a .gpg file",
    action = "fix", env = DEBENV, urls = { ["https://repo.example.com/key"] = KEY },
    rule = { name = "bin", key_url = "https://repo.example.com/key", key_file = "/etc/apt/keyrings/bin.gpg" }, want = NOK,
    want_out = "is an ASCII-armored key: key_file must end with .asc",
  },
  {
    name = "fix: the key url not found, the repository not written",
    action = "fix", env = DEBENV,
    rule = PGDG, want = NOK,
    want_files = { ["/etc/apt/sources.list.d/pgdg.list"] = false },
    want_out = "fetch https://www.postgresql.org/media/keys/ACCC4CF8.asc: https://www.postgresql.org/media/keys/ACCC4CF8.asc: 404 Not Found",
  },
  -- the one-line format
  {
    name = "list: on target, written otherwise",
    env = DEBENV,
    files = {
      ["/etc/apt/sources.list.d/pgdg.list"] = "# pgdg\n\ndeb [ signed-by=/etc/apt/keyrings/pgdg.asc arch=amd64 ]   https://apt.postgresql.org/pub/repos/apt/ bookworm-pgdg main\n",
      ["/etc/apt/keyrings/pgdg.asc"] = KEY,
    },
    rule = PGDG, want = OK,
  },
  {
    name = "list: a line not by the rule",
    env = DEBENV,
    files = { ["/etc/apt/sources.list.d/pgdg.list"] = PGDG_LIST .. "deb-src https://apt.postgresql.org/pub/repos/apt bookworm-pgdg main\n", ["/etc/apt/keyrings/pgdg.asc"] = KEY },
    rule = PGDG, want = NOK,
    want_out = "has the line 'deb-src https://apt.postgresql.org/pub/repos/apt bookworm-pgdg main', not by the rule",
  },
  {
    name = "list: a line missing",
    env = DEBENV,
    files = { ["/etc/apt/sources.list.d/pgdg.list"] = "# deb https://apt.postgresql.org/pub/repos/apt bookworm-pgdg main\n", ["/etc/apt/keyrings/pgdg.asc"] = KEY },
    rule = PGDG, want = NOK,
    want_out = "has no line 'deb [arch=amd64 signed-by=/etc/apt/keyrings/pgdg.asc]",
  },
  {
    name = "fix list: several types, uris and suites, options, the .sources of the same name removed",
    action = "fix", env = DEBENV,
    files = { ["/etc/apt/sources.list.d/multi.sources"] = "Types: deb\n" },
    rule = { name = "multi", format = "list", types = "deb deb-src", uris = { "http://a.example.com/debian", "http://b.example.com/debian" },
      suites = "bookworm", components = { "main", "contrib" }, options = { trusted = true } },
    want = OK,
    want_files = {
      ["/etc/apt/sources.list.d/multi.list"] = "deb [trusted=yes] http://a.example.com/debian bookworm main contrib\n"
        .. "deb [trusted=yes] http://b.example.com/debian bookworm main contrib\n"
        .. "deb-src [trusted=yes] http://a.example.com/debian bookworm main contrib\n"
        .. "deb-src [trusted=yes] http://b.example.com/debian bookworm main contrib\n",
      ["/etc/apt/sources.list.d/multi.sources"] = false,
    },
  },
  -- enabled and options of a repository defined elsewhere
  {
    name = "set: disable the stanzas of a file",
    action = "fix", env = DEBENV, files = { ["/etc/apt/sources.list.d/debian.sources"] = DEBIAN_SOURCES },
    rule = { name = "debian", enabled = false }, want = OK,
    want_files = { ["/etc/apt/sources.list.d/debian.sources"] = DEBIAN_SOURCES:gsub("(debian%-archive%-keyring%.gpg\n)", "%1Enabled: no\n") },
  },
  {
    name = "set: disabled, on target",
    env = DEBENV, files = { ["/etc/apt/sources.list.d/debian.sources"] = DEBIAN_SOURCES:gsub("(debian%-archive%-keyring%.gpg\n)", "%1Enabled: no\n") },
    rule = { name = "debian", enabled = false }, want = OK,
  },
  {
    name = "set: enable a stanza, set an option",
    action = "fix", env = DEBENV,
    files = { ["/etc/apt/sources.list.d/x.sources"] = "Types: deb\nEnabled: no\nURIs: http://x.example.com\nSuites: s\nComponents: main\n# end\n" },
    rule = { name = "x", family = "deb", enabled = true, options = { ["Check-Valid-Until"] = "no" } }, want = OK,
    want_files = { ["/etc/apt/sources.list.d/x.sources"] = "Types: deb\nEnabled: yes\nURIs: http://x.example.com\nSuites: s\nComponents: main\nCheck-Valid-Until: no\n# end\n" },
  },
  {
    name = "set: an option of another value",
    env = DEBENV,
    files = { ["/etc/apt/sources.list.d/x.sources"] = "Types: deb\nURIs: http://x.example.com\nSuites: s\nComponents: main\nCheck-Valid-Until: yes\n" },
    rule = { name = "x", family = "deb", options = { ["Check-Valid-Until"] = "no" } }, want = NOK,
    want_out = "Check-Valid-Until is yes in the stanza of line 1, target: no",
  },
  {
    name = "set: not defined, disabled",
    env = DEBENV, rule = { name = "backports", enabled = false }, want = OK,
    want_out = "repo backports is not defined (no /etc/apt/sources.list.d/backports.sources), so not enabled, on target",
  },
  {
    name = "set: not defined, can't be enabled",
    action = "fixable", env = DEBENV, rule = { name = "backports", enabled = true }, want = NOK,
    want_out = "is not defined: no /etc/apt/sources.list.d/backports.sources: uris, suites and components define a repository",
  },
  {
    name = "set: a one-line file can't be disabled",
    action = "fix", env = DEBENV, files = { ["/etc/apt/sources.list.d/old.list"] = "deb http://x.example.com s main\n" },
    rule = { name = "old", enabled = false }, want = NOK,
    want_files = { ["/etc/apt/sources.list.d/old.list"] = "deb http://x.example.com s main\n" },
    want_out = "a one-line entry has no Enabled field",
  },
  {
    name = "set: a one-line file enabled, on target",
    env = DEBENV, files = { ["/etc/apt/sources.list.d/old.list"] = "deb http://x.example.com s main\n" },
    rule = { name = "old", enabled = true }, want = OK,
  },
  -- absent
  {
    name = "absent: the files and the key removed",
    action = "fix", env = SESSION,
    files = { [SRC] = DOCKER_SRC, ["/etc/apt/sources.list.d/docker.list"] = "deb x y z\n", [DKEY] = KEY },
    rule = { name = "docker", state = "absent", key_file = DKEY }, want = OK,
    want_files = { [SRC] = false, ["/etc/apt/sources.list.d/docker.list"] = false, [DKEY] = false, [BK .. SRC] = DOCKER_SRC, [BK .. DKEY] = KEY },
  },
  {
    name = "absent: present",
    env = DEBENV, files = { [SRC] = DOCKER_SRC },
    rule = { name = "docker", state = "absent" }, want = NOK,
    want_out = "repo docker: /etc/apt/sources.list.d/docker.sources exists, target: absent",
  },
  {
    name = "absent: on target, the key of another repository kept",
    action = "fix", env = DEBENV, files = { ["/etc/apt/keyrings/other.asc"] = KEY },
    rule = { name = "docker", state = "absent", family = "deb" }, want = OK,
    want_files = { ["/etc/apt/keyrings/other.asc"] = KEY },
    want_out = "repo docker is absent, on target",
  },
  {
    name = "absent: the file named by file only",
    action = "fix", env = DEBENV,
    files = { ["/etc/apt/sources.list.d/docker-ce.list"] = "deb x y z\n", [SRC] = DOCKER_SRC },
    rule = { name = "docker", state = "absent", file = "docker-ce.list" }, want = OK,
    want_files = { ["/etc/apt/sources.list.d/docker-ce.list"] = false, [SRC] = DOCKER_SRC },
  },
  -- update_cache
  {
    name = "update_cache: apt-get update once, after the changes",
    action = "fix", env = DEBENV,
    exec = { ["apt-get update"] = {} },
    rules = {
      { name = "a", uris = "http://a.example.com", suites = "s", components = "main", update_cache = true },
      { name = "b", uris = "http://b.example.com", suites = "s", components = "main", update_cache = "yes" },
    },
    want = OK, want_ran = { "apt-get update" },
    want_files = { ["/etc/apt/sources.list.d/a.sources"] = "Types: deb\nURIs: http://a.example.com\nSuites: s\nComponents: main\n" },
  },
  {
    name = "update_cache: nothing changed, no update",
    action = "fix", env = DEBENV,
    exec = { ["apt-get update"] = {} },
    files = { ["/etc/apt/sources.list.d/a.sources"] = "Types: deb\nURIs: http://a.example.com\nSuites: s\nComponents: main\n" },
    rule = { name = "a", uris = "http://a.example.com", suites = "s", components = "main", update_cache = true },
    want = OK, want_not_ran = { "apt-get" },
  },
  {
    name = "update_cache: apt-get update fails",
    action = "fix", env = DEBENV,
    exec = { ["apt-get update"] = { rc = 100, stderr = "E: The repository 'http://a.example.com s Release' does not have a Release file.\n" } },
    rule = { name = "a", uris = "http://a.example.com", suites = "s", components = "main", update_cache = true },
    want = NOK, want_out = "apt-get update: exit 100: E: The repository",
  },
  {
    name = "update_cache: not asked, no update",
    action = "fix", env = DEBENV,
    exec = { ["apt-get update"] = {} },
    rule = { name = "a", uris = "http://a.example.com", suites = "s", components = "main" },
    want = OK, want_not_ran = { "apt-get" },
  },
  -- families
  {
    name = "a rpm rule is not applicable on a deb host",
    env = DEBENV, rule = EPEL, want = NA,
    want_out = "not applicable: a repository of the rpm family, the host is of the deb family",
  },
  {
    name = "a deb rule is not applicable on a rpm host",
    env = RHENV, rule = DOCKER, want = NA,
  },
  {
    name = "a family argument is not applicable on the other family",
    env = RHENV, rule = { name = "x", family = "deb", enabled = false }, want = NA,
  },
  {
    name = "a rule set for both families",
    env = RHENV, files = { ["/etc/yum.repos.d/epel.repo"] = EPEL_REPO, [EKEY] = KEY },
    rules = { DOCKER, EPEL }, want = OK,
  },
  {
    name = "apk is not supported",
    env = { OSVC_COMP_NODES_OS_NAME = "Linux", OSVC_COMP_NODES_OS_VENDOR = "Alpine" },
    rule = { name = "x", state = "absent" }, want = NA,
    want_out = "the repositories of apk are not supported",
  },
  {
    name = "os-release tells the family",
    files = { ["/etc/os-release"] = 'ID="rocky"\nID_LIKE="rhel centos fedora"\n', ["/etc/yum.repos.d/epel.repo"] = EPEL_REPO, [EKEY] = KEY },
    rule = EPEL, want = OK,
  },
  -- rpm
  {
    name = "rpm: fix defines the repository and its key",
    action = "fix", env = RHENV, files = { ["/etc/yum.repos.d"] = { type = "dir" } }, rule = EPEL, want = OK,
    want_files = { ["/etc/yum.repos.d/epel.repo"] = { content = EPEL_REPO, mode = "0644" }, [EKEY] = { content = KEY, mode = "0644" } },
  },
  {
    name = "rpm: on target",
    env = RHENV, files = { ["/etc/yum.repos.d/epel.repo"] = EPEL_REPO, [EKEY] = KEY }, rule = EPEL, want = OK,
    want_out = "repo epel is defined, enabled, its key installed, on target",
  },
  {
    name = "rpm: on target, written otherwise",
    env = RHENV,
    files = { ["/etc/yum.repos.d/internal.repo"] = "# internal\n[internal]\nname = internal\nbaseurl = https://repo1.example.com/el9,https://repo2.example.com/el9\n; comment\ngpgcheck = False\n\n" },
    rule = INTERNAL, want = OK,
  },
  {
    name = "rpm: on target, a baseurl continued",
    env = RHENV, files = { ["/etc/yum.repos.d/internal.repo"] = INTERNAL_REPO }, rule = INTERNAL, want = OK,
  },
  {
    name = "rpm: the baseurls in another order",
    env = RHENV, files = { ["/etc/yum.repos.d/internal.repo"] = "[internal]\nname=internal\nbaseurl=https://repo2.example.com/el9 https://repo1.example.com/el9\ngpgcheck=0\n" },
    rule = INTERNAL, want = NOK,
    want_out = "baseurl is https://repo2.example.com/el9 https://repo1.example.com/el9, target: https://repo1.example.com/el9 https://repo2.example.com/el9",
  },
  {
    name = "rpm: an option not set by the rule, an option missing",
    env = RHENV, files = { ["/etc/yum.repos.d/internal.repo"] = "[internal]\nname=internal\nbaseurl=https://repo1.example.com/el9 https://repo2.example.com/el9\npriority=10\n" },
    rule = INTERNAL, want = NOK,
    want_out = { "priority is set, not by the rule", "gpgcheck is not set, target: 0" },
  },
  {
    name = "rpm: disabled, target enabled",
    env = RHENV, files = { ["/etc/yum.repos.d/internal.repo"] = INTERNAL_REPO:gsub("enabled=1", "enabled=0") },
    rule = INTERNAL, want = NOK, want_out = "enabled is 0, target: 1",
  },
  {
    name = "rpm: no section in the file",
    env = RHENV, files = { ["/etc/yum.repos.d/internal.repo"] = "[other]\nname=other\n" },
    rule = INTERNAL, want = NOK, want_out = "has no section [internal]",
  },
  {
    name = "fix rpm: the section replaced, the other sections and the comments after it kept, a copy made",
    action = "fix", env = RHSESSION,
    files = { ["/etc/yum.repos.d/internal.repo"] = "# head\n[other]\nname=other\n\n[internal]\nname=old\nbaseurl=http://old\n  http://old2\npriority=1\n# trailing comment\n\n[last]\nname=last\n" },
    rule = INTERNAL, want = OK,
    want_files = {
      ["/etc/yum.repos.d/internal.repo"] = "# head\n[other]\nname=other\n\n" .. INTERNAL_REPO .. "# trailing comment\n\n[last]\nname=last\n",
      [BK .. "/etc/yum.repos.d/internal.repo"] = "# head\n[other]\nname=other\n\n[internal]\nname=old\nbaseurl=http://old\n  http://old2\npriority=1\n# trailing comment\n\n[last]\nname=last\n",
    },
  },
  {
    name = "fix rpm: a section added to a shared file, options",
    action = "fix", env = RHENV,
    files = { ["/etc/yum.repos.d/company.repo"] = "[other]\nname=other\nbaseurl=http://other\n" },
    rule = { name = "internal", file = "company.repo", baseurl = "https://repo.example.com/el9", options = { priority = 10, skip_if_unavailable = true, exclude = "kernel*" } },
    want = OK,
    want_files = { ["/etc/yum.repos.d/company.repo"] = "[other]\nname=other\nbaseurl=http://other\n\n[internal]\nname=internal\nbaseurl=https://repo.example.com/el9\nenabled=1\nexclude=kernel*\npriority=10\nskip_if_unavailable=1\n" },
  },
  {
    name = "fix rpm: a section of the same name in other files removed",
    action = "fix", env = RHENV,
    files = {
      ["/etc/yum.repos.d/internal.repo"] = INTERNAL_REPO,
      ["/etc/yum.repos.d/dup.repo"] = "# dup\n[internal]\nname=dup\nbaseurl=http://dup\n",
      ["/etc/yum.repos.d/mixed.repo"] = "[internal]\nname=dup\n\n[keep]\nname=keep\n",
    },
    rule = INTERNAL, want = OK,
    want_files = {
      ["/etc/yum.repos.d/internal.repo"] = INTERNAL_REPO,
      ["/etc/yum.repos.d/dup.repo"] = false,
      ["/etc/yum.repos.d/mixed.repo"] = "[keep]\nname=keep\n",
    },
    want_out = "/etc/yum.repos.d/dup.repo defines [internal] too",
  },
  {
    name = "fix rpm: a section defined twice in the file",
    action = "fix", env = RHENV,
    files = { ["/etc/yum.repos.d/internal.repo"] = INTERNAL_REPO .. "\n[internal]\nname=again\n" },
    rule = INTERNAL, want = OK,
    want_files = { ["/etc/yum.repos.d/internal.repo"] = INTERNAL_REPO .. "\n" },
  },
  {
    name = "fix rpm: on target changes nothing",
    action = "fix", env = RHSESSION, files = { ["/etc/yum.repos.d/epel.repo"] = EPEL_REPO, [EKEY] = KEY }, rule = EPEL, want = OK,
    want_files = { [BK .. "/etc/yum.repos.d/epel.repo"] = false },
  },
  {
    name = "fix rpm: a gpgkey of the rule, the key of key_url",
    action = "fix", env = RHENV, urls = { ["https://repo.example.com/RPM-GPG-KEY"] = KEY },
    rule = { name = "x", baseurl = "https://repo.example.com/el9", gpgcheck = "yes", gpgkey = "https://repo.example.com/RPM-GPG-KEY",
      key_url = "https://repo.example.com/RPM-GPG-KEY", key_file = "/etc/pki/rpm-gpg/RPM-GPG-KEY-x-2024" },
    want = OK,
    want_files = {
      ["/etc/yum.repos.d/x.repo"] = "[x]\nname=x\nbaseurl=https://repo.example.com/el9\nenabled=1\ngpgcheck=1\ngpgkey=https://repo.example.com/RPM-GPG-KEY\n",
      ["/etc/pki/rpm-gpg/RPM-GPG-KEY-x-2024"] = KEY,
    },
  },
  {
    name = "fix rpm: a key of key_url not armored",
    action = "fix", env = RHENV, urls = { ["https://repo.example.com/key"] = "<html>not found</html>" },
    rule = { name = "x", baseurl = "https://repo.example.com/el9", key_url = "https://repo.example.com/key" },
    want = NOK, want_out = "https://repo.example.com/key is not an ASCII-armored key",
    want_files = { ["/etc/yum.repos.d/x.repo"] = false },
  },
  {
    name = "rpm set: disable a section of a shared file",
    action = "fix", env = RHENV, files = { ["/etc/yum.repos.d/centos.repo"] = CENTOS_REPO },
    rule = { name = "crb", enabled = false }, want = OK,
    want_files = { ["/etc/yum.repos.d/centos.repo"] = CENTOS_REPO:gsub("enabled=1\n$", "enabled=0\n") },
  },
  {
    name = "rpm set: enable, the enabled lines set once, an option added",
    action = "fix", env = RHENV, files = { ["/etc/yum.repos.d/x.repo"] = "[x]\nname=x\nenabled=0\nbaseurl=http://x\nenabled=0\n# end\n" },
    rule = { name = "x", family = "rpm", enabled = true, options = { priority = 5 } }, want = OK,
    want_files = { ["/etc/yum.repos.d/x.repo"] = "[x]\nname=x\nenabled=1\nbaseurl=http://x\npriority=5\n# end\n" },
  },
  {
    name = "rpm set: enabled with no enabled line, on target",
    env = RHENV, files = { ["/etc/yum.repos.d/x.repo"] = "[x]\nname=x\nbaseurl=http://x\n" },
    rule = { name = "x", enabled = "true" }, want = OK,
  },
  {
    name = "rpm set: not defined, disabled",
    env = RHENV, files = { ["/etc/yum.repos.d/centos.repo"] = CENTOS_REPO },
    rule = { name = "devel", enabled = false }, want = OK,
    want_out = "repo devel is not defined in /etc/yum.repos.d, so not enabled, on target",
  },
  {
    name = "rpm set: not defined, can't be enabled",
    action = "fixable", env = RHENV, files = { ["/etc/yum.repos.d/centos.repo"] = CENTOS_REPO },
    rule = { name = "devel", enabled = true }, want = NOK,
    want_out = "baseurl, mirrorlist or metalink defines a repository",
  },
  {
    name = "rpm set: an option of another value",
    env = RHENV, files = { ["/etc/yum.repos.d/centos.repo"] = CENTOS_REPO },
    rule = { name = "crb", family = "rpm", options = { gpgcheck_x = 1, skip_if_unavailable = false } }, want = NOK,
    want_out = { "[crb] gpgcheck_x is not set, target: 1", "[crb] skip_if_unavailable is not set, target: 0" },
  },
  {
    name = "rpm absent: the section of a shared file removed",
    action = "fix", env = RHENV, files = { ["/etc/yum.repos.d/centos.repo"] = CENTOS_REPO },
    rule = { name = "baseos", state = "absent" }, want = OK,
    want_files = { ["/etc/yum.repos.d/centos.repo"] = CENTOS_REPO:gsub("%[baseos%].-\n\n", "") },
  },
  {
    name = "rpm absent: the file left without section removed, and the key",
    action = "fix", env = RHENV, files = { ["/etc/yum.repos.d/epel.repo"] = "# epel\n" .. EPEL_REPO, [EKEY] = KEY },
    rule = { name = "epel", state = "absent", key_file = EKEY }, want = OK,
    want_files = { ["/etc/yum.repos.d/epel.repo"] = false, [EKEY] = false },
  },
  {
    name = "rpm absent: present",
    env = RHENV, files = { ["/etc/yum.repos.d/centos.repo"] = CENTOS_REPO },
    rule = { name = "crb", state = "absent" }, want = NOK,
    want_out = "/etc/yum.repos.d/centos.repo defines [crb], target: absent",
  },
  {
    name = "rpm absent: on target",
    env = RHENV, files = { ["/etc/yum.repos.d/centos.repo"] = CENTOS_REPO },
    rule = { name = "epel", state = "absent" }, want = OK,
  },
  {
    name = "update_cache: dnf makecache",
    action = "fix", env = RHENV, exec = { ["dnf -q makecache"] = {} },
    rule = { name = "x", baseurl = "http://x.example.com", update_cache = true }, want = OK,
    want_ran = { "dnf -q makecache" },
  },
  {
    name = "update_cache: yum makecache without dnf",
    action = "fix", env = RHENV, exec = { ["yum -q makecache"] = {} }, paths = { dnf = "" },
    rule = { name = "x", baseurl = "http://x.example.com", update_cache = true }, want = OK,
    want_ran = { "yum -q makecache" },
  },
  {
    name = "update_cache: no package manager",
    action = "fix", env = RHENV, paths = { dnf = "", yum = "" },
    rule = { name = "x", baseurl = "http://x.example.com", update_cache = true }, want = NOK,
    want_out = "no package manager to refresh the cache of",
    want_files = { ["/etc/yum.repos.d/x.repo"] = "[x]\nname=x\nbaseurl=http://x.example.com\nenabled=1\n" },
  },
  {
    name = "suse: the directory of zypper, zypper refresh",
    action = "fix", env = SUSEENV, exec = { ["zypper --non-interactive refresh"] = {} },
    rule = { name = "x", baseurl = "http://x.example.com", options = { autorefresh = true, type = "rpm-md" }, update_cache = true }, want = OK,
    want_files = { ["/etc/zypp/repos.d/x.repo"] = "[x]\nname=x\nbaseurl=http://x.example.com\nenabled=1\nautorefresh=1\ntype=rpm-md\n" },
    want_ran = { "zypper --non-interactive refresh" },
  },
  {
    name = "options as key=value lines",
    action = "fix", env = RHENV,
    rule = { name = "x", baseurl = "http://x.example.com", options = "priority = 10\n\nexclude=kernel* glibc*\n" }, want = OK,
    want_files = { ["/etc/yum.repos.d/x.repo"] = "[x]\nname=x\nbaseurl=http://x.example.com\nenabled=1\nexclude=kernel* glibc*\npriority=10\n" },
  },
  { name = "options lines without =", env = RHENV, rule = { name = "x", baseurl = "http://x", options = "priority 10" }, want = NOK, want_out = "options must be a dict, or key=value lines" },
  -- invalid rules
  { name = "no name", env = DEBENV, rule = { uris = "http://x", suites = "s", components = "c" }, want = NOK, want_out = "name is mandatory" },
  { name = "a path as a name", env = DEBENV, rule = { name = "../x", enabled = false }, want = NOK, want_out = "invalid name" },
  { name = "a hidden name", env = DEBENV, rule = { name = ".x", enabled = false }, want = NOK, want_out = "invalid name" },
  { name = "an invalid state", env = DEBENV, rule = { name = "x", state = "enabled" }, want = NOK, want_out = "state must be present or absent" },
  { name = "an invalid family", env = DEBENV, rule = { name = "x", family = "apk", enabled = false }, want = NOK, want_out = "family must be deb or rpm" },
  { name = "an invalid boolean", env = DEBENV, rule = { name = "x", enabled = "maybe" }, want = NOK, want_out = "enabled must be a boolean" },
  {
    name = "an unknown argument goes in options",
    env = DEBENV, rule = { name = "x", baseurl = "http://x", priority = 1 }, want = NOK,
    want_out = "unknown argument priority: an option of the repository goes in options",
  },
  {
    name = "the arguments of both families",
    env = DEBENV, rule = { name = "x", uris = "http://x", suites = "s", components = "c", baseurl = "http://x" }, want = NOK,
    want_out = "a rule is of one family",
  },
  {
    name = "an argument of the other family",
    env = DEBENV, rule = { name = "x", family = "rpm", uris = "http://x", suites = "s", components = "c" }, want = NOK,
    want_out = "uris is an argument of the deb family, not of the rpm family",
  },
  {
    name = "a file of the other family",
    env = DEBENV, rule = { name = "x", file = "x.repo", uris = "http://x", suites = "s", components = "c" }, want = NOK,
    want_out = "file x.repo is not a file of the deb family",
  },
  { name = "a file in a directory", env = DEBENV, rule = { name = "x", file = "../x.list", enabled = true }, want = NOK, want_out = "file must be a file name" },
  { name = "a file of no known extension", env = DEBENV, rule = { name = "x", file = "x.conf", enabled = true }, want = NOK, want_out = "file must end with .sources or .list" },
  { name = "a file of the other format", env = DEBENV, rule = { name = "x", format = "list", file = "x.sources", enabled = true }, want = NOK, want_out = "file x.sources is not a file of the list format" },
  { name = "an invalid format", env = DEBENV, rule = { name = "x", format = "yaml", uris = "http://x", suites = "s", components = "c" }, want = NOK, want_out = "format must be deb822 or list" },
  { name = "uris without suites", env = DEBENV, rule = { name = "x", uris = "http://x", components = "c" }, want = NOK, want_out = "suites is mandatory with uris" },
  { name = "no components", env = DEBENV, rule = { name = "x", uris = "http://x", suites = "s" }, want = NOK, want_out = "components is mandatory" },
  { name = "a flat repository with components", env = DEBENV, rule = { name = "x", uris = "http://x", suites = "./", components = "c" }, want = NOK, want_out = "flat repository" },
  { name = "suites without uris", env = DEBENV, rule = { name = "x", suites = "s", enabled = true }, want = NOK, want_out = "suites defines a repository: uris is mandatory" },
  { name = "an invalid type", env = DEBENV, rule = { name = "x", types = "rpm", uris = "http://x", suites = "s", components = "c" }, want = NOK, want_out = "invalid type rpm" },
  { name = "an uri with no scheme", env = DEBENV, rule = { name = "x", uris = "deb.debian.org", suites = "s", components = "c" }, want = NOK, want_out = "invalid uri" },
  { name = "a list of non strings", env = DEBENV, rule = { name = "x", uris = { 1 }, suites = "s", components = "c" }, want = NOK, want_out = "uris must be a string or a list of strings" },
  { name = "enabled in the one-line format", env = DEBENV, rule = { name = "x", format = "list", uris = "http://x", suites = "s", components = "c", enabled = false }, want = NOK, want_out = "enabled is not supported by the one-line format" },
  { name = "an inline key in the one-line format", env = DEBENV, rule = { name = "x", format = "list", uris = "http://x", suites = "s", components = "c", signed_by = KEY }, want = NOK, want_out = "an inline key in signed_by needs the deb822 format" },
  { name = "an inline key and a key", env = DEBENV, rule = { name = "x", uris = "http://x", suites = "s", components = "c", signed_by = KEY, key = KEY }, want = NOK, want_out = "signed_by holds a key" },
  { name = "signed_by is not key_file", env = DEBENV, rule = { name = "x", uris = "http://x", suites = "s", components = "c", signed_by = "/etc/apt/keyrings/a.asc", key = KEY, key_file = "/etc/apt/keyrings/b.asc" }, want = NOK, want_out = "signed_by /etc/apt/keyrings/a.asc is not key_file /etc/apt/keyrings/b.asc" },
  { name = "key and key_url", env = DEBENV, rule = { name = "x", key = KEY, key_url = "https://x/key" }, want = NOK, want_out = "key and key_url are mutually exclusive" },
  { name = "a key not armored", env = DEBENV, rule = { name = "x", key = "mQINBF" }, want = NOK, want_out = "key must be an ASCII-armored public key" },
  { name = "a key url not http", env = DEBENV, rule = { name = "x", key_url = "ftp://x/key" }, want = NOK, want_out = "key_url must be an http or https url" },
  { name = "a relative key file", env = DEBENV, rule = { name = "x", key = KEY, key_file = "keys/x.asc" }, want = NOK, want_out = "key_file must be an absolute path" },
  { name = "a key file climbing up", env = DEBENV, rule = { name = "x", key = KEY, key_file = "/etc/apt/keyrings/../x.asc" }, want = NOK, want_out = "key_file must be an absolute path" },
  { name = "a key file apt does not read", env = DEBENV, rule = { name = "x", family = "deb", key = KEY, key_file = "/etc/apt/keyrings/x.key" }, want = NOK, want_out = "key_file must end with .asc" },
  { name = "an armored key in a .gpg file", env = DEBENV, rule = { name = "x", key = KEY, key_file = "/etc/apt/keyrings/x.gpg" }, want = NOK, want_out = "key_file must not end with .gpg" },
  { name = "absent with a definition", env = DEBENV, rule = { name = "x", state = "absent", uris = "http://x", enabled = true }, want = NOK, want_out = "enabled, uris has no meaning with state absent" },
  { name = "options without family", env = DEBENV, rule = { name = "x", options = { a = 1 } }, want = NOK, want_out = "options needs the family of the repository" },
  { name = "options as a list", env = DEBENV, rule = { name = "x", family = "rpm", options = { "a" } }, want = NOK, want_out = "options must be a dict" },
  { name = "an option set by an argument", env = DEBENV, rule = { name = "x", baseurl = "http://x", options = { GPGKey = "http://x" } }, want = NOK, want_out = "option GPGKey is set by an argument of the class" },
  { name = "a deb822 field set by an argument", env = DEBENV, rule = { name = "x", uris = "http://x", suites = "s", components = "c", options = { ["Signed-By"] = "/x" } }, want = NOK, want_out = "option Signed-By is set by an argument" },
  { name = "an option of a line with a space", env = DEBENV, rule = { name = "x", format = "list", uris = "http://x", suites = "s", components = "c", options = { lang = "en fr" } }, want = NOK, want_out = "must be one word" },
  { name = "an option on two lines", env = DEBENV, rule = { name = "x", baseurl = "http://x", options = { exclude = "a\nb" } }, want = NOK, want_out = "option exclude must be on one line" },
  { name = "an invalid option name", env = DEBENV, rule = { name = "x", baseurl = "http://x", options = { ["a=b"] = 1 } }, want = NOK, want_out = "invalid option name a=b" },
  { name = "description without a source", env = DEBENV, rule = { name = "x", description = "X", enabled = true }, want = NOK, want_out = "description defines a repository: baseurl, mirrorlist or metalink is mandatory" },
  { name = "a mirrorlist not an url", env = DEBENV, rule = { name = "x", mirrorlist = "mirrors" }, want = NOK, want_out = "mirrorlist must be an url" },
  { name = "a baseurl not an url", env = DEBENV, rule = { name = "x", baseurl = "/srv/repo" }, want = NOK, want_out = "invalid baseurl /srv/repo" },
  { name = "a description on two lines", env = DEBENV, rule = { name = "x", baseurl = "http://x", description = "a\nb" }, want = NOK, want_out = "description must be a string, on one line" },
  { name = "nothing to verify", env = DEBENV, rule = { name = "x" }, want = NOK, want_out = "nothing to verify" },
  {
    name = "a repository set by two rules",
    env = DEBENV, rules = { { name = "x", enabled = false }, { name = "x", uris = "http://x", suites = "s", components = "c" } }, want = NOK,
    want_out = "repository x is set by two rules",
  },
  {
    name = "a deb file of two repositories",
    env = DEBENV, rules = { { name = "x", file = "a.sources", enabled = false }, { name = "y", file = "a.sources", enabled = false } }, want = NOK,
    want_out = "file a.sources holds the repositories x and y",
  },
  {
    name = "a key file of two keys",
    env = DEBENV, rules = { { name = "x", key = KEY, key_file = "/etc/apt/keyrings/k.asc" }, { name = "y", key = KEY2, key_file = "/etc/apt/keyrings/k.asc" } }, want = NOK,
    want_out = "key_file /etc/apt/keyrings/k.asc holds two different keys",
  },
  { name = "a rule is a dict", env = DEBENV, rule = "x", want = NOK, want_out = "a rule is a dict" },
}

return obj
