-- locale: the locale of the system, LANG and the LC_* variables of its
-- configuration file, and the locales generated.
local text = require("text")
local args = require("args")
local backup = require("backup")

local LOCALE_CONF = "/etc/locale.conf"
local DEFAULT_LOCALE = "/etc/default/locale"
local LOCALE_GEN = "/etc/locale.gen"
local SUPPORTED = "/usr/share/i18n/SUPPORTED"
local I18N_LOCALES = "/usr/share/i18n/locales"

-- The variables of lc, as localectl sets them.
local LC = {
  LANGUAGE = true, LC_CTYPE = true, LC_NUMERIC = true, LC_TIME = true, LC_COLLATE = true,
  LC_MONETARY = true, LC_MESSAGES = true, LC_PAPER = true, LC_NAME = true, LC_ADDRESS = true,
  LC_TELEPHONE = true, LC_MEASUREMENT = true, LC_IDENTIFICATION = true,
}
local LC_UNSUPPORTED = {
  LC_ALL = "it overrides every other variable: not for the configuration of the system",
  LANG = "set LANG with lang",
}

-- The locales every C library has.
local BUILTIN = { C = true, POSIX = true }

local obj = {
  class = "locale",
  prefix = "OSVC_COMP_LOCALE_",
  description = [[
* Verify the locale of the system and the locales generated
* lang: LANG, and lc: the other variables (LC_TIME, LC_MESSAGES..., LANGUAGE), of the configuration file of the system: /etc/default/locale on Debian and Ubuntu, /etc/locale.conf otherwise, or configfile; the variables not named are kept
* A locale is compared in its normal form: en_US.UTF-8 is en_US.utf8
* generated: the locales which must be generated, as locale -a lists them. Debian: the lines of /etc/locale.gen uncommented (added from /usr/share/i18n/SUPPORTED) and locale-gen; Ubuntu without /etc/locale.gen: locale-gen <locale>; other glibc systems: localedef, which needs the locale sources (the langpack packages are the other way)
* The fix sets lang and lc with localectl set-locale when systemd runs, and writes the file otherwise
* Alpine (musl) generates no locale: generated is NA there; lang and lc are NA without configfile, Alpine having no configuration file of the system locale (its profile scripts set LANG). With configfile, a .sh file has its new lines exported
]],
  example = { lang = "en_US.UTF-8", lc = { LC_TIME = "en_GB.UTF-8" }, generated = { "en_US.UTF-8", "en_GB.UTF-8" } },
  form = {
    desc = "A rule setting the locale of the system and the locales generated.",
    inputs = {
      { id = "lang", label = "LANG", type = "string", help = "The LANG of the system, as en_US.UTF-8. Not checked when empty." },
      { id = "lc", label = "Other variables", type = "list of string",
        help = "The other locale variables of the system, as LC_TIME=en_GB.UTF-8: LC_CTYPE, LC_NUMERIC, LC_TIME, LC_COLLATE, LC_MONETARY, LC_MESSAGES, LC_PAPER, LC_NAME, LC_ADDRESS, LC_TELEPHONE, LC_MEASUREMENT, LC_IDENTIFICATION, LANGUAGE." },
      { id = "generated", label = "Generated locales", type = "list of string",
        help = "The locales which must be generated, as en_US.UTF-8." },
      { id = "configfile", label = "Configuration file", type = "string",
        help = "The file of the variables, instead of /etc/default/locale or /etc/locale.conf." },
    },
  },
}

-- Locale names.

local function valid_locale(s)
  return args.is_word(s, "%w_.@%-") and #s <= 128
end

-- parts returns the language_territory, the codeset and the modifier of a
-- locale name.
local function parts(name)
  local base, rest = name:match("^([^.@]*)(.*)$")
  local cs, mod = "", ""
  if rest:sub(1, 1) == "." then
    cs, mod = rest:match("^%.([^@]*)@?(.*)$")
  else
    mod = rest:match("^@?(.*)$")
  end
  return base, cs, mod
end

-- normalize returns the normal form of a locale name, as glibc names its
-- locales: the codeset in lower case without punctuation, en_US.UTF-8 is
-- en_US.utf8.
local function normalize(name)
  local base, cs, mod = parts(name)
  if cs ~= "" then
    cs = (cs:lower():gsub("[^%w]", ""))
    if cs:find("^%d+$") then cs = "iso" .. cs end
    base = base .. "." .. cs
  end
  if mod ~= "" then base = base .. "@" .. mod end
  return base
end

local function same_value(k, a, b)
  if a == nil or b == nil then return a == b end
  if k == "LANGUAGE" then return a == b end
  return normalize(a) == normalize(b)
end

-- Arguments.

-- vars returns the variables of the rule: LANG and lc, or nil and why.
local function vars(rule)
  local t = {}
  if rule.lang ~= nil then t.LANG = rule.lang end
  local lc = rule.lc
  if lc == nil then return t end
  if type(lc) == "string" then lc = { lc } end
  if type(lc) ~= "table" then return nil, "lc must be a dict or a list of VAR=value" end
  local list = {}
  if lc[1] ~= nil then
    for _, s in ipairs(lc) do
      local k, v = tostring(s):match("^%s*([%w_]+)%s*=%s*(.-)%s*$")
      if k == nil then return nil, "lc: invalid item " .. tostring(s) .. ": VAR=value" end
      list[#list + 1] = { k, v }
    end
  else
    for k, v in pairs(lc) do list[#list + 1] = { tostring(k), v } end
  end
  for _, kv in ipairs(list) do
    local k, v = kv[1], kv[2]
    if LC_UNSUPPORTED[k] then return nil, string.format("lc: %s is not supported: %s", k, LC_UNSUPPORTED[k]) end
    if not LC[k] then return nil, "lc: unknown variable " .. k end
    if t[k] ~= nil then return nil, "lc: " .. k .. " is given twice" end
    if k == "LANGUAGE" then
      if not args.is_word(v, "%w_.@:%-") then return nil, "lc: invalid LANGUAGE " .. tostring(v) end
    elseif not valid_locale(v) then
      return nil, string.format("lc: invalid locale %s of %s", tostring(v), k)
    end
    t[k] = v
  end
  return t
end

local function generated(rule)
  local g = rule.generated
  if g == nil then return {} end
  if type(g) == "string" then return { g } end
  return g
end

local seen = {}

function obj.validate(rule)
  if type(rule) ~= "table" then return "a rule is a dict" end
  local err = args.check_keys(rule, { lang = true, lc = true, generated = true, configfile = true },
    { lc_all = "LC_ALL overrides every other variable: not for the configuration of the system" })
  if err then return err end
  if rule.lang == nil and rule.lc == nil and rule.generated == nil then
    return "lang, lc or generated is mandatory"
  end
  if rule.lang ~= nil and not valid_locale(rule.lang) then return "invalid locale " .. tostring(rule.lang) .. " of lang" end
  local t
  t, err = vars(rule)
  if t == nil then return err end
  local g = rule.generated
  if g ~= nil and type(g) ~= "string" and (type(g) ~= "table" or (next(g) ~= nil and g[1] == nil)) then
    return "generated must be a list of locales"
  end
  for _, name in ipairs(generated(rule)) do
    if not valid_locale(name) then return "generated: invalid locale " .. tostring(name) end
  end
  local conf = rule.configfile
  if conf ~= nil and (type(conf) ~= "string" or conf:sub(1, 1) ~= "/" or conf:find("[%c]") or conf:sub(-1) == "/") then
    return "configfile must be an absolute path"
  end
  if conf ~= nil and next(t) == nil then return "configfile without lang nor lc" end
  local keys = {}
  for k in pairs(t) do keys[#keys + 1] = k end
  table.sort(keys)
  for _, k in ipairs(keys) do
    local prev = seen[k]
    if prev ~= nil and not same_value(k, prev, t[k]) then
      return string.format("conflicting rules: %s %s and %s", k, prev, t[k])
    end
    seen[k] = t[k]
  end
end

-- The host.

local function family(osr, name)
  if (osr.ID or ""):lower() == name then return true end
  for w in (osr.ID_LIKE or ""):lower():gmatch("%S+") do
    if w == name then return true end
  end
  return false
end

local function is_debian(osr) return family(osr, "debian") or family(osr, "ubuntu") end

local function is_musl(osr)
  if (osr.ID or ""):lower() == "alpine" then return true end
  local l = fs.glob("/lib/ld-musl-*")
  return l ~= nil and #l > 0
end

-- conf_path returns the configuration file of the variables, nil on a
-- system without one.
local function conf_path(rule, osr)
  if rule.configfile ~= nil then return rule.configfile end
  if is_debian(osr) then return DEFAULT_LOCALE end
  if is_musl(osr) then return nil end
  if fs.exists(DEFAULT_LOCALE) and not fs.exists(LOCALE_CONF) then return DEFAULT_LOCALE end
  return LOCALE_CONF
end

local function unquote(v)
  v = text.trim(v)
  return (v:gsub("^\"(.*)\"$", "%1"):gsub("^'(.*)'$", "%1"))
end

-- conf_values returns the variables of the file: KEY=value lines, export
-- KEY=value too.
local function conf_values(content)
  local t = {}
  for _, line in ipairs(text.lines(content)) do
    local k, v = line:match("^%s*export%s+([%w_]+)=(.*)$")
    if k == nil then k, v = line:match("^%s*([%w_]+)=(.*)$") end
    if k ~= nil then t[k] = unquote(v) end
  end
  return t
end

-- conf_set returns the content with the variable set on its lines, its
-- export kept, or a line added, exported in a shell script.
local function conf_set(content, key, value, sh)
  local out, done = {}, false
  for _, line in ipairs(text.lines(content)) do
    local export, k = line:match("^%s*(export%s+)([%w_]+)=")
    if k == nil then
      export = ""
      k = line:match("^%s*([%w_]+)=")
    end
    if k == key then
      if not done then
        out[#out + 1] = (export ~= "" and "export " or "") .. key .. "=" .. value
        done = true
      end
    else
      out[#out + 1] = line
    end
  end
  if not done then out[#out + 1] = (sh and "export " or "") .. key .. "=" .. value end
  return text.join(out)
end

local function sorted_keys(t)
  local l = {}
  for k in pairs(t) do
    if k ~= "LANG" then l[#l + 1] = k end
  end
  table.sort(l)
  if t.LANG ~= nil then table.insert(l, 1, "LANG") end
  return l
end

local function output(r) return text.trim(r.stderr .. r.stdout) end

-- available returns the set of the locales generated, in their normal
-- form, or nil and why.
local function available()
  if cmd.which("locale") == nil then return nil, "no locale command" end
  local r = cmd.read({ "locale", "-a" })
  if r.rc ~= 0 then return nil, "locale -a: " .. output(r) end
  local set = {}
  for _, line in ipairs(text.lines(r.stdout)) do
    line = text.trim(line)
    if line ~= "" then set[normalize(line)] = true end
  end
  return set
end

local function is_available(set, name)
  return BUILTIN[name] or set[normalize(name)] == true
end

-- The variables.

-- var_diffs returns the variables of the rule off target in the file:
-- a list of {key, value, cur}.
local function var_diffs(t, values)
  local l = {}
  for _, k in ipairs(sorted_keys(t)) do
    if not same_value(k, values[k], t[k]) then l[#l + 1] = { key = k, value = t[k], cur = values[k] } end
  end
  return l
end

local function check_vars(rule, osr)
  local t = vars(rule)
  if next(t) == nil then return NA end
  local path = conf_path(rule, osr)
  if path == nil then
    log.info("no configuration file of the system locale on this system (musl): lang and lc not applicable, set configfile")
    return NA
  end
  local values = conf_values(fs.read(path) or "")
  local ret = OK
  for _, k in ipairs(sorted_keys(t)) do
    if same_value(k, values[k], t[k]) then
      log.info("%s=%s in %s, on target", k, values[k], path)
    else
      log.err("%s=%s in %s, target: %s", k, values[k] or "<unset>", path, t[k])
      ret = NOK
    end
  end
  if rule.lang ~= nil and not is_musl(osr) and not BUILTIN[rule.lang] then
    local set = available()
    if set ~= nil and not is_available(set, rule.lang) then
      log.info("warning: the locale %s of LANG is not generated: name it in generated", rule.lang)
    end
  end
  return ret
end

local function systemd()
  return cmd.which("localectl") ~= nil and fs.exists("/run/systemd/system")
end

local function fix_vars(rule, osr)
  local t = vars(rule)
  if next(t) == nil then return NA end
  local path = conf_path(rule, osr)
  if path == nil then
    log.info("no configuration file of the system locale on this system (musl): lang and lc not applicable, set configfile")
    return NA
  end
  local content = fs.read(path)
  local values = conf_values(content or "")
  local diffs = var_diffs(t, values)
  if #diffs == 0 then return OK end
  if systemd() and rule.configfile == nil then
    -- localectl set-locale unsets the variables it is not given
    local all = {}
    for k, v in pairs(values) do
      if k == "LANG" or LC[k] then all[k] = v end
    end
    for k, v in pairs(t) do all[k] = v end
    local argv = { "localectl", "set-locale" }
    for _, k in ipairs(sorted_keys(all)) do argv[#argv + 1] = k .. "=" .. all[k] end
    local r = cmd.change(argv)
    if r.rc ~= 0 then
      log.err("localectl set-locale: %s", output(r))
      return NOK
    end
    for _, d in ipairs(diffs) do log.info("set %s=%s", d.key, d.value) end
  else
    local new = content or ""
    local sh = path:find("%.sh$") ~= nil
    for _, d in ipairs(diffs) do
      new = conf_set(new, d.key, d.value, sh)
      log.info("set %s=%s in %s", d.key, d.value, path)
    end
    local ok, err = backup.save(path)
    if not ok then
      log.err("%s: backup: %s", path, err)
      return NOK
    end
    ok, err = pcall(fs.write, path, new)
    if not ok then
      log.err("%s: %s", path, tostring(err))
      return NOK
    end
  end
  diffs = var_diffs(t, conf_values(fs.read(path) or ""))
  if #diffs > 0 then
    for _, d in ipairs(diffs) do
      log.err("%s=%s in %s after the fix, target: %s", d.key, d.cur or "<unset>", path, d.value)
    end
    return NOK
  end
  return OK
end

-- The locales generated.

-- gen_entry returns the locale and charset of a line of locale.gen, and
-- whether it is commented out.
local function gen_entry(line)
  local name, cs = line:match("^%s*([^#%s]%S*)%s+(%S+)%s*$")
  if name ~= nil then return name, cs, false end
  name, cs = line:match("^%s*#+%s*(%S+)%s+(%S+)%s*$")
  if name ~= nil and valid_locale(name) and cs:find("^[%w_%-]+$") and (name:find("_") or name:find("^C%.")) then
    return name, cs, true
  end
end

-- entry_is returns whether the entry of locale.gen generates the locale.
local function entry_is(name, cs, want)
  local n = normalize(want)
  if normalize(name) == n then return true end
  local base, ecs, mod = parts(name)
  if ecs == "" then
    return normalize(base .. "." .. cs .. (mod ~= "" and ("@" .. mod) or "")) == n
  end
  return false
end

-- gen_enabled returns whether locale.gen generates the locale.
local function gen_enabled(lines, want)
  for _, line in ipairs(lines) do
    local name, cs, commented = gen_entry(line)
    if name ~= nil and not commented and entry_is(name, cs, want) then return true end
  end
  return false
end

-- supported returns the line of SUPPORTED of the locale, nil without one.
local function supported(want)
  local s = fs.read(SUPPORTED)
  if s == nil then return nil end
  for _, line in ipairs(text.lines(s)) do
    local name, cs = line:match("^%s*([^#%s]%S*)%s+(%S+)%s*$")
    if name ~= nil and entry_is(name, cs, want) then return name .. " " .. cs end
  end
end

-- gen_line returns the line "<locale> <charset>" of the locale: the one of
-- SUPPORTED, or the codeset of the name with the sources of the locale; nil
-- and why otherwise.
local function gen_line(want)
  local line = supported(want)
  if line ~= nil then return line end
  local base, cs, mod = parts(want)
  local src = I18N_LOCALES .. "/" .. base .. (mod ~= "" and ("@" .. mod) or "")
  if cs == "" then return nil, string.format("unknown locale %s: not in %s, give its codeset, as %s.UTF-8", want, SUPPORTED, base) end
  if not fs.exists(src) then return nil, string.format("unknown locale %s: not in %s, no %s", want, SUPPORTED, src) end
  return want .. " " .. cs
end

local function check_generated(rule, osr)
  local list = generated(rule)
  if #list == 0 then return NA end
  if is_musl(osr) then
    log.info("the musl C library generates no locale: generated is not applicable")
    return NA
  end
  local set, err = available()
  if set == nil then
    log.err("generated: %s", err)
    return NOK
  end
  local gen = fs.read(LOCALE_GEN)
  local lines = gen and text.lines(gen) or nil
  local ret = OK
  for _, name in ipairs(list) do
    if not is_available(set, name) then
      log.err("locale %s not generated", name)
      ret = NOK
    else
      log.info("locale %s generated, on target", name)
    end
    if lines ~= nil and not BUILTIN[name] and normalize(name) ~= "C.utf8" and not gen_enabled(lines, name) then
      log.err("locale %s not enabled in %s", name, LOCALE_GEN)
      ret = NOK
    end
  end
  return ret
end

-- fix_locale_gen enables the locales in locale.gen and runs locale-gen.
local function fix_locale_gen(list, set)
  local content = fs.read(LOCALE_GEN)
  local lines = text.lines(content)
  local changed = false
  for _, name in ipairs(list) do
    if not BUILTIN[name] and normalize(name) ~= "C.utf8" and not gen_enabled(lines, name) then
      local done = false
      for i, line in ipairs(lines) do
        local ename, cs, commented = gen_entry(line)
        if ename ~= nil and commented and entry_is(ename, cs, name) then
          lines[i] = ename .. " " .. cs
          done = true
          break
        end
      end
      if not done then
        local l, err = gen_line(name)
        if l == nil then
          log.err("%s", err)
          return NOK
        end
        lines[#lines + 1] = l
      end
      log.info("enable the locale %s in %s", name, LOCALE_GEN)
      changed = true
    end
  end
  if changed then
    local ok, err = backup.save(LOCALE_GEN)
    if not ok then
      log.err("%s: backup: %s", LOCALE_GEN, err)
      return NOK
    end
    ok, err = pcall(fs.write, LOCALE_GEN, text.join(lines))
    if not ok then
      log.err("%s: %s", LOCALE_GEN, tostring(err))
      return NOK
    end
  end
  local missing = false
  for _, name in ipairs(list) do
    if not is_available(set, name) then missing = true end
  end
  if changed or missing then
    if cmd.which("locale-gen") == nil then
      log.err("no locale-gen command: install the locales package")
      return NOK
    end
    local r = cmd.change({ "locale-gen" })
    if r.rc ~= 0 then
      log.err("locale-gen: %s", output(r))
      return NOK
    end
    log.info("generate the locales of %s", LOCALE_GEN)
  end
  return OK
end

-- fix_one generates a locale without locale.gen: locale-gen <locale> on
-- Ubuntu, localedef otherwise.
local function fix_one(name)
  local argv
  if cmd.which("locale-gen") ~= nil then
    argv = { "locale-gen", name }
  elseif cmd.which("localedef") ~= nil then
    local base, cs, mod = parts(name)
    if cs == "" then
      local l = supported(name)
      if l ~= nil then cs = l:match("%S+$") end
    end
    if cs == "" then
      log.err("can't generate the locale %s: give its codeset, as %s.UTF-8", name, base)
      return NOK
    end
    argv = { "localedef", "-i", base .. (mod ~= "" and ("@" .. mod) or ""), "-f", cs, name }
  else
    log.err("can't generate the locale %s: no locale-gen nor localedef", name)
    return NOK
  end
  local r = cmd.change(argv)
  if r.rc ~= 0 then
    log.err("%s: %s", table.concat(argv, " "), output(r))
    return NOK
  end
  log.info("generate the locale %s", name)
  return OK
end

local function fix_generated(rule, osr)
  local list = generated(rule)
  if #list == 0 then return NA end
  if is_musl(osr) then
    log.info("the musl C library generates no locale: generated is not applicable")
    return NA
  end
  local set, err = available()
  if set == nil then
    log.err("generated: %s", err)
    return NOK
  end
  if fs.exists(LOCALE_GEN) then
    if fix_locale_gen(list, set) ~= OK then return NOK end
  else
    for _, name in ipairs(list) do
      if not is_available(set, name) and fix_one(name) ~= OK then return NOK end
    end
  end
  set, err = available()
  if set == nil then
    log.err("generated: %s", err)
    return NOK
  end
  local ret = OK
  for _, name in ipairs(list) do
    if not is_available(set, name) then
      log.err("locale %s not generated after the fix", name)
      ret = NOK
    end
  end
  return ret
end

-- merge merges the exit codes of the parts of a rule: a NOK wins, then an
-- OK, NA when no part applies.
local function merge(a, b)
  if a == NOK or b == NOK then return NOK end
  if a == OK or b == OK then return OK end
  return NA
end

function obj.check(rule)
  local osr = sys.os_release()
  return merge(check_vars(rule, osr), check_generated(rule, osr))
end

function obj.fix(rule)
  local osr = sys.os_release()
  return merge(fix_vars(rule, osr), fix_generated(rule, osr))
end

-- Tests.

local DEBIAN = { ["/etc/os-release"] = "ID=debian\nVERSION_ID=\"12\"\n", ["/etc/default"] = { type = "dir" } }
local UBUNTU = { ["/etc/os-release"] = "ID=ubuntu\nID_LIKE=debian\n", ["/etc/default"] = { type = "dir" } }
local RHEL = { ["/etc/os-release"] = "ID=\"rhel\"\nID_LIKE=\"fedora\"\n", ["/etc"] = { type = "dir" } }
local ALPINE = { ["/etc/os-release"] = "ID=alpine\n", ["/etc/profile.d"] = { type = "dir" } }

local function host(base, extra)
  local t = {}
  for k, v in pairs(base) do t[k] = v end
  for k, v in pairs(extra or {}) do t[k] = v end
  return t
end

local LOCALE_A = "C\nC.utf8\nPOSIX\nen_US.utf8\n"
local GEN = "# This file lists locales that you wish to have built.\n\n# en_GB.UTF-8 UTF-8\n# en_US ISO-8859-1\nen_US.UTF-8 UTF-8\n# fr_FR.UTF-8 UTF-8\n"
local SUPP = "en_GB.UTF-8 UTF-8\nen_US.UTF-8 UTF-8\nde_DE@euro ISO-8859-15\nfr_FR.UTF-8 UTF-8\n"

obj.tests = {
  -- lang and lc
  {
    name = "Debian: LANG on target",
    files = host(DEBIAN, { [DEFAULT_LOCALE] = "LANG=en_US.UTF-8\n" }),
    exec = { ["locale -a"] = { stdout = LOCALE_A } },
    rule = { lang = "en_US.UTF-8" }, want = OK, want_out = "LANG=en_US.UTF-8 in /etc/default/locale, on target",
  },
  {
    name = "Debian: LANG in its normal form",
    files = host(DEBIAN, { [DEFAULT_LOCALE] = "LANG=\"en_US.utf8\"\n" }),
    exec = { ["locale -a"] = { stdout = LOCALE_A } },
    rule = { lang = "en_US.UTF-8" }, want = OK,
  },
  {
    name = "Debian: LANG off target",
    files = host(DEBIAN, { [DEFAULT_LOCALE] = "LANG=C.UTF-8\n" }),
    exec = { ["locale -a"] = { stdout = LOCALE_A } },
    rule = { lang = "en_US.UTF-8" }, want = NOK, want_out = "LANG=C.UTF-8 in /etc/default/locale, target: en_US.UTF-8",
  },
  {
    name = "Debian: no /etc/default/locale",
    files = DEBIAN,
    exec = { ["locale -a"] = { stdout = LOCALE_A } },
    rule = { lang = "en_US.UTF-8" }, want = NOK, want_out = "LANG=<unset>",
  },
  {
    name = "LANG not generated: a warning",
    files = host(DEBIAN, { [DEFAULT_LOCALE] = "LANG=fr_FR.UTF-8\n" }),
    exec = { ["locale -a"] = { stdout = LOCALE_A } },
    rule = { lang = "fr_FR.UTF-8" }, want = OK, want_out = "warning: the locale fr_FR.UTF-8 of LANG is not generated",
  },
  {
    name = "RHEL: /etc/locale.conf",
    files = host(RHEL, { [LOCALE_CONF] = "LANG=\"en_US.UTF-8\"\nLC_TIME=en_GB.UTF-8\n" }),
    exec = { ["locale -a"] = { stdout = LOCALE_A } },
    rule = { lang = "en_US.UTF-8", lc = { LC_TIME = "en_GB.UTF-8" } }, want = OK,
    want_out = "LC_TIME=en_GB.UTF-8 in /etc/locale.conf, on target",
  },
  {
    name = "lc as a list",
    files = host(RHEL, { [LOCALE_CONF] = "LANG=en_US.UTF-8\n" }),
    rule = { lc = { "LC_TIME=en_GB.UTF-8", "LANGUAGE=en_GB:en" } }, want = NOK,
    want_out = { "LANGUAGE=<unset> in /etc/locale.conf, target: en_GB:en", "LC_TIME=<unset>" },
  },
  {
    name = "an unknown system with /etc/default/locale only",
    files = { [DEFAULT_LOCALE] = "LANG=en_US.UTF-8\n" },
    rule = { lc = { LC_TIME = "en_US.UTF-8" } }, want = NOK, want_out = "in /etc/default/locale, target",
  },
  {
    name = "Alpine: lang not applicable",
    files = ALPINE,
    rule = { lang = "en_US.UTF-8" }, want = NA, want_out = "lang and lc not applicable",
  },
  {
    name = "Alpine: lang in configfile",
    files = host(ALPINE, { ["/etc/profile.d/zz-locale.sh"] = "export LANG=en_US.UTF-8\n" }),
    rule = { lang = "en_US.UTF-8", configfile = "/etc/profile.d/zz-locale.sh" }, want = OK,
  },
  -- generated
  {
    name = "Debian: generated and enabled",
    files = host(DEBIAN, { [LOCALE_GEN] = GEN }),
    exec = { ["locale -a"] = { stdout = LOCALE_A } },
    rule = { generated = { "en_US.UTF-8", "C.UTF-8", "POSIX" } }, want = OK,
    want_out = "locale en_US.UTF-8 generated, on target",
  },
  {
    name = "Debian: not generated, not enabled",
    files = host(DEBIAN, { [LOCALE_GEN] = GEN }),
    exec = { ["locale -a"] = { stdout = LOCALE_A } },
    rule = { generated = "fr_FR.UTF-8" }, want = NOK,
    want_out = { "locale fr_FR.UTF-8 not generated", "locale fr_FR.UTF-8 not enabled in /etc/locale.gen" },
  },
  {
    name = "Debian: generated, not enabled",
    files = host(DEBIAN, { [LOCALE_GEN] = "# en_US.UTF-8 UTF-8\n" }),
    exec = { ["locale -a"] = { stdout = LOCALE_A } },
    rule = { generated = { "en_US.utf8" } }, want = NOK, want_out = "not enabled in /etc/locale.gen",
  },
  {
    name = "a locale without codeset",
    files = host(DEBIAN, { [LOCALE_GEN] = "en_US ISO-8859-1\n" }),
    exec = { ["locale -a"] = { stdout = "C\nPOSIX\nen_US\nen_US.iso88591\n" } },
    rule = { generated = { "en_US", "en_US.ISO-8859-1" } }, want = OK,
  },
  {
    name = "RHEL: locale -a only",
    files = RHEL,
    exec = { ["locale -a"] = { stdout = LOCALE_A } },
    rule = { generated = { "en_US.UTF-8" } }, want = OK,
  },
  {
    name = "no locale command",
    files = RHEL,
    rule = { generated = { "en_US.UTF-8" } }, want = NOK, want_out = "generated: no locale command",
  },
  {
    name = "locale -a fails",
    files = RHEL,
    exec = { ["locale -a"] = { rc = 1, stderr = "locale: boom\n" } },
    rule = { generated = { "en_US.UTF-8" } }, want = NOK, want_out = "locale -a: locale: boom",
  },
  {
    name = "Alpine: generated not applicable",
    files = ALPINE,
    rule = { generated = { "en_US.UTF-8" } }, want = NA, want_out = "the musl C library generates no locale",
  },
  {
    name = "musl detected by its loader",
    files = { ["/lib/ld-musl-x86_64.so.1"] = "" },
    rule = { generated = { "en_US.UTF-8" } }, want = NA,
  },
  {
    name = "a part on target, a part not applicable",
    files = host(ALPINE, { ["/etc/locale.conf"] = "LANG=C.UTF-8\n" }),
    rule = { lang = "C.UTF-8", generated = { "en_US.UTF-8" }, configfile = "/etc/locale.conf" }, want = OK,
  },
  -- invalid rules
  { name = "no argument", rule = {}, want = NOK, want_out = "lang, lc or generated is mandatory" },
  { name = "an unknown argument", rule = { lang = "C", language = "en" }, want = NOK, want_out = "unknown argument language" },
  { name = "lc_all is not supported", rule = { lc_all = "C" }, want = NOK, want_out = "lc_all is not supported" },
  { name = "LC_ALL in lc", rule = { lc = { LC_ALL = "C" } }, want = NOK, want_out = "lc: LC_ALL is not supported" },
  { name = "LANG in lc", rule = { lc = { "LANG=C" } }, want = NOK, want_out = "set LANG with lang" },
  { name = "an unknown variable in lc", rule = { lc = { LC_FOO = "C" } }, want = NOK, want_out = "lc: unknown variable LC_FOO" },
  { name = "an invalid item of lc", rule = { lc = { "LC_TIME" } }, want = NOK, want_out = "lc: invalid item LC_TIME" },
  { name = "a variable twice in lc", rule = { lc = { "LC_TIME=C", "LC_TIME=POSIX" } }, want = NOK, want_out = "LC_TIME is given twice" },
  { name = "an invalid lang", rule = { lang = "en US" }, want = NOK, want_out = "invalid locale en US of lang" },
  { name = "an option as lang", rule = { lang = "-a" }, want = NOK, want_out = "invalid locale -a of lang" },
  { name = "an invalid generated locale", rule = { generated = { "en_US.UTF-8", "x;y" } }, want = NOK, want_out = "generated: invalid locale x;y" },
  { name = "generated as a dict", rule = { generated = { en = "x" } }, want = NOK, want_out = "generated must be a list" },
  { name = "a relative configfile", rule = { lang = "C", configfile = "locale.conf" }, want = NOK, want_out = "configfile must be an absolute path" },
  { name = "configfile without variables", rule = { generated = "C.UTF-8", configfile = "/etc/locale.conf" }, want = NOK, want_out = "configfile without lang nor lc" },
  {
    name = "conflicting rules",
    rules = { { lang = "en_US.UTF-8" }, { lang = "fr_FR.UTF-8" } }, want = NOK,
    want_out = "conflicting rules: LANG en_US.UTF-8 and fr_FR.UTF-8",
  },
  {
    name = "conflicting lc rules",
    rules = { { lc = { LC_TIME = "en_GB.UTF-8" } }, { lc = { "LC_TIME=C.UTF-8" } } }, want = NOK,
    want_out = "conflicting rules: LC_TIME",
  },
  {
    name = "rules agreeing in the normal form",
    files = host(RHEL, { [LOCALE_CONF] = "LANG=en_US.UTF-8\n" }),
    exec = { ["locale -a"] = { stdout = LOCALE_A } },
    rules = { { lang = "en_US.UTF-8" }, { lang = "en_US.utf8", generated = { "en_US.UTF-8" } } }, want = OK,
  },
  -- fix of the variables
  {
    name = "fix: Debian, edits /etc/default/locale",
    action = "fix",
    files = host(DEBIAN, { [DEFAULT_LOCALE] = "#  File generated by update-locale\nLANG=C.UTF-8\nLC_PAPER=\"en_GB.UTF-8\"\n" }),
    exec = { ["locale -a"] = { stdout = LOCALE_A } },
    rule = { lang = "en_US.UTF-8", lc = { LC_TIME = "en_GB.UTF-8" } }, want = OK,
    want_files = { [DEFAULT_LOCALE] = "#  File generated by update-locale\nLANG=en_US.UTF-8\nLC_PAPER=\"en_GB.UTF-8\"\nLC_TIME=en_GB.UTF-8\n" },
    want_not_ran = "localectl",
  },
  {
    name = "fix: creates the file",
    action = "fix",
    files = RHEL,
    rule = { lang = "en_US.UTF-8" }, want = OK,
    want_files = { [LOCALE_CONF] = "LANG=en_US.UTF-8\n" },
  },
  {
    name = "fix: a duplicate line removed",
    action = "fix",
    files = host(RHEL, { [LOCALE_CONF] = "LANG=C\nLANG=POSIX\n" }),
    rule = { lang = "en_US.UTF-8" }, want = OK,
    want_files = { [LOCALE_CONF] = "LANG=en_US.UTF-8\n" },
  },
  {
    name = "fix: backs the file up in a session",
    action = "fix",
    env = { OSVC_SESSION_UUID = "s1", OSVC_PATH_VAR = "/var/lib/opensvc" },
    files = host(RHEL, { [LOCALE_CONF] = "LANG=C\n" }),
    rule = { lang = "en_US.UTF-8" }, want = OK,
    want_files = { ["/var/lib/opensvc/compliance_backup/s1/etc/locale.conf"] = "LANG=C\n" },
  },
  {
    name = "fix: a shell configfile, its exports kept",
    action = "fix",
    files = host(ALPINE, { ["/etc/profile.d/zz-locale.sh"] = "export LANG=C.UTF-8\n" }),
    rule = { lang = "en_US.UTF-8", lc = { LC_COLLATE = "C" }, configfile = "/etc/profile.d/zz-locale.sh" }, want = OK,
    want_files = { ["/etc/profile.d/zz-locale.sh"] = "export LANG=en_US.UTF-8\nexport LC_COLLATE=C\n" },
  },
  {
    name = "fix: Alpine without configfile changes nothing",
    action = "fix",
    files = ALPINE,
    rule = { lang = "en_US.UTF-8" }, want = NA,
    want_files = { [LOCALE_CONF] = false },
  },
  {
    name = "fix on target changes nothing",
    action = "fix",
    files = host(RHEL, { [LOCALE_CONF] = "LANG=\"en_US.utf8\"\n", ["/run/systemd/system"] = { type = "dir" } }),
    exec = { ["locale -a"] = { stdout = LOCALE_A } },
    paths = { localectl = "/usr/bin/localectl" },
    rule = { lang = "en_US.UTF-8", generated = "en_US.UTF-8" }, want = OK,
    want_files = { [LOCALE_CONF] = "LANG=\"en_US.utf8\"\n" }, want_not_ran = { "localectl", "localedef", "locale-gen" },
  },
  {
    name = "fix with systemd: localectl keeps the other variables",
    action = "fix",
    files = host(RHEL, { [LOCALE_CONF] = "LANG=C.UTF-8\nLC_PAPER=en_GB.UTF-8\nFOO=bar\n", ["/run/systemd/system"] = { type = "dir" } }),
    exec = { ["localectl set-locale LANG=en_US.UTF-8 LC_PAPER=en_GB.UTF-8 LC_TIME=en_GB.UTF-8"] = {
      files = { [LOCALE_CONF] = "LANG=en_US.UTF-8\nLC_PAPER=en_GB.UTF-8\nLC_TIME=en_GB.UTF-8\n" } } },
    rule = { lang = "en_US.UTF-8", lc = { "LC_TIME=en_GB.UTF-8" } }, want = OK,
    want_ran = { "localectl set-locale LANG=en_US.UTF-8 LC_PAPER=en_GB.UTF-8 LC_TIME=en_GB.UTF-8" },
  },
  {
    name = "fix with systemd: localectl fails",
    action = "fix",
    files = host(RHEL, { [LOCALE_CONF] = "LANG=C.UTF-8\n", ["/run/systemd/system"] = { type = "dir" } }),
    exec = { ["localectl set-locale LANG=en_US.UTF-8"] = { rc = 1, stderr = "Failed to issue method call: Access denied\n" } },
    rule = { lang = "en_US.UTF-8" }, want = NOK, want_out = "localectl set-locale: Failed",
  },
  {
    name = "fix with systemd: the file not changed by localectl",
    action = "fix",
    files = host(DEBIAN, { [DEFAULT_LOCALE] = "LANG=C.UTF-8\n", ["/run/systemd/system"] = { type = "dir" } }),
    exec = { ["localectl set-locale LANG=en_US.UTF-8"] = {}, ["locale -a"] = { stdout = LOCALE_A } },
    rule = { lang = "en_US.UTF-8" }, want = NOK, want_out = "LANG=C.UTF-8 in /etc/default/locale after the fix",
  },
  {
    name = "fix with systemd and configfile: the file",
    action = "fix",
    files = host(RHEL, { ["/etc/locale.alt"] = "LANG=C.UTF-8\n", ["/run/systemd/system"] = { type = "dir" } }),
    paths = { localectl = "/usr/bin/localectl" },
    rule = { lang = "en_US.UTF-8", configfile = "/etc/locale.alt" }, want = OK,
    want_files = { ["/etc/locale.alt"] = "LANG=en_US.UTF-8\n" }, want_not_ran = "localectl",
  },
  -- fix of the locales generated
  {
    name = "fix: Debian, uncomments and runs locale-gen",
    action = "fix",
    files = host(DEBIAN, { [LOCALE_GEN] = GEN }),
    exec = {
      ["locale -a"] = { { stdout = LOCALE_A }, { stdout = LOCALE_A .. "en_GB.utf8\nfr_FR.utf8\n" } },
      ["locale-gen"] = {},
    },
    rule = { generated = { "en_GB.UTF-8", "fr_FR.utf8", "en_US.UTF-8" } }, want = OK,
    want_files = { [LOCALE_GEN] = "# This file lists locales that you wish to have built.\n\nen_GB.UTF-8 UTF-8\n# en_US ISO-8859-1\nen_US.UTF-8 UTF-8\nfr_FR.UTF-8 UTF-8\n" },
    want_ran = { "locale -a", "locale-gen", "locale -a" },
  },
  {
    name = "fix: Debian, a locale added from SUPPORTED",
    action = "fix",
    files = host(DEBIAN, { [LOCALE_GEN] = "en_US.UTF-8 UTF-8\n", [SUPPORTED] = SUPP }),
    exec = {
      ["locale -a"] = { { stdout = LOCALE_A }, { stdout = LOCALE_A .. "de_DE@euro\n" } },
      ["locale-gen"] = {},
    },
    rule = { generated = { "de_DE@euro" } }, want = OK,
    want_files = { [LOCALE_GEN] = "en_US.UTF-8 UTF-8\nde_DE@euro ISO-8859-15\n" },
  },
  {
    name = "fix: Debian, a locale added from its sources",
    action = "fix",
    files = host(DEBIAN, { [LOCALE_GEN] = "en_US.UTF-8 UTF-8\n", [SUPPORTED] = SUPP, [I18N_LOCALES .. "/nl_NL"] = "" }),
    exec = {
      ["locale -a"] = { { stdout = LOCALE_A }, { stdout = LOCALE_A .. "nl_NL.utf8\n" } },
      ["locale-gen"] = {},
    },
    rule = { generated = { "nl_NL.UTF-8" } }, want = OK,
    want_files = { [LOCALE_GEN] = "en_US.UTF-8 UTF-8\nnl_NL.UTF-8 UTF-8\n" },
  },
  {
    name = "fix: Debian, an unknown locale",
    action = "fix",
    files = host(DEBIAN, { [LOCALE_GEN] = "en_US.UTF-8 UTF-8\n", [SUPPORTED] = SUPP }),
    exec = { ["locale -a"] = { stdout = LOCALE_A } },
    rule = { generated = { "xx_YY.UTF-8" } }, want = NOK, want_out = "unknown locale xx_YY.UTF-8",
    want_files = { [LOCALE_GEN] = "en_US.UTF-8 UTF-8\n" }, want_not_ran = "locale-gen",
  },
  {
    name = "fix: Debian, enabled but not generated",
    action = "fix",
    files = host(DEBIAN, { [LOCALE_GEN] = GEN }),
    exec = {
      ["locale -a"] = { { stdout = "C\nPOSIX\n" }, { stdout = LOCALE_A } },
      ["locale-gen"] = {},
    },
    rule = { generated = { "en_US.UTF-8" } }, want = OK,
    want_files = { [LOCALE_GEN] = GEN }, want_ran = { "locale-gen" },
  },
  {
    name = "fix: Debian, locale-gen fails",
    action = "fix",
    files = host(DEBIAN, { [LOCALE_GEN] = GEN }),
    exec = { ["locale -a"] = { stdout = LOCALE_A }, ["locale-gen"] = { rc = 1, stderr = "locale-gen: boom\n" } },
    rule = { generated = { "fr_FR.UTF-8" } }, want = NOK, want_out = "locale-gen: locale-gen: boom",
  },
  {
    name = "fix: Debian, no locale-gen",
    action = "fix",
    files = host(DEBIAN, { [LOCALE_GEN] = GEN }),
    exec = { ["locale -a"] = { stdout = LOCALE_A } },
    rule = { generated = { "fr_FR.UTF-8" } }, want = NOK, want_out = "no locale-gen command",
  },
  {
    name = "fix: Debian, still not generated after locale-gen",
    action = "fix",
    files = host(DEBIAN, { [LOCALE_GEN] = GEN }),
    exec = { ["locale -a"] = { stdout = LOCALE_A }, ["locale-gen"] = {} },
    rule = { generated = { "fr_FR.UTF-8" } }, want = NOK, want_out = "locale fr_FR.UTF-8 not generated after the fix",
  },
  {
    name = "fix: Ubuntu without /etc/locale.gen, locale-gen <locale>",
    action = "fix",
    files = UBUNTU,
    exec = {
      ["locale -a"] = { { stdout = LOCALE_A }, { stdout = LOCALE_A .. "fr_FR.utf8\n" } },
      ["locale-gen fr_FR.UTF-8"] = {},
    },
    rule = { generated = { "fr_FR.UTF-8", "en_US.UTF-8" } }, want = OK,
    want_ran = { "locale-gen fr_FR.UTF-8" }, want_not_ran = { "locale-gen en_US.UTF-8" },
  },
  {
    name = "fix: RHEL, localedef",
    action = "fix",
    files = RHEL,
    exec = {
      ["locale -a"] = { { stdout = LOCALE_A }, { stdout = LOCALE_A .. "fr_FR.utf8\n" } },
      ["localedef -i fr_FR -f UTF-8 fr_FR.UTF-8"] = {},
    },
    rule = { generated = { "fr_FR.UTF-8" } }, want = OK,
    want_ran = { "localedef -i fr_FR -f UTF-8 fr_FR.UTF-8" },
  },
  {
    name = "fix: RHEL, localedef of a modifier, the codeset of SUPPORTED",
    action = "fix",
    files = host(RHEL, { [SUPPORTED] = SUPP }),
    exec = {
      ["locale -a"] = { { stdout = LOCALE_A }, { stdout = LOCALE_A .. "de_DE@euro\n" } },
      ["localedef -i de_DE@euro -f ISO-8859-15 de_DE@euro"] = {},
    },
    rule = { generated = { "de_DE@euro" } }, want = OK,
    want_ran = { "localedef -i de_DE@euro -f ISO-8859-15 de_DE@euro" },
  },
  {
    name = "fix: RHEL, localedef without codeset",
    action = "fix",
    files = RHEL,
    exec = { ["locale -a"] = { stdout = LOCALE_A } },
    paths = { localedef = "/usr/bin/localedef" },
    rule = { generated = { "fr_FR" } }, want = NOK, want_out = "give its codeset, as fr_FR.UTF-8",
  },
  {
    name = "fix: RHEL, localedef fails",
    action = "fix",
    files = RHEL,
    exec = {
      ["locale -a"] = { stdout = LOCALE_A },
      ["localedef -i fr_FR -f UTF-8 fr_FR.UTF-8"] = { rc = 4, stderr = "localedef: cannot open locale definition file `fr_FR'\n" },
    },
    rule = { generated = { "fr_FR.UTF-8" } }, want = NOK, want_out = "cannot open locale definition file",
  },
  {
    name = "fix: no locale-gen nor localedef",
    action = "fix",
    files = RHEL,
    exec = { ["locale -a"] = { stdout = LOCALE_A } },
    rule = { generated = { "fr_FR.UTF-8" } }, want = NOK, want_out = "no locale-gen nor localedef",
  },
  {
    name = "fix: Alpine, generated not applicable",
    action = "fix",
    files = ALPINE,
    rule = { generated = { "fr_FR.UTF-8" } }, want = NA, want_not_ran = { "locale", "locale-gen", "localedef" },
  },
  {
    name = "a check runs no change",
    files = host(DEBIAN, { [LOCALE_GEN] = GEN, [DEFAULT_LOCALE] = "LANG=C\n", ["/run/systemd/system"] = { type = "dir" } }),
    exec = { ["locale -a"] = { stdout = LOCALE_A } },
    paths = { ["locale-gen"] = "/usr/sbin/locale-gen", localectl = "/usr/bin/localectl" },
    rule = { lang = "fr_FR.UTF-8", generated = { "fr_FR.UTF-8" } }, want = NOK,
    want_files = { [LOCALE_GEN] = GEN }, want_not_ran = { "locale-gen", "localectl" },
  },
}

return obj
