-- ini: an option of a section of an INI file, as sssd.conf, a yum
-- repository, php.ini or a systemd drop-in: set, repeated with several
-- values, or removed; or a whole section, added or removed.
local text = require("text")
local args = require("args")
local backup = require("backup")
local fileutil = require("fileutil")

-- FAKE names the section holding the options before the first section, a
-- name no file uses.
local FAKE = "ad01e11446efb704fcdbdb21f2c43757423d91c5"

local KNOWN = {
  path = true, section = true, option = true, value = true, values = true, state = true,
  exclusive = true, no_extra_spaces = true, allow_no_value = true, create = true, backup = true,
  ignore_spaces = true, modify_inactive_option = true, mode = true, owner = true, group = true,
  follow = true,
}

local UNSUPPORTED = {
  section_has_values = "the first section of the name is the one set",
  attributes = "the file attributes are not set",
  seuser = "the SELinux context is not set",
  serole = "the SELinux context is not set",
  setype = "the SELinux context is not set",
  selevel = "the SELinux context is not set",
  unsafe_writes = "the file is always replaced atomically",
}

local BOOLS = { "exclusive", "no_extra_spaces", "allow_no_value", "create", "backup", "ignore_spaces",
  "modify_inactive_option", "follow" }

local DEFAULTS = { exclusive = true, create = true, modify_inactive_option = true }

local obj = {
  class = "ini",
  prefix = "OSVC_COMP_INI_",
  description = [[
* Verify an option of a section of an INI file, or a section
* An option with a value (value), or repeated with several values (values); with exclusive (the default), the other lines of the option go
* The options before the first section without section
* A missing section is added at the end of the file, a missing option at the end of its section, after its last line that is neither blank nor a comment
* With modify_inactive_option (the default), a commented line of the option (# or ;) is set and uncommented in place
* The lines are written option = value, or option=value with no_extra_spaces, as the systemd files need; ignore_spaces keeps a line whose value is on target
* The names of the sections and options are case sensitive; the comments and the other lines are kept
* State absent removes the lines of the option, or with exclusive false the lines of its values; or the whole section, with section alone
* A missing file is created (create, the default), its parent directory too, with mode, owner and group; mode, owner and group are verified on an existing file too
* A symbolic link is followed with follow only: without it, a fix refuses to replace the link by a file
]],
  example = { path = "/etc/systemd/journald.conf", section = "Journal", option = "Storage", value = "persistent", no_extra_spaces = true },
  form = {
    desc = "A rule setting an option of a section of an INI file, or a section. Set value for an option set once, values for an option repeated.",
    inputs = {
      { id = "path", label = "Path", type = "string", mandatory = true,
        help = "The path of the INI file." },
      { id = "section", label = "Section", type = "string",
        help = "The name of the section, without the brackets. Empty for the options before the first section." },
      { id = "option", label = "Option", type = "string",
        help = "The name of the option. Empty to add or remove the section alone." },
      { id = "value", label = "Value", type = "string or integer",
        help = "The value of the option." },
      { id = "values", label = "Values", type = "list of string",
        help = "The values of an option repeated, one line each, instead of value." },
      { id = "state", label = "State", type = "string", mandatory = true, default = "present",
        candidates = { "present", "absent" },
        help = "present sets the option (or the section), absent removes it." },
      { id = "exclusive", label = "Exclusive", type = "boolean", default = true,
        help = "present: remove the lines of the option of other values. absent: remove all the lines of the option, whatever their value; false removes the lines of the values only." },
      { id = "no_extra_spaces", label = "No extra spaces", type = "boolean", default = false,
        help = "Write option=value instead of option = value, as the systemd files." },
      { id = "ignore_spaces", label = "Ignore spaces", type = "boolean", default = false,
        help = "Keep an active line whose value is on target, whatever its spacing." },
      { id = "allow_no_value", label = "Allow no value", type = "boolean", default = false,
        help = "An option without value, the line holding its name alone." },
      { id = "modify_inactive_option", label = "Modify inactive option", type = "boolean", default = true,
        help = "Set a commented line of the option in place, uncommented, instead of adding a line." },
      { id = "create", label = "Create", type = "boolean", default = true,
        help = "Create the file when missing." },
      { id = "backup", label = "Backup", type = "boolean", default = false,
        help = "Keep a copy of the file before a fix changes it, in the backup directory of the agent session." },
      { id = "follow", label = "Follow", type = "boolean", default = false,
        help = "Change the target of a path that is a symbolic link." },
      { id = "mode", label = "Mode", type = "string or integer",
        help = "The mode of the file, in octal form, as 0600." },
      { id = "owner", label = "Owner", type = "string or integer",
        help = "The owner of the file, a user name or a uid." },
      { id = "group", label = "Group", type = "string or integer",
        help = "The group of the file, a group name or a gid." },
    },
  },
}

-- opt returns the boolean of an argument, its default when unset.
local function opt(rule, k)
  local v = args.bool(rule[k])
  if v == nil then return DEFAULTS[k] == true end
  return v
end

local function valid_value(v)
  if type(v) == "number" then return v == v and v ~= math.huge and v ~= -math.huge end
  return type(v) == "string" and not v:find("[\n\r]")
end

local function str(v)
  if type(v) == "number" and v % 1 == 0 then return string.format("%d", v) end
  return tostring(v)
end

-- wanted returns the values of the rule, as strings, duplicates dropped.
local function wanted(rule)
  local l, seen = {}, {}
  local src = rule.values
  if rule.value ~= nil then src = { rule.value } end
  for _, v in ipairs(src or {}) do
    local s = str(v)
    if not seen[s] then
      seen[s] = true
      l[#l + 1] = s
    end
  end
  return l
end

local function valid_owner(v)
  if type(v) == "number" then return v >= 0 and v % 1 == 0 end
  return type(v) == "string" and v ~= "" and not v:find("[%s:]")
end

function obj.validate(rule)
  if type(rule) ~= "table" then return "a rule is a dict" end
  local err = args.check_keys(rule, KNOWN, UNSUPPORTED)
  if err then return err end
  err = args.check_bools(rule, BOOLS)
  if err then return err end
  if type(rule.path) ~= "string" or rule.path:sub(1, 1) ~= "/" or rule.path:find("%c") then
    return "path must be an absolute path"
  end
  if rule.path:sub(-1) == "/" then return "path must be a file, not a directory" end
  local state = rule.state or "present"
  if state ~= "present" and state ~= "absent" then return "state must be present or absent" end
  local s = rule.section
  if s ~= nil and s ~= "" then
    if type(s) ~= "string" or s:find("[%c%]]") or s ~= text.trim(s) then
      return "invalid section " .. tostring(s) .. ": no ], no control character, no leading nor trailing space"
    end
  end
  local o = rule.option
  if o ~= nil and o ~= "" then
    if type(o) ~= "string" or o:find("[%c=]") or o ~= text.trim(o) or o:find("^[%[#;]") then
      return "invalid option " .. tostring(o) .. ": no =, no control character, not starting with [, # or ;, no leading nor trailing space"
    end
  end
  if rule.value ~= nil and rule.values ~= nil then return "value and values are mutually exclusive" end
  if rule.value ~= nil and not valid_value(rule.value) then return "value must be a string or a number, on one line" end
  if rule.values ~= nil then
    if type(rule.values) ~= "table" then return "values must be a list" end
    for k, v in pairs(rule.values) do
      if type(k) ~= "number" or not valid_value(v) then return "values must be a list of strings or numbers, on one line" end
    end
  end
  local has_option = o ~= nil and o ~= ""
  local has_section = s ~= nil and s ~= ""
  if not has_option and not has_section then return "option is mandatory without section" end
  if not has_option and (rule.value ~= nil or rule.values ~= nil) then return "a value needs an option" end
  if has_option and state == "present" and not opt(rule, "allow_no_value") and #wanted(rule) == 0 then
    return "value or values is mandatory with state present, unless allow_no_value"
  end
  if has_option and state == "absent" and not opt(rule, "exclusive") and #wanted(rule) == 0 then
    return "state absent with exclusive false removes the lines of value or values, which are mandatory"
  end
  if rule.mode ~= nil then
    if fs.mode(rule.mode) == nil then return "invalid mode " .. tostring(rule.mode) .. ": octal digits, as 0644" end
  end
  if rule.owner ~= nil and not valid_owner(rule.owner) then return "invalid owner " .. tostring(rule.owner) end
  if rule.group ~= nil and not valid_owner(rule.group) then return "invalid group " .. tostring(rule.group) end
end

-- match returns the comment character ("" for an active line) and the
-- value of a line of the option, "" for the option alone, nil for a line
-- of another option. A commented line matches with inactive only.
local function match(option, line, inactive)
  local c, rest = line:match("^([#;]?)(.*)$")
  if c ~= "" and not inactive then return nil end
  rest = rest:gsub("^[ \t]*", "")
  if rest:sub(1, #option) ~= option then return nil end
  rest = rest:sub(#option + 1):gsub("^[ \t]*", "")
  if rest == "" then return c, "" end
  if rest:sub(1, 1) ~= "=" then return nil end
  return c, (rest:sub(2):gsub("^[ \t]*", ""))
end

-- is_header returns whether the line opens the section.
local function is_header(line, section)
  local lead = line:match("^%[%s*")
  if lead == nil then return false end
  if line:sub(#lead + 1, #lead + #section) ~= section then return false end
  return line:sub(#lead + #section + 1):match("^%s*%]") ~= nil
end

-- is_void returns whether the line is blank or a comment.
local function is_void(line)
  return line:match("^[ \t]*$") ~= nil or line:match("^[ \t]*[#;]") ~= nil
end

local function where(rule)
  if rule.section == nil or rule.section == "" then return rule.path end
  return string.format("%s [%s]", rule.path, rule.section)
end

-- remove_section returns the lines without the sections of the name, all
-- of them, from their header to the next one.
local function remove_section(lines, section, log_change)
  local out, inside = {}, false
  for _, line in ipairs(lines) do
    if line:sub(1, 1) == "[" then
      inside = is_header(line, section)
      if inside then log_change("section [%s] removed", section) end
    end
    if not inside then out[#out + 1] = line end
  end
  return out
end

-- edit returns the lines of the file as the rule wants them, and the
-- changes made, the lines of a file not existing being {}.
local function edit(rule, lines)
  local changes = {}
  local function log_change(fmt, ...) changes[#changes + 1] = string.format(fmt, ...) end
  local state = rule.state or "present"
  local option = rule.option
  if option == "" then option = nil end
  local section = rule.section
  if section == "" then section = nil end

  if state == "absent" and option == nil then
    return remove_section(lines, section, log_change), changes
  end

  local values = wanted(rule)
  local exclusive = opt(rule, "exclusive")
  local allow_no_value = opt(rule, "allow_no_value")
  local ignore_spaces = opt(rule, "ignore_spaces")
  local inactive = opt(rule, "modify_inactive_option")
  local sep = opt(rule, "no_extra_spaces") and "=" or " = "
  local function assign(v) return option .. sep .. v end

  -- the lines between a fake header and a fake end, the options before
  -- the first section being the ones of the fake section
  local all = { "[" .. FAKE .. "]" }
  for _, l in ipairs(lines) do all[#all + 1] = l end
  all[#all + 1] = "["
  local name = section or FAKE
  local within, first, stop = false, 0, 0
  for i, line in ipairs(all) do
    if within and line:sub(1, 1) == "[" then
      stop = i
      break
    end
    if is_header(line, name) then
      within, first = true, i
    end
  end
  local before, sec, after = {}, {}, {}
  if within then
    for i = 1, first - 1 do before[#before + 1] = all[i] end
    for i = first, stop - 1 do sec[#sec + 1] = all[i] end
    for i = stop, #all do after[#after + 1] = all[i] end
  else
    after = all
  end

  if state == "present" and option ~= nil then
    local done = {}
    for i = 1, #sec do done[i] = false end
    local novalue_present = false
    -- set replaces the line i, unless on target, and marks it done
    local function set(i, line)
      local differs
      if ignore_spaces then
        local oc, ov = match(option, sec[i], true)
        if oc == "" then
          local _, nv = match(option, line, true)
          differs = ov ~= nv
        end
      end
      if differs == nil then differs = sec[i] ~= line end
      if differs then
        log_change("%s: line '%s' replaced by '%s'", where(rule), sec[i], line)
        sec[i] = line
      end
      done[i] = true
    end
    local function take(v)
      for j, x in ipairs(values) do
        if x == v then
          table.remove(values, j)
          return
        end
      end
    end
    -- the lines of a value wanted first
    for i = 1, #sec do
      local c, v = match(option, sec[i], inactive)
      if c ~= nil then
        if #values > 0 and text.contains(values, v) then
          if v == "" and allow_no_value then
            set(i, option)
            novalue_present = true
          else
            set(i, assign(v))
          end
          take(v)
        elseif #values == 0 and allow_no_value then
          set(i, option)
          novalue_present = true
          break
        end
      end
    end
    if exclusive and not allow_no_value then
      -- the values left on the other lines of the option, then the lines
      -- left removed
      if #values > 0 then
        for i = 1, #sec do
          if not done[i] and match(option, sec[i], inactive) then
            set(i, assign(table.remove(values, 1)))
            if #values == 0 then break end
          end
        end
      end
      for i = #sec, 2, -1 do
        if not done[i] and match(option, sec[i], inactive) then
          log_change("%s: line '%s' removed", where(rule), sec[i])
          table.remove(sec, i)
          table.remove(done, i)
        end
      end
    end
    -- the values left added after the last line of the section neither
    -- blank nor a comment
    for i = #sec, 1, -1 do
      if not is_void(sec[i]) then
        local add = {}
        if #values > 0 then
          for _, v in ipairs(values) do add[#add + 1] = assign(v) end
        elseif allow_no_value and not novalue_present then
          add[1] = option
        end
        for k, line in ipairs(add) do
          table.insert(sec, i + k, line)
          log_change("%s: line '%s' added", where(rule), line)
        end
        break
      end
    end
  elseif state == "absent" then
    local out = {}
    for _, line in ipairs(sec) do
      local c, v = match(option, line, false)
      if c ~= nil and (exclusive or text.contains(values, v)) then
        log_change("%s: line '%s' removed", where(rule), line)
      else
        out[#out + 1] = line
      end
    end
    sec = out
  end

  local result = {}
  for _, part in ipairs({ before, sec, after }) do
    for _, l in ipairs(part) do result[#result + 1] = l end
  end
  table.remove(result, 1)
  table.remove(result)

  if not within and state == "present" then
    result[#result + 1] = "[" .. section .. "]"
    log_change("%s: section [%s] added", rule.path, section)
    if option ~= nil then
      local add = {}
      if #values > 0 then
        for _, v in ipairs(values) do add[#add + 1] = assign(v) end
      elseif allow_no_value then
        add[1] = option
      end
      for _, line in ipairs(add) do
        result[#result + 1] = line
        log_change("%s: line '%s' added", where(rule), line)
      end
    end
  end
  return result, changes
end

local function same(a, b)
  if #a ~= #b then return false end
  for i = 1, #a do
    if a[i] ~= b[i] then return false end
  end
  return true
end

-- real returns the path the rule changes: the target of a symbolic link
-- with follow, or the path, and whether it is a link not followed.
local function real(rule)
  local p = rule.path
  local st = fs.lstat(p)
  if st == nil or st.type ~= "link" then return p, false end
  if not opt(rule, "follow") then return p, true end
  for _ = 1, 16 do
    st = fs.lstat(p)
    if st == nil or st.type ~= "link" then return p, false end
    local t = fs.readlink(p)
    if t == nil then return p, false end
    if t:sub(1, 1) ~= "/" then t = (p:match("^(.*)/[^/]*$") or "") .. "/" .. t end
    p = t
  end
  return p, false
end

-- attrs returns the rule of the mode and ownership checks of fileutil.
local function attrs(rule, path)
  return { path = path, mode = rule.mode, uid = rule.owner, gid = rule.group }
end

local function has_attrs(rule)
  return rule.mode ~= nil or rule.owner ~= nil or rule.group ~= nil
end

local function check_attrs(rule, path)
  if not has_attrs(rule) then return OK end
  local a = attrs(rule, path)
  local ret = fileutil.check_ownership(a)
  if rule.mode ~= nil then ret = fileutil.merge(ret, fileutil.check_mode(a)) end
  return ret
end

local function fix_attrs(rule, path)
  if not has_attrs(rule) then return OK end
  local a = attrs(rule, path)
  local ret = OK
  if (rule.owner ~= nil or rule.group ~= nil) and fileutil.check_ownership(a) ~= OK then
    ret = fileutil.fix_ownership(a)
  end
  if rule.mode ~= nil and fileutil.check_mode(a) ~= OK then
    ret = fileutil.merge(ret, fileutil.fix_mode(a))
  end
  return ret
end

-- read returns the content of the file, false for a missing file, or nil
-- and the error.
local function read(path)
  local st = fs.stat(path)
  if st == nil then return false end
  if st.type ~= "file" then return nil, "not a regular file" end
  return fs.read(path)
end

function obj.check(rule)
  local path = real(rule)
  local content, err = read(path)
  if content == nil then
    log.err("%s: %s", rule.path, err)
    return NOK
  end
  if content == false then
    if (rule.state or "present") == "absent" then
      log.info("%s does not exist, nothing to remove, on target", rule.path)
      return OK
    end
    if opt(rule, "create") then
      log.err("%s does not exist, a fix creates it", rule.path)
    else
      log.err("%s does not exist, and create is false", rule.path)
    end
    return NOK
  end
  local lines = text.lines(content)
  local new, changes = edit(rule, lines)
  local ret = OK
  if same(lines, new) then
    log.info("%s: %s %s, on target", where(rule), rule.option or "section", (rule.state or "present"))
  else
    for _, c in ipairs(changes) do log.err("%s, to do", c) end
    ret = NOK
  end
  return fileutil.merge(ret, check_attrs(rule, path))
end

function obj.fixable(rule)
  return NA
end

function obj.fix(rule)
  local path, link = real(rule)
  local content, err = read(path)
  if content == nil then
    log.err("%s: %s", rule.path, err)
    return NOK
  end
  local opts = nil
  if content == false then
    if (rule.state or "present") == "absent" then return OK end
    if not opt(rule, "create") then
      log.err("%s does not exist, and create is false", rule.path)
      return NOK
    end
    local dir = path:match("^(.*)/[^/]*$")
    if dir ~= nil and dir ~= "" and not fs.exists(dir) then
      local ok, e = pcall(fs.mkdir, dir, "0755")
      if not ok then
        log.err("create the dir %s: %s", dir, tostring(e))
        return NOK
      end
      log.info("create the dir %s", dir)
    end
    -- a file created with its mode and owner at once: no window where
    -- a secret is readable
    opts = {}
    if rule.mode ~= nil then opts.mode = fs.mode(rule.mode) end
    for k, what in pairs({ uid = "owner", gid = "group" }) do
      if rule[what] ~= nil then
        local id, e = fileutil.owner_id(rule[what], what == "owner" and "user" or "group")
        if id == nil then
          log.err("%s: %s", rule.path, e)
          return NOK
        end
        opts[k] = id
      end
    end
    content = ""
  end
  local lines = text.lines(content)
  local new, changes = edit(rule, lines)
  if not same(lines, new) or opts ~= nil then
    if link then
      log.err("%s is a symbolic link, set follow to change its target", rule.path)
      return NOK
    end
    if opt(rule, "backup") and opts == nil then
      local ok, e = backup.save(path)
      if not ok then
        log.err("%s backup: %s", path, e)
        return NOK
      end
    end
    local ok, e = pcall(fs.write, path, text.join(new), opts)
    if not ok then
      log.err("%s: write: %s", path, tostring(e))
      return NOK
    end
    if opts ~= nil then log.info("%s created", path) end
    for _, c in ipairs(changes) do log.info(c) end
  end
  return fix_attrs(rule, path)
end

local JOURNALD = [[
#  This file is part of systemd.
#
# See journald.conf(5) for details.

[Journal]
#Storage=auto
#Compress=yes
#SystemMaxUse=
]]

local SSSD = [[
[sssd]
services = nss, pam
domains = example.com

; the domain of the company
[domain/example.com]
id_provider = ldap
# the servers
ldap_uri = ldap://ldap1.example.com

]]

local REPO = "[base]\nname=Base\nbaseurl=http://mirror.example.com/base\nenabled=1\n\n[updates]\nname=Updates\nenabled=0\n"

local P = "/etc/x.ini"

local function fix(t)
  t.action = "fix"
  return t
end

obj.tests = {
  -- check
  {
    name = "an option on target",
    files = { ["/etc/sssd/sssd.conf"] = SSSD },
    rule = { path = "/etc/sssd/sssd.conf", section = "domain/example.com", option = "id_provider", value = "ldap" },
    want = OK, want_out = "/etc/sssd/sssd.conf [domain/example.com]: id_provider present, on target",
  },
  {
    name = "an option of another value",
    files = { ["/etc/sssd/sssd.conf"] = SSSD },
    rule = { path = "/etc/sssd/sssd.conf", section = "domain/example.com", option = "id_provider", value = "ad" },
    want = NOK, want_out = "line 'id_provider = ldap' replaced by 'id_provider = ad', to do",
  },
  {
    name = "a missing option",
    files = { ["/etc/sssd/sssd.conf"] = SSSD },
    rule = { path = "/etc/sssd/sssd.conf", section = "sssd", option = "config_file_version", value = 2 },
    want = NOK, want_out = "line 'config_file_version = 2' added, to do",
  },
  {
    name = "a missing section",
    files = { ["/etc/sssd/sssd.conf"] = SSSD },
    rule = { path = "/etc/sssd/sssd.conf", section = "pam", option = "offline_credentials_expiration", value = 2 },
    want = NOK, want_out = "section [pam] added, to do",
  },
  {
    name = "a section name is case sensitive",
    files = { [P] = "[Main]\na = 1\n" },
    rule = { path = P, section = "main", option = "a", value = "1" }, want = NOK,
    want_out = "section [main] added",
  },
  {
    name = "an option name is case sensitive",
    files = { [P] = "[main]\nA = 1\n" },
    rule = { path = P, section = "main", option = "a", value = "1" }, want = NOK,
  },
  {
    name = "an option is not the prefix of another",
    files = { [P] = "[main]\nab = 1\n" },
    rule = { path = P, section = "main", option = "a", value = "1" }, want = NOK,
  },
  {
    name = "a header with spaces and a comment",
    files = { [P] = "[ main ] # the main section\na = 1\n" },
    rule = { path = P, section = "main", option = "a", value = "1" }, want = OK,
  },
  {
    name = "the spacing of a line differs",
    files = { [P] = "[main]\na=1\n" },
    rule = { path = P, section = "main", option = "a", value = "1" }, want = NOK,
    want_out = "line 'a=1' replaced by 'a = 1'",
  },
  {
    name = "ignore_spaces keeps a line of the value",
    files = { [P] = "[main]\na=1\n" },
    rule = { path = P, section = "main", option = "a", value = "1", ignore_spaces = true }, want = OK,
  },
  {
    name = "no_extra_spaces",
    files = { [P] = "[main]\na=1\n" },
    rule = { path = P, section = "main", option = "a", value = "1", no_extra_spaces = "yes" }, want = OK,
  },
  {
    name = "a file without a last line break is on target",
    files = { [P] = "[main]\na = 1" },
    rule = { path = P, section = "main", option = "a", value = "1" }, want = OK,
  },
  {
    name = "a missing file",
    rule = { path = P, section = "main", option = "a", value = "1" }, want = NOK,
    want_out = "/etc/x.ini does not exist, a fix creates it",
  },
  {
    name = "a missing file, create false",
    rule = { path = P, section = "main", option = "a", value = "1", create = false }, want = NOK,
    want_out = "/etc/x.ini does not exist, and create is false",
  },
  {
    name = "a missing file, state absent",
    rule = { path = P, section = "main", option = "a", state = "absent" }, want = OK,
    want_out = "nothing to remove",
  },
  {
    name = "a directory",
    files = { ["/etc/x.d"] = { type = "dir" } },
    rule = { path = "/etc/x.d", option = "a", value = "1" }, want = NOK, want_out = "not a regular file",
  },
  {
    name = "an option absent, on target",
    files = { [P] = "[main]\n# a = 1\nb = 2\n" },
    rule = { path = P, section = "main", option = "a", state = "absent" }, want = OK,
  },
  {
    name = "an option of the section of the same name only",
    files = { [P] = "[main]\nb = 2\n[other]\na = 1\n" },
    rule = { path = P, section = "main", option = "a", state = "absent" }, want = OK,
  },
  {
    name = "a section present, alone",
    files = { [P] = "[main]\n" },
    rule = { path = P, section = "main" }, want = OK,
  },
  {
    name = "a section absent, present",
    files = { [P] = "[main]\na = 1\n" },
    rule = { path = P, section = "main", state = "absent" }, want = NOK,
    want_out = "section [main] removed",
  },
  {
    name = "an option before the first section",
    files = { [P] = "a = 1\n[main]\nb = 2\n" },
    rule = { path = P, option = "a", value = "1" }, want = OK,
  },
  {
    name = "an option before the first section, in a section only",
    files = { [P] = "[main]\na = 1\n" },
    rule = { path = P, section = "", option = "a", value = "1" }, want = NOK,
  },
  {
    name = "the mode differs",
    files = { [P] = { content = "[main]\na = 1\n", mode = "0644" } },
    rule = { path = P, section = "main", option = "a", value = "1", mode = "0600" }, want = NOK,
    want_out = "mode should be 0600 but is 0644",
  },
  {
    name = "the owner differs",
    files = { [P] = { content = "[main]\na = 1\n", uid = 0 }, ["/etc/passwd"] = "root:x:0:0::/root:/bin/sh\nsssd:x:990:990::/:/sbin/nologin\n" },
    rule = { path = P, section = "main", option = "a", value = "1", owner = "sssd" }, want = NOK,
    want_out = "uid should be 990 but is 0",
  },
  -- invalid rules
  { name = "no path", rule = { section = "main", option = "a", value = "1" }, want = NOK, want_out = "path must be an absolute path" },
  { name = "a relative path", rule = { path = "x.ini", option = "a", value = "1" }, want = NOK, want_out = "path must be an absolute path" },
  { name = "no option nor section", rule = { path = P, value = "1" }, want = NOK, want_out = "option is mandatory without section" },
  { name = "no value", rule = { path = P, section = "s", option = "a" }, want = NOK, want_out = "value or values is mandatory" },
  { name = "value and values", rule = { path = P, option = "a", value = "1", values = { "2" } }, want = NOK, want_out = "mutually exclusive" },
  { name = "a value on two lines", rule = { path = P, option = "a", value = "1\n[x]" }, want = NOK, want_out = "value must be a string or a number" },
  { name = "a boolean value", rule = { path = P, option = "a", value = true }, want = NOK, want_out = "value must be a string or a number" },
  { name = "values not a list", rule = { path = P, option = "a", values = { x = "1" } }, want = NOK, want_out = "values must be a list" },
  { name = "an option with =", rule = { path = P, option = "a=b", value = "1" }, want = NOK, want_out = "invalid option" },
  { name = "a commented option", rule = { path = P, option = "#a", value = "1" }, want = NOK, want_out = "invalid option" },
  { name = "a section with ]", rule = { path = P, section = "a]b", option = "a", value = "1" }, want = NOK, want_out = "invalid section" },
  { name = "an invalid state", rule = { path = P, option = "a", value = "1", state = "enabled" }, want = NOK, want_out = "state must be present or absent" },
  { name = "an invalid boolean", rule = { path = P, option = "a", value = "1", exclusive = "maybe" }, want = NOK, want_out = "exclusive must be a boolean" },
  { name = "an invalid mode", rule = { path = P, option = "a", value = "1", mode = "u+rw" }, want = NOK, want_out = "invalid mode" },
  { name = "an unknown argument", rule = { path = P, option = "a", value = "1", sectoin = "x" }, want = NOK, want_out = "unknown argument sectoin" },
  { name = "section_has_values", rule = { path = P, option = "a", value = "1", section_has_values = {} }, want = NOK, want_out = "section_has_values is not supported" },
  { name = "absent, not exclusive, no value", rule = { path = P, option = "a", state = "absent", exclusive = false }, want = NOK, want_out = "value or values, which are mandatory" },
  {
    name = "an invalid rule and none runs",
    action = "fix",
    files = { [P] = "[main]\n" },
    rules = { { path = P, section = "main", option = "a", value = "1" }, { path = P, option = "b" } },
    want = NOK, want_files = { [P] = "[main]\n" },
  },
  { name = "fixable is not applicable", action = "fixable", rule = { path = P, option = "a", value = "1" }, want = NA },

  -- fix
  fix {
    name = "fix sets journald persistent storage, uncommenting in place",
    files = { ["/etc/systemd/journald.conf"] = JOURNALD },
    rule = { path = "/etc/systemd/journald.conf", section = "Journal", option = "Storage", value = "persistent", no_extra_spaces = true },
    want = OK,
    want_files = { ["/etc/systemd/journald.conf"] = (JOURNALD:gsub("#Storage=auto", "Storage=persistent")) },
  },
  fix {
    name = "fix without modify_inactive_option adds a line",
    files = { ["/etc/systemd/journald.conf"] = JOURNALD },
    rule = { path = "/etc/systemd/journald.conf", section = "Journal", option = "Storage", value = "persistent", no_extra_spaces = true,
      modify_inactive_option = false },
    want = OK,
    want_files = { ["/etc/systemd/journald.conf"] = (JOURNALD:gsub("%[Journal%]\n", "[Journal]\nStorage=persistent\n")) },
  },
  fix {
    name = "fix replaces a value in place, comments kept",
    files = { ["/etc/sssd/sssd.conf"] = { content = SSSD, mode = "0600" } },
    rule = { path = "/etc/sssd/sssd.conf", section = "domain/example.com", option = "ldap_uri", value = "ldaps://ldap.example.com" },
    want = OK,
    want_files = { ["/etc/sssd/sssd.conf"] = { content = (SSSD:gsub("ldap_uri = ldap://ldap1.example.com", "ldap_uri = ldaps://ldap.example.com")), mode = "0600" } },
  },
  fix {
    name = "fix adds an option after the last line of the section, before the trailing comments and blank lines",
    files = { ["/etc/sssd/sssd.conf"] = SSSD },
    rule = { path = "/etc/sssd/sssd.conf", section = "sssd", option = "config_file_version", value = 2 },
    want = OK,
    want_files = { ["/etc/sssd/sssd.conf"] = (SSSD:gsub("domains = example.com\n", "domains = example.com\nconfig_file_version = 2\n")) },
  },
  fix {
    name = "fix adds an option to a section ending the file",
    files = { ["/etc/sssd/sssd.conf"] = SSSD },
    rule = { path = "/etc/sssd/sssd.conf", section = "domain/example.com", option = "cache_credentials", value = "true" },
    want = OK,
    want_files = { ["/etc/sssd/sssd.conf"] = (SSSD:gsub("ldap1.example.com\n", "ldap1.example.com\ncache_credentials = true\n")) },
  },
  fix {
    name = "fix adds a section at the end",
    files = { ["/etc/yum.repos.d/base.repo"] = REPO },
    rule = { path = "/etc/yum.repos.d/base.repo", section = "extras", option = "enabled", value = 0, no_extra_spaces = true },
    want = OK,
    want_files = { ["/etc/yum.repos.d/base.repo"] = REPO .. "[extras]\nenabled=0\n" },
  },
  fix {
    name = "fix adds a section alone",
    files = { [P] = "[main]\na = 1\n" },
    rule = { path = P, section = "other" },
    want = OK, want_files = { [P] = "[main]\na = 1\n[other]\n" },
  },
  fix {
    name = "fix sets an option of a section in the middle",
    files = { ["/etc/yum.repos.d/base.repo"] = REPO },
    rule = { path = "/etc/yum.repos.d/base.repo", section = "base", option = "gpgcheck", value = 1, no_extra_spaces = true },
    want = OK,
    want_files = { ["/etc/yum.repos.d/base.repo"] = (REPO:gsub("enabled=1\n", "enabled=1\ngpgcheck=1\n")) },
  },
  fix {
    name = "fix creates the file and its directory",
    rule = { path = "/etc/systemd/journald.conf.d/50-storage.conf", section = "Journal", option = "Storage", value = "persistent",
      no_extra_spaces = true, mode = "0640" },
    want = OK,
    want_files = { ["/etc/systemd/journald.conf.d/50-storage.conf"] = { content = "[Journal]\nStorage=persistent\n", mode = "0640" } },
  },
  fix {
    name = "fix creates the file with its owner",
    files = { ["/etc/passwd"] = "root:x:0:0::/root:/bin/sh\nsssd:x:990:990::/:/sbin/nologin\n", ["/etc/group"] = "root:x:0:\nsssd:x:990:\n" },
    rule = { path = "/etc/sssd/conf.d/10-cache.conf", section = "pam", option = "offline_credentials_expiration", value = 2,
      mode = 600, owner = "sssd", group = "sssd" },
    want = OK,
    want_files = { ["/etc/sssd/conf.d/10-cache.conf"] = { content = "[pam]\noffline_credentials_expiration = 2\n", mode = "0600", uid = 990, gid = 990 } },
  },
  fix {
    name = "fix creates an option before the first section in a new file",
    rule = { path = P, option = "a", value = "1" },
    want = OK, want_files = { [P] = "a = 1\n" },
  },
  fix {
    name = "fix with create false",
    rule = { path = P, section = "main", option = "a", value = "1", create = "no" },
    want = NOK, want_files = { [P] = false }, want_out = "create is false",
  },
  fix {
    name = "fix absent on a missing file creates nothing",
    rule = { path = P, section = "main", option = "a", state = "absent" },
    want = OK, want_files = { [P] = false },
  },
  fix {
    name = "fix adds an option before the first section",
    files = { [P] = "# header\n\n[main]\nb = 2\n" },
    rule = { path = P, option = "a", value = "1" },
    want = OK, want_files = { [P] = "a = 1\n# header\n\n[main]\nb = 2\n" },
  },
  fix {
    name = "fix adds an option after the options before the first section",
    files = { [P] = "x = 0\n# header\n\n[main]\nb = 2\n" },
    rule = { path = P, option = "a", value = "1" },
    want = OK, want_files = { [P] = "x = 0\na = 1\n# header\n\n[main]\nb = 2\n" },
  },
  fix {
    name = "fix on a file without a last line break",
    files = { [P] = "[main]\nb = 2" },
    rule = { path = P, section = "main", option = "a", value = "1" },
    want = OK, want_files = { [P] = "[main]\nb = 2\na = 1\n" },
  },
  fix {
    name = "fix on target changes nothing, not even a missing last line break",
    files = { [P] = "[main]\na = 1" },
    rule = { path = P, section = "main", option = "a", value = "1" },
    want = OK, want_files = { [P] = "[main]\na = 1" },
  },
  fix {
    name = "fix exclusive removes the other lines of the option",
    files = { [P] = "[main]\na = 1\nb = 2\na = 3\n;a = 4\n[other]\na = 5\n" },
    rule = { path = P, section = "main", option = "a", value = "3" },
    want = OK, want_files = { [P] = "[main]\nb = 2\na = 3\n[other]\na = 5\n" },
  },
  fix {
    name = "fix exclusive sets the first line when no line holds the value",
    files = { [P] = "[main]\na = 1\nb = 2\na = 3\n" },
    rule = { path = P, section = "main", option = "a", value = "9" },
    want = OK, want_files = { [P] = "[main]\na = 9\nb = 2\n" },
  },
  fix {
    name = "fix not exclusive adds the value, the others kept",
    files = { [P] = "[main]\na = 1\nb = 2\n" },
    rule = { path = P, section = "main", option = "a", value = "3", exclusive = false },
    want = OK, want_files = { [P] = "[main]\na = 1\nb = 2\na = 3\n" },
  },
  fix {
    name = "fix values, exclusive",
    files = { ["/etc/php.ini"] = "[PHP]\n;extension=curl\n;extension=gd\nextension=ldap\nmemory_limit = 128M\n" },
    rule = { path = "/etc/php.ini", section = "PHP", option = "extension", values = { "gd", "mysqli", "gd" }, no_extra_spaces = true },
    want = OK, want_files = { ["/etc/php.ini"] = "[PHP]\nextension=mysqli\nextension=gd\nmemory_limit = 128M\n" },
  },
  fix {
    name = "fix values, not exclusive",
    files = { [P] = "[main]\nx = a\nx = c\n" },
    rule = { path = P, section = "main", option = "x", values = { "a", "b" }, exclusive = false },
    want = OK, want_files = { [P] = "[main]\nx = a\nx = c\nx = b\n" },
  },
  fix {
    name = "fix values in a new section",
    files = { [P] = "[main]\n" },
    rule = { path = P, section = "s", option = "x", values = { "a", 2 } },
    want = OK, want_files = { [P] = "[main]\n[s]\nx = a\nx = 2\n" },
  },
  fix {
    name = "fix allow_no_value adds the option alone",
    files = { ["/etc/my.cnf"] = "[mysqld]\ndatadir = /var/lib/mysql\n" },
    rule = { path = "/etc/my.cnf", section = "mysqld", option = "skip-name-resolve", allow_no_value = true },
    want = OK, want_files = { ["/etc/my.cnf"] = "[mysqld]\ndatadir = /var/lib/mysql\nskip-name-resolve\n" },
  },
  fix {
    name = "fix allow_no_value replaces a line of a value",
    files = { ["/etc/my.cnf"] = "[mysqld]\nskip-name-resolve = 1\n" },
    rule = { path = "/etc/my.cnf", section = "mysqld", option = "skip-name-resolve", allow_no_value = true },
    want = OK, want_files = { ["/etc/my.cnf"] = "[mysqld]\nskip-name-resolve\n" },
  },
  fix {
    name = "fix absent removes the lines of the option, comments kept",
    files = { [P] = "[main]\na = 1\n# a = 2\nb = 2\na=3\n[other]\na = 1\n" },
    rule = { path = P, section = "main", option = "a", state = "absent" },
    want = OK, want_files = { [P] = "[main]\n# a = 2\nb = 2\n[other]\na = 1\n" },
  },
  fix {
    name = "fix absent not exclusive removes the lines of the value",
    files = { [P] = "[main]\na = 1\na = 2\n" },
    rule = { path = P, section = "main", option = "a", value = "2", state = "absent", exclusive = false },
    want = OK, want_files = { [P] = "[main]\na = 1\n" },
  },
  fix {
    name = "fix absent exclusive removes the option whatever its value",
    files = { [P] = "[main]\na = 1\na = 2\n" },
    rule = { path = P, section = "main", option = "a", value = "2", state = "absent" },
    want = OK, want_files = { [P] = "[main]\n" },
  },
  fix {
    name = "fix absent removes the option without value",
    files = { [P] = "[main]\na\nb = 1\n" },
    rule = { path = P, section = "main", option = "a", state = "absent" },
    want = OK, want_files = { [P] = "[main]\nb = 1\n" },
  },
  fix {
    name = "fix absent removes a section, all its occurrences",
    files = { ["/etc/yum.repos.d/base.repo"] = REPO .. "[base]\nx=1\n" },
    rule = { path = "/etc/yum.repos.d/base.repo", section = "base", state = "absent" },
    want = OK, want_files = { ["/etc/yum.repos.d/base.repo"] = "[updates]\nname=Updates\nenabled=0\n" },
  },
  fix {
    name = "fix absent of an option before the first section",
    files = { [P] = "a = 1\n[main]\na = 2\n" },
    rule = { path = P, option = "a", state = "absent" },
    want = OK, want_files = { [P] = "[main]\na = 2\n" },
  },
  fix {
    name = "fix sets the mode and owner of an existing file",
    files = { [P] = { content = "[main]\na = 1\n", mode = "0644" }, ["/etc/group"] = "root:x:0:\nwheel:x:10:\n" },
    rule = { path = P, section = "main", option = "a", value = "1", mode = "0640", group = "wheel" },
    want = OK, want_files = { [P] = { content = "[main]\na = 1\n", mode = "0640", gid = 10 } },
  },
  fix {
    name = "fix with an unknown owner",
    files = { ["/etc/passwd"] = "root:x:0:0::/root:/bin/sh\n" },
    rule = { path = P, section = "main", option = "a", value = "1", owner = "nobody2" },
    want = NOK, want_files = { [P] = false }, want_out = "the user nobody2 does not exist",
  },
  fix {
    name = "fix keeps a backup",
    env = { OSVC_SESSION_UUID = "s1", OSVC_PATH_VAR = "/var/lib/opensvc" },
    files = { [P] = { content = "[main]\na = 0\n", mode = "0600" } },
    rule = { path = P, section = "main", option = "a", value = "1", backup = true },
    want = OK,
    want_files = {
      [P] = { content = "[main]\na = 1\n", mode = "0600" },
      ["/var/lib/opensvc/compliance_backup/s1/etc/x.ini"] = { content = "[main]\na = 0\n", mode = "0600" },
    },
  },
  fix {
    name = "fix without backup keeps none",
    env = { OSVC_SESSION_UUID = "s1", OSVC_PATH_VAR = "/var/lib/opensvc" },
    files = { [P] = "[main]\na = 0\n" },
    rule = { path = P, section = "main", option = "a", value = "1" },
    want = OK, want_files = { ["/var/lib/opensvc/compliance_backup/s1/etc/x.ini"] = false },
  },
  fix {
    name = "fix refuses to replace a symbolic link",
    files = { ["/etc/real.ini"] = "[main]\n", [P] = { type = "link", target = "/etc/real.ini" } },
    rule = { path = P, section = "main", option = "a", value = "1" },
    want = NOK, want_out = "set follow", want_files = { ["/etc/real.ini"] = "[main]\n" },
  },
  fix {
    name = "fix follows a symbolic link",
    files = { ["/etc/real.ini"] = "[main]\n", [P] = { type = "link", target = "real.ini" } },
    rule = { path = P, section = "main", option = "a", value = "1", follow = true },
    want = OK, want_files = { ["/etc/real.ini"] = "[main]\na = 1\n", [P] = { type = "link", target = "real.ini" } },
  },
  {
    name = "a check of a symbolic link on target",
    files = { ["/etc/real.ini"] = "[main]\na = 1\n", [P] = { type = "link", target = "/etc/real.ini" } },
    rule = { path = P, section = "main", option = "a", value = "1" }, want = OK,
  },
  fix {
    name = "several rules on the same file",
    files = { ["/etc/systemd/journald.conf"] = JOURNALD },
    rules = {
      { path = "/etc/systemd/journald.conf", section = "Journal", option = "Storage", value = "persistent", no_extra_spaces = true },
      { path = "/etc/systemd/journald.conf", section = "Journal", option = "SystemMaxUse", value = "1G", no_extra_spaces = true },
      { path = "/etc/systemd/journald.conf", section = "Journal", option = "Compress", state = "absent" },
      { path = "/etc/systemd/journald.conf", section = "Journal", option = "ForwardToSyslog", value = "no", no_extra_spaces = true },
    },
    want = OK,
    want_files = { ["/etc/systemd/journald.conf"] = [[
#  This file is part of systemd.
#
# See journald.conf(5) for details.

[Journal]
Storage=persistent
#Compress=yes
SystemMaxUse=1G
ForwardToSyslog=no
]] },
  },
  {
    name = "several rules on the same file, fixed, are on target",
    files = { ["/etc/systemd/journald.conf"] = "[Journal]\nStorage=persistent\n#Compress=yes\nSystemMaxUse=1G\nForwardToSyslog=no\n" },
    rules = {
      { path = "/etc/systemd/journald.conf", section = "Journal", option = "Storage", value = "persistent", no_extra_spaces = true },
      { path = "/etc/systemd/journald.conf", section = "Journal", option = "SystemMaxUse", value = "1G", no_extra_spaces = true },
      { path = "/etc/systemd/journald.conf", section = "Journal", option = "Compress", state = "absent" },
      { path = "/etc/systemd/journald.conf", section = "Journal", option = "ForwardToSyslog", value = "no", no_extra_spaces = true },
    },
    want = OK,
  },
  fix {
    name = "a second fix changes nothing",
    files = { [P] = { content = "[main]\nb = 2\na = 1\n# end\n", mtime = 1000 } },
    rule = { path = P, section = "main", option = "a", value = "1" },
    want = OK, want_files = { [P] = { content = "[main]\nb = 2\na = 1\n# end\n" } },
  },
  {
    name = "a fixed exclusive values rule is on target",
    files = { ["/etc/php.ini"] = "[PHP]\nextension=mysqli\nextension=gd\nmemory_limit = 128M\n" },
    rule = { path = "/etc/php.ini", section = "PHP", option = "extension", values = { "gd", "mysqli", "gd" }, no_extra_spaces = true },
    want = OK,
  },
  {
    name = "a fixed allow_no_value rule is on target",
    files = { ["/etc/my.cnf"] = "[mysqld]\ndatadir = /var/lib/mysql\nskip-name-resolve\n" },
    rule = { path = "/etc/my.cnf", section = "mysqld", option = "skip-name-resolve", allow_no_value = true },
    want = OK,
  },
}

return obj
