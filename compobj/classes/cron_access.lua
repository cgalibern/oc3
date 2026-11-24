-- cron_access: who may use crontab, by the files cron.allow and cron.deny:
-- a file holding a list of users, or absent, its mode and owner.
local text = require("text")
local args = require("args")
local account = require("account")
local backup = require("backup")
local fileutil = require("fileutil")

local KNOWN = {
  allow = true, deny = true, allow_absent = true, deny_absent = true, exclusive = true,
  dir = true, mode = true, owner = true, group = true, backup = true,
}

local obj = {
  class = "cron_access",
  prefix = "OSVC_COMP_CRON_ACCESS_",
  description = [[
* Verify the files of the users allowed to use crontab (cron.allow) and denied (cron.deny), in /etc by default (dir)
* allow, deny: the users the file holds, one a line, the file created when missing; with exclusive (the default), the file holds no other user
* allow_absent, deny_absent: the file does not exist
* mode, owner, group: the mode and owner of the files the rule keeps present; a file created gets the mode 0600 unless given, owned by root
* The comments and blank lines of the files are kept
* With cron.allow, only the users listed may use crontab, root included on some systems; cron.deny is read without cron.allow only
* A cron.allow of mode 0600 owned by root is unreadable by the crontab command run by another user, which refuses the user then: as the file means
* The crontab of busybox reads neither file
]],
  example = { allow = { "root" }, deny_absent = true, mode = "0600", owner = "root", group = "root" },
  form = {
    desc = "The users allowed or denied the use of crontab, by the files cron.allow and cron.deny.",
    inputs = {
      { id = "allow", label = "Allowed users", type = "list of string",
        help = "The users cron.allow holds. The file is created when missing." },
      { id = "allow_absent", label = "No cron.allow", type = "boolean", default = false,
        help = "cron.allow does not exist." },
      { id = "deny", label = "Denied users", type = "list of string",
        help = "The users cron.deny holds. The file is created when missing." },
      { id = "deny_absent", label = "No cron.deny", type = "boolean", default = false,
        help = "cron.deny does not exist." },
      { id = "exclusive", label = "Exclusive", type = "boolean", default = true,
        help = "The files hold the users of the rule only: the other users are removed." },
      { id = "dir", label = "Directory", type = "string", default = "/etc",
        help = "The directory of cron.allow and cron.deny: /etc, /etc/cron.d, /var/adm/cron..." },
      { id = "mode", label = "Mode", type = "string", help = "The mode of the files kept present, as 0600." },
      { id = "owner", label = "Owner", type = "string", help = "The owner of the files kept present." },
      { id = "group", label = "Group", type = "string", help = "The group of the files kept present." },
      { id = "backup", label = "Backup", type = "boolean", default = false,
        help = "Copy a file to the backup directory of the session before changing it." },
    },
  },
}

-- The files a rule set, to refuse a file set by two rules.
local seen = {}

local function valid_user(u)
  return type(u) == "string" and account.valid_name(u) == nil and not u:find("[%s#]")
end

-- users returns the list of users of an argument: a list, or a string of
-- names separated by spaces or commas; nil and why for an invalid one.
local function users(v, k)
  if type(v) == "string" then v = text.split((v:gsub(",", " "))) end
  if type(v) ~= "table" then return nil, k .. " must be a list of users" end
  local l = {}
  for _, u in ipairs(v) do
    if not valid_user(u) then return nil, string.format("invalid user %s in %s", tostring(u), k) end
    l[#l + 1] = u
  end
  return l
end

-- dir_of returns the directory of the files, without trailing "/".
local function dir_of(rule)
  local d = rule.dir or "/etc"
  if #d > 1 then d = d:gsub("/+$", "") end
  return d
end

-- FILES are the two files of a rule: the list argument, the absent one.
local FILES = {
  { name = "cron.allow", key = "allow", absent = "allow_absent" },
  { name = "cron.deny", key = "deny", absent = "deny_absent" },
}

function obj.validate(rule)
  if type(rule) ~= "table" then return "a rule is a dict" end
  local err = args.check_keys(rule, KNOWN)
  if err then return err end
  err = args.check_bools(rule, { "allow_absent", "deny_absent", "exclusive", "backup" })
  if err then return err end
  if rule.dir ~= nil then
    if type(rule.dir) ~= "string" or rule.dir:sub(1, 1) ~= "/" or rule.dir:find("%c") then
      return "dir must be an absolute path"
    end
  end
  if rule.mode ~= nil then
    local m, merr = fs.mode(rule.mode)
    if m == nil then return "mode must be octal, as \"0600\": " .. tostring(merr) end
  end
  for _, k in ipairs({ "owner", "group" }) do
    local v = rule[k]
    if v ~= nil and not ((type(v) == "string" and v ~= "" and not v:find("[:%s]")) or (type(v) == "number" and v >= 0 and v % 1 == 0)) then
      return k .. " must be a name or an id"
    end
  end
  local n = 0
  for _, f in ipairs(FILES) do
    if rule[f.key] ~= nil then
      if args.bool(rule[f.absent]) then return f.key .. " and " .. f.absent .. " are exclusive" end
      local l
      l, err = users(rule[f.key], f.key)
      if l == nil then return err end
      rule[f.key] = l
    end
    if rule[f.key] ~= nil or args.bool(rule[f.absent]) then
      n = n + 1
      local p = dir_of(rule) .. "/" .. f.name
      if seen[p] then return p .. " is set by another rule" end
      seen[p] = true
    end
  end
  if n == 0 then return "allow, deny, allow_absent or deny_absent is mandatory" end
end

-- norm returns the rule with its lists of users as lists: validate has
-- checked them.
local function norm(rule)
  for _, f in ipairs(FILES) do
    if rule[f.key] ~= nil then rule[f.key] = users(rule[f.key], f.key) end
  end
  return rule
end

local function exclusive(rule)
  if rule.exclusive == nil then return true end
  return args.bool(rule.exclusive)
end

-- read returns the lines of the file, nil when it does not exist, nil and
-- why on error.
local function read(p)
  local st, err = fs.stat(p)
  if err ~= nil then return nil, err end
  if st == nil then return nil end
  if st.type ~= "file" then return nil, p .. " is not a regular file" end
  local content
  content, err = fs.read(p)
  if content == nil then return nil, err end
  return text.lines(content)
end

local function is_user_line(line)
  local s = text.trim(line)
  return s ~= "" and s:sub(1, 1) ~= "#"
end

-- wanted returns the lines of the file holding the users of the list, the
-- other users removed when exclusive, and the differences.
local function wanted(lines, list, excl)
  local want, out, diffs, has = {}, {}, {}, {}
  for _, u in ipairs(list) do want[u] = true end
  for _, line in ipairs(lines) do
    local u = text.trim(line)
    if is_user_line(line) and excl and not want[u] then
      diffs[#diffs + 1] = u .. " listed"
    else
      out[#out + 1] = line
      if is_user_line(line) then has[u] = true end
    end
  end
  for _, u in ipairs(list) do
    if not has[u] then
      diffs[#diffs + 1] = u .. " not listed"
      out[#out + 1] = u
      has[u] = true
    end
  end
  return out, diffs
end

-- owners returns the uid and gid of the rule, -1 for none, or nil and why.
local function owners(rule)
  local uid, err = fileutil.owner_id(rule.owner, "user")
  if uid == nil then return nil, nil, err end
  local gid
  gid, err = fileutil.owner_id(rule.group, "group")
  if gid == nil then return nil, nil, err end
  return uid, gid
end

-- attr_diffs returns the differences of the mode and owner of the file
-- with the rule: a list of {what, value, msg}, or nil and why.
local function attr_diffs(rule, p)
  if rule.mode == nil and rule.owner == nil and rule.group == nil then return {} end
  local uid, gid, err = owners(rule)
  if uid == nil then return nil, err end
  local st = fs.stat(p)
  if st == nil then return {} end
  local l = {}
  if rule.mode ~= nil then
    local m = fs.mode(rule.mode)
    if st.mode ~= m then l[#l + 1] = { what = "mode", value = m, msg = string.format("mode is %s, target: %s", fs.octal(st.mode), fs.octal(m)) } end
  end
  if uid >= 0 and st.uid ~= uid then l[#l + 1] = { what = "owner", value = uid, msg = string.format("uid is %d, target: %d", st.uid, uid) } end
  if gid >= 0 and st.gid ~= gid then l[#l + 1] = { what = "group", value = gid, msg = string.format("gid is %d, target: %d", st.gid, gid) } end
  return l
end

local function busybox_note()
  local p = cmd.which("crontab")
  if p == nil then return end
  local t = fs.readlink(p)
  if t ~= nil and t:find("busybox") then
    log.info("note: the crontab of busybox reads neither cron.allow nor cron.deny")
  end
end

-- the state of a file of the rule: {path, lines, out, diffs}, or nil and
-- why.
local function inspect(rule, f)
  local p = dir_of(rule) .. "/" .. f.name
  local lines, err = read(p)
  if lines == nil and err ~= nil then return nil, err end
  local s = { path = p, exists = lines ~= nil, lines = lines or {}, diffs = {} }
  if args.bool(rule[f.absent]) then
    if s.exists then s.diffs[1] = "exists, target: absent" end
    return s
  end
  if not s.exists then s.diffs[1] = "absent, target: present" end
  local d
  s.out, d = wanted(s.lines, rule[f.key], exclusive(rule))
  for _, x in ipairs(d) do s.diffs[#s.diffs + 1] = x end
  if s.exists then
    local a
    a, err = attr_diffs(rule, p)
    if a == nil then return nil, err end
    s.attrs = a
    for _, x in ipairs(a) do s.diffs[#s.diffs + 1] = x.msg end
  end
  return s
end

-- each calls fn with each file of the rule.
local function each(rule, fn)
  local ret = OK
  for _, f in ipairs(FILES) do
    if rule[f.key] ~= nil or args.bool(rule[f.absent]) then
      local r = fn(f)
      if r ~= OK then ret = NOK end
    end
  end
  return ret
end

function obj.check(rule)
  rule = norm(rule)
  busybox_note()
  return each(rule, function(f)
    local s, err = inspect(rule, f)
    if s == nil then
      log.err("%s/%s: %s", dir_of(rule), f.name, err)
      return NOK
    end
    if #s.diffs > 0 then
      for _, d in ipairs(s.diffs) do log.err("%s: %s", s.path, d) end
      return NOK
    end
    if args.bool(rule[f.absent]) then
      log.info("%s: absent", s.path)
    else
      log.info("%s: %s", s.path, table.concat(rule[f.key], " "))
    end
    return OK
  end)
end

function obj.fixable(rule)
  return OK
end

local function fix_file(rule, f)
  local s, err = inspect(rule, f)
  if s == nil then
    log.err("%s/%s: %s", dir_of(rule), f.name, err)
    return NOK
  end
  if #s.diffs == 0 then return OK end
  if args.bool(rule.backup) and s.exists then
    local ok
    ok, err = backup.save(s.path)
    if not ok then
      log.err("%s: backup: %s", s.path, err)
      return NOK
    end
  end
  if args.bool(rule[f.absent]) then
    local ok
    ok, err = pcall(fs.remove, s.path)
    if not ok then
      log.err("%s: %s", s.path, tostring(err))
      return NOK
    end
    log.info("%s: exists, target: absent, fixed", s.path)
    return OK
  end
  local content = text.join(s.out)
  if not s.exists then
    local uid, gid
    uid, gid, err = owners(rule)
    if uid == nil then
      log.err("%s: %s", s.path, err)
      return NOK
    end
    if uid < 0 then uid = 0 end
    if gid < 0 then gid = 0 end
    local st = fs.stat(dir_of(rule))
    if st == nil or st.type ~= "dir" then
      log.err("%s: the directory %s does not exist", s.path, dir_of(rule))
      return NOK
    end
    local ok
    ok, err = pcall(fs.write, s.path, content, { mode = rule.mode and fs.mode(rule.mode) or "0600", uid = uid, gid = gid })
    if not ok then
      log.err("%s: %s", s.path, tostring(err))
      return NOK
    end
    for _, d in ipairs(s.diffs) do log.info("%s: %s, fixed", s.path, d) end
    return OK
  end
  local ret = OK
  if text.join(s.lines) ~= content then
    local ok
    ok, err = pcall(fs.write, s.path, content)
    if not ok then
      log.err("%s: %s", s.path, tostring(err))
      return NOK
    end
  end
  for _, d in ipairs(s.attrs or {}) do
    local ok
    if d.what == "mode" then
      ok, err = pcall(fs.chmod, s.path, d.value)
    elseif d.what == "owner" then
      ok, err = pcall(fs.chown, s.path, d.value, -1)
    else
      ok, err = pcall(fs.chown, s.path, -1, d.value)
    end
    if not ok then
      log.err("%s: %s: %s", s.path, d.msg, tostring(err))
      ret = NOK
    end
  end
  for _, d in ipairs(s.diffs) do log.info("%s: %s, fixed", s.path, d) end
  return ret
end

function obj.fix(rule)
  rule = norm(rule)
  return each(rule, function(f) return fix_file(rule, f) end)
end

-- The tests.

local ACCOUNTS = {
  ["/etc/passwd"] = "root:x:0:0:root:/root:/bin/bash\nalice:x:1000:1000::/home/alice:/bin/sh\n",
  ["/etc/group"] = "root:x:0:\ncrontab:x:107:\nalice:x:1000:\n",
}
local function files(extra)
  local f = {}
  for k, v in pairs(ACCOUNTS) do f[k] = v end
  for k, v in pairs(extra or {}) do f[k] = v end
  return f
end

local HARDENED = { allow = { "root" }, deny_absent = true, mode = "0600", owner = "root", group = "root" }

obj.tests = {
  {
    name = "hardened: cron.allow root only, mode 0600, no cron.deny",
    files = files({ ["/etc/cron.allow"] = { content = "root\n", mode = "0600" } }),
    rule = HARDENED, want = OK,
    want_out = { "/etc/cron.allow: root", "/etc/cron.deny: absent" },
  },
  {
    name = "hardened: nothing set",
    files = files(),
    rule = HARDENED, want = NOK,
    want_out = { "/etc/cron.allow: absent, target: present", "/etc/cron.allow: root not listed" },
  },
  {
    name = "hardened: cron.deny exists",
    files = files({ ["/etc/cron.allow"] = { content = "root\n", mode = "0600" }, ["/etc/cron.deny"] = "" }),
    rule = HARDENED, want = NOK, want_out = "/etc/cron.deny: exists, target: absent",
  },
  {
    name = "hardened: another user allowed, the mode and owner differ",
    files = files({ ["/etc/cron.allow"] = { content = "root\nalice\n", mode = "0644", gid = 107 } }),
    rule = HARDENED, want = NOK,
    want_out = { "/etc/cron.allow: alice listed", "mode is 0644, target: 0600", "gid is 107, target: 0" },
  },
  {
    name = "not exclusive: another user kept",
    files = files({ ["/etc/cron.allow"] = "# allowed\nroot\nalice\n" }),
    rule = { allow = "root", exclusive = false }, want = OK,
  },
  {
    name = "comments and blank lines are no users",
    files = files({ ["/etc/cron.allow"] = "# allowed users\n\n  root  \n" }),
    rule = { allow = { "root" } }, want = OK,
  },
  {
    name = "a deny list",
    files = files({ ["/etc/cron.deny"] = "alice\n" }),
    rule = { deny = "alice,bob", allow_absent = true }, want = NOK,
    want_out = "/etc/cron.deny: bob not listed",
  },
  {
    name = "another directory",
    files = files({ ["/etc/cron.d/cron.allow"] = "root\n" }),
    rule = { allow = { "root" }, dir = "/etc/cron.d/" }, want = OK,
    want_out = "/etc/cron.d/cron.allow: root",
  },
  {
    name = "cron.allow is a directory",
    files = files({ ["/etc/cron.allow"] = { type = "dir" } }),
    rule = { allow = { "root" } }, want = NOK, want_out = "is not a regular file",
  },
  {
    name = "an unknown owner",
    files = files({ ["/etc/cron.allow"] = "root\n" }),
    rule = { allow = { "root" }, owner = "nobody" }, want = NOK, want_out = "the user nobody does not exist",
  },
  {
    name = "busybox crontab noted",
    files = files({ ["/usr/bin/crontab"] = { type = "link", target = "/bin/busybox" }, ["/etc/cron.allow"] = "root\n" }),
    paths = { crontab = "/usr/bin/crontab" },
    rule = { allow = { "root" } }, want = OK, want_out = "the crontab of busybox reads neither",
  },
  {
    name = "a check changes nothing",
    files = files({ ["/etc/cron.deny"] = "" }),
    rule = HARDENED, want = NOK,
    want_files = { ["/etc/cron.deny"] = "", ["/etc/cron.allow"] = false },
  },

  -- fix
  {
    name = "fix: hardened from nothing",
    action = "fix", files = files({ ["/etc/cron.deny"] = "alice\n" }),
    rule = HARDENED, want = OK,
    want_files = {
      ["/etc/cron.allow"] = { content = "root\n", mode = "0600", uid = 0, gid = 0 },
      ["/etc/cron.deny"] = false,
    },
    want_out = { "/etc/cron.deny: exists, target: absent, fixed", "/etc/cron.allow: absent, target: present, fixed" },
  },
  {
    name = "fix: a file created mode 0600 by default",
    action = "fix", files = files(),
    rule = { deny = { "alice" } }, want = OK,
    want_files = { ["/etc/cron.deny"] = { content = "alice\n", mode = "0600", uid = 0, gid = 0 } },
  },
  {
    name = "fix: a file created with the mode and group given",
    action = "fix", files = files(),
    rule = { allow = { "root", "alice" }, mode = "640", group = "crontab" }, want = OK,
    want_files = { ["/etc/cron.allow"] = { content = "root\nalice\n", mode = "0640", uid = 0, gid = 107 } },
  },
  {
    name = "fix: other users removed, comments kept, mode and owner set",
    action = "fix",
    files = files({ ["/etc/cron.allow"] = { content = "# allowed\nalice\nroot\n\nbob\n", mode = "0644", uid = 1000, gid = 107 } }),
    rule = HARDENED, want = OK,
    want_files = { ["/etc/cron.allow"] = { content = "# allowed\nroot\n\n", mode = "0600", uid = 0, gid = 0 } },
  },
  {
    name = "fix: a user added, not exclusive",
    action = "fix",
    files = files({ ["/etc/cron.allow"] = { content = "alice\n", mode = "0640" } }),
    rule = { allow = { "root" }, exclusive = "no" }, want = OK,
    want_files = { ["/etc/cron.allow"] = { content = "alice\nroot\n", mode = "0640" } },
  },
  {
    name = "fix: the mode only",
    action = "fix",
    files = files({ ["/etc/cron.allow"] = { content = "root\n", mode = "0644" } }),
    rule = { allow = { "root" }, mode = "0600" }, want = OK,
    want_files = { ["/etc/cron.allow"] = { content = "root\n", mode = "0600" } },
  },
  {
    name = "fix: a backup",
    action = "fix", env = { OSVC_SESSION_UUID = "s1", OSVC_PATH_VAR = "/var/lib/opensvc" },
    files = files({ ["/etc/cron.deny"] = "alice\n" }),
    rule = { deny_absent = true, backup = true }, want = OK,
    want_files = { ["/etc/cron.deny"] = false, ["/var/lib/opensvc/compliance_backup/s1/etc/cron.deny"] = "alice\n" },
  },
  {
    name = "fix: the directory does not exist",
    action = "fix", files = files(),
    rule = { allow = { "root" }, dir = "/var/adm/cron" }, want = NOK,
    want_out = "the directory /var/adm/cron does not exist",
  },
  {
    name = "fix: nothing to do",
    action = "fix",
    files = files({ ["/etc/cron.allow"] = { content = "root\n", mode = "0600", mtime = 1000 } }),
    rule = HARDENED, want = OK,
    want_files = { ["/etc/cron.allow"] = { content = "root\n", mode = "0600" } },
  },
  {
    name = "fix then check: idempotent, two rules",
    action = "fix",
    files = files({ ["/etc/cron.allow"] = { content = "root\n", mode = "0600" } }),
    rules = { { allow = { "root" }, mode = "0600" }, { deny_absent = true, dir = "/etc" } }, want = OK,
  },

  -- invalid rules
  { name = "invalid: nothing", rule = { mode = "0600" }, want = NOK, want_out = "allow, deny, allow_absent or deny_absent is mandatory" },
  { name = "invalid: allow and allow_absent", rule = { allow = { "root" }, allow_absent = true }, want = NOK, want_out = "allow and allow_absent are exclusive" },
  { name = "invalid: a user", rule = { allow = { "root", "-x" } }, want = NOK, want_out = "invalid user -x in allow" },
  { name = "invalid: a list", rule = { allow = 3 }, want = NOK, want_out = "allow must be a list of users" },
  { name = "invalid: a mode", rule = { allow = { "root" }, mode = "rw" }, want = NOK, want_out = "mode must be octal" },
  { name = "invalid: a dir", rule = { allow = { "root" }, dir = "etc" }, want = NOK, want_out = "dir must be an absolute path" },
  { name = "invalid: an owner", rule = { allow = { "root" }, owner = "a:b" }, want = NOK, want_out = "owner must be a name or an id" },
  { name = "invalid: an unknown argument", rule = { allow = { "root" }, users = { "x" } }, want = NOK, want_out = "unknown argument users" },
  { name = "invalid: a boolean", rule = { deny_absent = "sure" }, want = NOK, want_out = "deny_absent must be a boolean" },
  {
    name = "invalid: a file set by two rules",
    rules = { { allow = { "root" } }, { allow_absent = true, dir = "/etc/" } },
    want = NOK, want_out = "/etc/cron.allow is set by another rule",
  },
}

return obj
