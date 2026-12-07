-- group_membership: the users members of a Unix group, as the name
-- service switch resolves them (getent, id), set with usermod and gpasswd.
local text = require("text")
local account = require("account")
local af = require("accounts_fix")

local obj = {
  class = "group_membership",
  prefix = "OSVC_COMP_GROUPMEMBERSHIP_",
  description = [[
* Verify a local system group configuration
* A minus (-) prefix to the group members name indicates the user should not exist
* The spaces around the member names are trimmed, the empty names dropped, as the comma-separated list of the former form gave them
]],
  example = {
    tibco = { members = { "tibco", "tibco1" } },
    tibco1 = { members = { "tibco1" } },
  },
  form = {
    desc = "A rule defining a list of Unix groups and their user membership. The referenced users and groups must exist.",
    -- a dict of groups, keyed by the group name
    format = "dict of dict",
    key = "group",
    inputs = {
      { id = "group", label = "Group name", type = "string", mandatory = true,
        help = "The Unix group name." },
      { id = "members", label = "Group members", type = "list of string",
        help = "A comma-separed list of Unix user names members of this group." },
    },
  },
}

-- the groups of the rules: the next rules naming a group replace its
-- members
local groups = af.merger(
  function(entries, name)
    for _, e in ipairs(entries) do
      if e.name == name then return e end
    end
  end,
  function(e, _, g) e.data = g end)

local function is_list(t)
  local n = 0
  for _ in pairs(t) do n = n + 1 end
  return n == #t
end

function obj.validate(rule)
  if type(rule) ~= "table" then return "a rule is a dict of groups" end
  groups.start()
  for _, name in ipairs(af.sorted_names(rule)) do
    local g = rule[name]
    if name == "" then return "group should be in the dict: " .. tostring(json.encode(rule)) end
    local err = account.valid_name(name, false)
    if err ~= nil then return err end
    if type(g) ~= "table" then return string.format("the properties of the group %s are not a dict", name) end
    local members = g.members or {}
    if type(members) ~= "table" or not is_list(members) then
      return string.format("%s: members must be a list of user names", name)
    end
    local l = {}
    for _, m in ipairs(members) do
      if type(m) == "string" then m = text.trim(m) end
      if m ~= "" then
        err = account.valid_name(m, true)
        if err ~= nil then return err end
        l[#l + 1] = m
      end
    end
    groups.add(name, { members = l })
  end
end

local function entries(rule)
  return groups.take(rule, function(r)
    local l = {}
    for _, name in ipairs(af.sorted_names(r)) do
      l[#l + 1] = { name = name, data = { members = r[name].members or {} } }
    end
    return l
  end)
end

local function strip(member)
  if member:sub(1, 1) == "-" then return member:sub(2), true end
  return member, false
end

-- primary_group returns the name of the primary group of the user.
local function primary_group(user)
  local r = cmd.read({ "id", "-gn", user })
  if r.rc ~= 0 then
    return nil, string.format("exit status %d: %s", r.rc, text.trim(r.stdout .. r.stderr))
  end
  return text.trim(r.stdout)
end

-- members_exist logs the members of the rule the system does not know.
local function members_exist(members)
  local missing = false
  for _, member in ipairs(members) do
    local u, err = account.user((strip(member)))
    if err ~= nil then
      log.err("error when trying to look if user %s exist: %s", member, err)
      return NOK
    end
    if u == nil then
      log.err("user %s is missing in the os", member)
      missing = true
    end
  end
  if missing then return NOK end
  return OK
end

local function check_member(current, member, group)
  local del
  member, del = strip(member)
  local primary, err = primary_group(member)
  if primary == nil then
    log.err("%s", err)
    return false
  end
  if primary == group then
    if del then
      af.verr("user %s has the group %s as primary group and should not be present in the group", member, group)
      return false
    end
    af.vinfo("user %s has the group %s as primary group and should be present in the group", member, group)
    return true
  end
  if text.contains(current, member) then
    if del then
      af.verr("user %s is present in the group %s and should not be present", member, group)
      return false
    end
    af.vinfo("user %s is present in the group %s and should be present", member, group)
    return true
  end
  if del then
    af.vinfo("user %s is not present in the group %s and should not be present", member, group)
    return true
  end
  af.verr("user %s is not present in the group %s and should be present", member, group)
  return false
end

local function merge(a, b)
  if a == NOK or b == NOK then return NOK end
  if a == OK or b == OK then return OK end
  return NA
end

local function check_group(group, members)
  local g, err = account.group(group)
  if err ~= nil then
    log.err("can't check if group exist: %s", err)
    return NOK
  end
  if g == nil then
    af.vinfo("group Membership: the group %s does not exist, in this case the rule is considered as on target", group)
    return OK
  end
  if members_exist(members) == NOK then return NOK end
  local e = OK
  for _, member in ipairs(members) do
    if not check_member(g.members, member, group) then e = NOK end
  end
  return e
end

function obj.check(rule)
  local e = NA
  for _, entry in ipairs(entries(rule)) do
    e = merge(e, check_group(entry.name, entry.data.members))
  end
  return e
end

function obj.fixable(rule)
  return NA
end

local function fix_member(member, group)
  local user, del = strip(member)
  if not del then
    local ok, out = af.run({ "usermod", "-aG", group, user })
    if not ok then
      log.err("can't add the user %s to the group %s :%s", user, group, out)
      return NOK
    end
    log.info("adding the user %s to the group %s", user, group)
    return OK
  end
  local primary = primary_group(user)
  if primary == nil then
    log.err("can't read primary group for the user %s", user)
    return NOK
  end
  if primary == group then
    log.err("user %s has the group %s as primary group, cowardly refusing to del the user from its primary group", user, group)
    return NOK
  end
  local ok, out = af.run({ "gpasswd", "-d", user, group })
  if not ok then
    log.err("error when trying to del the user %s from the group %s :%s", user, group, out)
    return NOK
  end
  log.info("removing the user %s from the group %s", user, group)
  return OK
end

local function fix_group(group, members)
  local g, err = account.group(group)
  if err ~= nil then
    log.err("can't check if group %s exist :%s", group, err)
    return NOK
  end
  if g == nil then return OK end
  if members_exist(members) == NOK then return NOK end
  local e = OK
  for _, member in ipairs(members) do
    if not check_member(g.members, member, group) then
      e = merge(e, fix_member(member, group))
    end
  end
  return e
end

function obj.fix(rule)
  local e = NA
  for _, entry in ipairs(entries(rule)) do
    e = merge(e, fix_group(entry.name, entry.data.members))
  end
  return e
end

-- host returns the answers of getent and id on a host of these passwd and
-- group files, the names of absent ("passwd:name", "group:name") unknown.
local PASSWD = [[
kernoops:x:113:65534:Kernel Oops Tracking Daemon,,,:/:/usr/sbin/nologin
zozo:x:2000:2000:ircd:/run/ircd:/usr/sbin/nologin
user1:x:2001:15:ircd:/run/ircd:/usr/sbin/nologin
user2:x:2002:15:ircd:/run/ircd:/usr/sbin/nologin
user3:x:2003:15:ircd:/run/ircd:/usr/sbin/nologin
user4:x:2004:15:ircd:/run/ircd:/usr/sbin/nologin
]]
local GROUP = [[
kmem:x:15:
fax:x:21:
cdrom:x:24:zozo
zozoPrimaryGroup:x:2000:user1,user2
]]

local function host(absent, extra)
  local exec, names = {}, {}
  for _, line in ipairs(text.lines(GROUP)) do
    local f = text.split(line, ":")
    exec["getent group " .. f[1]] = { stdout = line .. "\n" }
    names[f[3]] = f[1]
  end
  for _, line in ipairs(text.lines(PASSWD)) do
    local f = text.split(line, ":")
    exec["getent passwd " .. f[1]] = { stdout = line .. "\n" }
    exec["id -gn " .. f[1]] = { stdout = (names[f[4]] or f[4]) .. "\n" }
  end
  for _, a in ipairs(absent or {}) do
    local db, name = a:match("^(%a+):(.*)$")
    exec["getent " .. db .. " " .. name] = { rc = 2 }
  end
  for k, v in pairs(extra or {}) do exec[k] = v end
  return exec
end

obj.tests = {
  {
    name = "historical form: members split on commas, with spaces", exec = host(),
    env = { OSVC_COMP_GROUPMEMBERSHIP_1 = '{"zozoPrimaryGroup": {"members": ["user1", " user2", " -user3 "]}}' },
    want = OK, want_out = "user user2 is present in the group zozoPrimaryGroup and should be present",
  },
  {
    name = "historical form: an empty members input", exec = host(),
    env = { OSVC_COMP_GROUPMEMBERSHIP_1 = '{"zozoPrimaryGroup": {"members": [""]}}' }, want = OK,
  },
  {
    name = "a group that does not exist is on target", exec = host({ "group:iAmNotPresent" }),
    rule = { iAmNotPresent = { members = { "user1" } } }, want = OK,
    want_out = "the group iAmNotPresent does not exist, in this case the rule is considered as on target",
  },
  { name = "a group with no member in the rule", exec = host(), rule = { fax = {} }, want = OK },
  {
    name = "members present as secondary group", exec = host(),
    rule = { zozoPrimaryGroup = { members = { "user1", "user2" } } }, want = OK,
    want_out = "user user1 is present in the group zozoPrimaryGroup and should be present",
  },
  {
    name = "members present as secondary and primary group", exec = host(),
    rule = { zozoPrimaryGroup = { members = { "user1", "zozo", "user2" } } }, want = OK,
    want_out = "user zozo has the group zozoPrimaryGroup as primary group and should be present in the group",
  },
  {
    name = "members to remove that are not present", exec = host(),
    rule = { zozoPrimaryGroup = { members = { "-user3", "-user4" } } }, want = OK,
    want_out = "user user3 is not present in the group zozoPrimaryGroup and should not be present",
  },
  {
    name = "a member missing", exec = host(),
    rule = { zozoPrimaryGroup = { members = { "user3", "user2" } } }, want = NOK,
    want_out = "user user3 is not present in the group zozoPrimaryGroup and should be present",
  },
  {
    name = "a member to remove present", exec = host(),
    rule = { zozoPrimaryGroup = { members = { "-user3", "-user2" } } }, want = NOK,
    want_out = "user user2 is present in the group zozoPrimaryGroup and should not be present",
  },
  {
    name = "a member to remove has the group as primary group", exec = host(),
    rule = { zozoPrimaryGroup = { members = { "-user3", "-zozo" } } }, want = NOK,
    want_out = "user zozo has the group zozoPrimaryGroup as primary group and should not be present in the group",
  },
  {
    name = "members to add and to remove on target", exec = host(),
    rule = { zozoPrimaryGroup = { members = { "-user3", "zozo", "user2" } } }, want = OK,
  },
  {
    name = "a member unknown to the system", exec = host({ "passwd:lala" }),
    rule = { zozoPrimaryGroup = { members = { "user1", "lala" } } }, want = NOK,
    want_out = "user lala is missing in the os",
  },
  {
    name = "the last rule of a group wins", exec = host(),
    rules = { { zozoPrimaryGroup = { members = { "-user1", "user3" } } }, { zozoPrimaryGroup = { members = { "user1" } } } },
    want = OK,
  },
  {
    name = "an empty group name is refused", exec = host(),
    rule = { [""] = { members = { "user1" } } }, want = NOK, want_out = "group should be in the dict",
  },
  {
    name = "a group to delete is no group name", exec = host(),
    rule = { ["-zozoPrimaryGroup"] = { members = { "user1" } } }, want = NOK,
    want_out = "invalid user or group name",
  },
  {
    name = "a member read as an option is refused", action = "fix", exec = host(),
    rule = { zozoPrimaryGroup = { members = { "--root" } } }, want = NOK,
    want_out = "invalid user or group name", want_not_ran = { "usermod", "gpasswd" },
  },
  {
    name = "members must be a list", exec = host(),
    rule = { zozoPrimaryGroup = { members = "user1,user2" } }, want = NOK,
    want_out = "members must be a list",
  },
  { name = "fixable", action = "fixable", exec = host(), rule = { fax = {} }, want = NA },
  {
    name = "fix on target changes nothing", action = "fix", exec = host(),
    rule = { zozoPrimaryGroup = { members = { "user1", "user2", "-user4" } } }, want = OK,
    want_not_ran = { "usermod", "gpasswd" },
  },
  {
    name = "fix adds the missing members", action = "fix",
    exec = host(nil, { ["usermod -aG zozoPrimaryGroup user3"] = {}, ["usermod -aG zozoPrimaryGroup user4"] = {} }),
    rule = { zozoPrimaryGroup = { members = { "user1", "user3", "user2", "user4", "zozo" } } }, want = OK,
    want_ran = { "usermod -aG zozoPrimaryGroup user3", "usermod -aG zozoPrimaryGroup user4" },
    want_out = "adding the user user3 to the group zozoPrimaryGroup",
  },
  {
    name = "fix removes the members", action = "fix",
    exec = host(nil, { ["gpasswd -d user1 zozoPrimaryGroup"] = {}, ["gpasswd -d user2 zozoPrimaryGroup"] = {} }),
    rule = { zozoPrimaryGroup = { members = { "-user1", "-user3", "-user2", "-user4", "zozo" } } }, want = OK,
    want_ran = { "gpasswd -d user1 zozoPrimaryGroup", "gpasswd -d user2 zozoPrimaryGroup" },
    want_not_ran = { "gpasswd -d user3", "usermod" },
  },
  {
    name = "fix of a group that does not exist", action = "fix", exec = host({ "group:IdontExist" }),
    rule = { IdontExist = { members = { "-user1", "zozo" } } }, want = OK,
    want_not_ran = { "usermod", "gpasswd" },
  },
  {
    name = "fix with members unknown to the system", action = "fix",
    exec = host({ "passwd:lala", "passwd:lolo" }),
    rule = { zozoPrimaryGroup = { members = { "-user1", "lala", "lolo" } } }, want = NOK,
    want_not_ran = { "usermod", "gpasswd" },
  },
  {
    name = "fix refuses to remove a user from its primary group", action = "fix", exec = host(),
    rule = { zozoPrimaryGroup = { members = { "-user4", "-zozo" } } }, want = NOK,
    want_out = "cowardly refusing to del the user from its primary group", want_not_ran = "gpasswd",
  },
  {
    name = "fix with a failing usermod", action = "fix",
    exec = host(nil, { ["usermod -aG zozoPrimaryGroup user3"] = { rc = 6, stderr = "usermod: cannot lock /etc/group\n" } }),
    rule = { zozoPrimaryGroup = { members = { "user3" } } }, want = NOK,
    want_out = "can't add the user user3 to the group zozoPrimaryGroup :exit status 6: usermod: cannot lock /etc/group",
  },
}

return obj
