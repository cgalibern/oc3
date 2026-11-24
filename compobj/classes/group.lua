-- group: a local Unix group, as /etc/group holds it, set with the shadow
-- tools (groupadd, groupmod, groupdel).
local account = require("account")
local af = require("accounts_fix")

local NSSWITCH, GROUP = "/etc/nsswitch.conf", "/etc/group"

-- the groups a rule never deletes
local BLACKLIST = {
  "root", "bin", "daemon", "sys", "adm", "tty", "disk", "lp", "mem", "kmem",
  "wheel", "mail", "uucp", "man", "games", "gopher", "video", "dip", "ftp",
  "lock", "audio", "nobody", "users", "utmp", "utempter", "floppy", "vcsa",
  "cdrom", "tape", "dialout", "saslauth", "postdrop", "postfix", "sshd",
  "opensvc", "mailnull", "smmsp", "slocate", "rpc", "rpcuser", "nfsnobody",
  "tcpdump", "ntp",
}

local obj = {
  class = "group",
  prefix = "OSVC_COMP_GROUP_",
  description = [[
* Verify a local system group configuration
* A minus (-) prefix to the group name indicates the user should not exist
* A gid written as a string of digits, as the former form could, is the integer
]],
  example = { group1 = { gid = 1000 }, group2 = { gid = 2000 } },
  form = {
    desc = "A rule defining a list of Unix groups and their properties. Used by the groups compliance objects.",
    -- a dict of groups, keyed by the group name
    format = "dict of dict",
    key = "group",
    inputs = {
      { id = "group", label = "Group name", type = "string", mandatory = true,
        help = "The Unix group name." },
      { id = "gid", label = "Group id", type = "integer",
        help = "The Unix gid of this group." },
    },
  },
}

-- the groups of the rules: the rule of a group, or of its deletion, the
-- next rules naming it replace
local groups = af.merger(
  function(entries, name)
    for _, e in ipairs(entries) do
      if e.name == name or e.name == "-" .. name or "-" .. e.name == name then return e end
    end
  end,
  function(e, name, g)
    e.name = name
    e.data = g
  end)

function obj.validate(rule)
  if type(rule) ~= "table" then return "a rule is a dict of groups" end
  groups.start()
  for _, name in ipairs(af.sorted_names(rule)) do
    local g = rule[name]
    if name == "" then return "group should be in the dict: " .. tostring(json.encode(rule)) end
    local err = account.valid_name(name, true)
    if err ~= nil then return err end
    if type(g) ~= "table" then return string.format("the properties of the group %s are not a dict", name) end
    if type(g.gid) == "string" and g.gid:find("^%s*%d+%s*$") then g.gid = tonumber(g.gid) end
    if g.gid ~= nil and not af.is_int(g.gid) then return string.format("%s: gid must be an integer", name) end
    if g.gid == nil and name:sub(1, 1) ~= "-" then
      return "gid should be in the dict: " .. tostring(json.encode(rule))
    end
    groups.add(name, { gid = g.gid })
  end
end

local function entries(rule)
  return groups.take(rule, function(r)
    local l = {}
    for _, name in ipairs(af.sorted_names(r)) do l[#l + 1] = { name = name, data = r[name] } end
    return l
  end)
end

-- load returns the content of /etc/group, nil when the groups are not in
-- the local files.
local function load()
  local ok, err = af.nsswitch_files({ "group" }, true)
  if not ok then
    if err ~= nil then
      log.err("can't open /etc/nsswitch.conf to check if group file are using files: %s", err)
    end
    log.err("group is not using files (in /etc/nsswitch.conf)")
    return nil
  end
  local content = fs.read(GROUP)
  if content == nil then
    log.err("can't open %s", GROUP)
    return nil
  end
  return content
end

-- gid returns the gid of the group in the content of /etc/group, nil for
-- a missing group.
local function gid(content, name)
  local f = af.entry(content, name)
  if f == nil then return nil end
  local n = tonumber(f[3] or "")
  if n == nil or n % 1 ~= 0 then
    log.err("can't convert gid from /etc/group to int: %q", tostring(f[3]))
    return 0
  end
  return n
end

local function check_group(content, name, g)
  if name:sub(1, 1) == "-" then
    name = name:sub(2)
    if gid(content, name) == nil then
      af.vinfo("group %s does not exist and should not exist", name)
      return OK
    end
    af.verr("group %s does exist and should not exist", name)
    return NOK
  end
  local have = gid(content, name)
  if have == nil then
    af.verr("group %s does not exist and should exist", name)
    return NOK
  end
  if have ~= g.gid then
    af.verr("the gid of the group %s is %d and should be %d", name, have, g.gid)
    return NOK
  end
  af.vinfo("the gid of the group %s is %d and should be %d", name, have, g.gid)
  return OK
end

local function merge(a, b)
  if a == NOK or b == NOK then return NOK end
  if a == OK or b == OK then return OK end
  return NA
end

local loaded

function obj.check(rule)
  if loaded == nil then loaded = load() or false end
  if not loaded then return NOK end
  local e = NA
  for _, entry in ipairs(entries(rule)) do
    e = merge(e, check_group(loaded, entry.name, entry.data))
  end
  return e
end

function obj.fixable(rule)
  return NA
end

local function run(argv, done, ...)
  local ok, out = af.run(argv)
  if not ok then
    log.err("%s", out)
    return NOK
  end
  log.info(done, ...)
  return OK
end

local function fix_group(content, name, g)
  if name:sub(1, 1) == "-" then
    name = name:sub(2)
    for _, b in ipairs(BLACKLIST) do
      if b == name then
        log.err("cowardly refusing to delete group %s", name)
        return NOK
      end
    end
    return run({ "groupdel", name }, "delete the group %s", name)
  end
  if gid(content, name) == nil then
    return run({ "groupadd", "-g", string.format("%d", g.gid), name }, "add the group %s", name)
  end
  return run({ "groupmod", "-g", string.format("%d", g.gid), name },
    "changing the gid of the group %s to %d", name, g.gid)
end

function obj.fix(rule)
  if loaded == nil then loaded = load() or false end
  if not loaded then return NOK end
  local e = NA
  for _, entry in ipairs(entries(rule)) do
    if check_group(loaded, entry.name, entry.data) == NOK then
      e = merge(e, fix_group(loaded, entry.name, entry.data))
    else
      e = merge(e, OK)
    end
  end
  return e
end

local NSS = "passwd:         files systemd\ngroup:          files systemd\nshadow:         files\n"
local GRP = "root:x:0:\ndaemon:x:1:\nbin:x:2:\nsys:x:3:\nadm:x:4:syslog,rmeopk\ntty:x:5:\nzozoGroup:x:1111\ndisk:x:6:\nlp:x:7:\n"

local function files(content, nss)
  return { [NSSWITCH] = nss or NSS, [GROUP] = content or GRP }
end

obj.tests = {
  {
    name = "historical form: a dict of groups, the gid an integer", files = files(),
    env = { OSVC_COMP_GROUP_1 = '{"zozoGroup": {"gid": 1111}, "-lp": {"gid": 0}}' },
    want = NOK, want_out = "group lp does exist and should not exist",
  },
  {
    name = "historical form: the gid a string of digits", files = files(),
    env = { OSVC_COMP_GROUP_1 = '{"zozoGroup": {"gid": "1111"}}' }, want = OK,
    want_out = "the gid of the group zozoGroup is 1111 and should be 1111",
  },
  {
    name = "historical form: fix with a gid string", action = "fix", files = files(),
    exec = { ["groupadd -g 1234 app"] = {} },
    env = { OSVC_COMP_GROUP_1 = '{"app": {"gid": "1234"}}' }, want = OK, want_ran = { "groupadd -g 1234 app" },
  },
  {
    name = "historical form: a gid not an integer", files = files(),
    env = { OSVC_COMP_GROUP_1 = '{"app": {"gid": "12a"}}' }, want = NOK, want_out = "app: gid must be an integer",
  },
  {
    name = "a group present with its gid", files = files(),
    rule = { zozoGroup = { gid = 1111 } }, want = OK,
    want_out = "the gid of the group zozoGroup is 1111 and should be 1111",
  },
  {
    name = "a group present with another gid", files = files(),
    rule = { zozoGroup = { gid = 2222 } }, want = NOK,
    want_out = "the gid of the group zozoGroup is 1111 and should be 2222",
  },
  {
    name = "a missing group, its gid used by another", files = files(),
    rule = { WrongGroup = { gid = 1111 } }, want = NOK,
    want_out = "group WrongGroup does not exist and should exist",
  },
  {
    name = "a group to delete that does not exist", files = files(),
    rule = { ["-notPresent"] = {} }, want = OK,
    want_out = "group notPresent does not exist and should not exist",
  },
  {
    name = "a group to delete that exists", files = files(),
    rule = { ["-zozoGroup"] = {} }, want = NOK,
    want_out = "group zozoGroup does exist and should not exist",
  },
  {
    name = "groups in the local files after another source",
    files = files(nil, "passwd: files\ngroup: ldap files\n"),
    rule = { zozoGroup = { gid = 1111 } }, want = OK,
  },
  {
    name = "groups not in the local files",
    files = files(nil, "passwd: files\ngroup: ldap\ngroup: files\n"),
    rule = { zozoGroup = { gid = 1111 } }, want = NOK,
    want_out = "group is not using files",
  },
  {
    name = "the last rule of a group wins, a deletion included", files = files(),
    rules = { { groupA = { gid = 1000 } }, { ["-groupA"] = {} } }, want = OK,
    want_out = "group groupA does not exist and should not exist",
  },
  {
    name = "the last rule of a group wins", files = files(),
    rules = { { zozoGroup = { gid = 2000 } }, { zozoGroup = { gid = 1111 } } }, want = OK,
  },
  {
    name = "a group without gid is refused", files = files(),
    rule = { zozo = {} }, want = NOK, want_out = "gid should be in the dict",
  },
  {
    name = "an empty name is refused", files = files(),
    rule = { [""] = { gid = 3000 } }, want = NOK, want_out = "group should be in the dict",
  },
  {
    name = "a gid string not of digits is refused", files = files(),
    rule = { zozo = { gid = "1000x" } }, want = NOK, want_out = "gid must be an integer",
  },
  {
    name = "a name read as an option is refused", action = "fix", files = files(),
    rule = { ["-g0"] = { gid = 0 }, ["--help"] = {} }, want = NOK,
    want_out = "invalid user or group name", want_not_ran = "groupdel",
  },
  { name = "fixable", action = "fixable", files = files(), rule = { zozoGroup = { gid = 1111 } }, want = NA },
  {
    name = "fix deletes a group", action = "fix", files = files(),
    exec = { ["groupdel zozoGroup"] = {} },
    rule = { ["-zozoGroup"] = { gid = 1111 } }, want = OK,
    want_ran = { "groupdel zozoGroup" }, want_out = "delete the group zozoGroup",
  },
  {
    name = "fix adds a group", action = "fix", files = files("root:x:0:\n"),
    exec = { ["groupadd -g 1111 zozoGroup"] = {} },
    rule = { zozoGroup = { gid = 1111 } }, want = OK,
    want_ran = { "groupadd -g 1111 zozoGroup" }, want_out = "add the group zozoGroup",
  },
  {
    name = "fix changes the gid", action = "fix", files = files("zozoGroup:x:2222:\n"),
    exec = { ["groupmod -g 1111 zozoGroup"] = {} },
    rule = { zozoGroup = { gid = 1111 } }, want = OK,
    want_ran = { "groupmod -g 1111 zozoGroup" },
    want_out = "changing the gid of the group zozoGroup to 1111",
  },
  {
    name = "fix refuses to delete a system group", action = "fix", files = files(),
    rule = { ["-daemon"] = {} }, want = NOK,
    want_out = "cowardly refusing to delete group daemon", want_not_ran = "groupdel",
  },
  {
    name = "fix on target changes nothing", action = "fix", files = files(),
    rule = { zozoGroup = { gid = 1111 }, ["-notPresent"] = {} }, want = OK,
    want_not_ran = { "groupadd", "groupmod", "groupdel" },
  },
  {
    name = "fix with a failing groupadd", action = "fix", files = files("root:x:0:\n"),
    exec = { ["groupadd -g 0 newgroup"] = { rc = 4, stderr = "groupadd: GID '0' already exists\n" } },
    rule = { newgroup = { gid = 0 } }, want = NOK, want_out = "GID '0' already exists",
  },
}

return obj
