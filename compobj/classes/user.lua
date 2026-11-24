-- user: a local Unix user, as /etc/passwd and /etc/shadow hold it, set
-- with the shadow tools (useradd, usermod, userdel, chpasswd).
local account = require("account")
local af = require("accounts_fix")

local NSSWITCH, PASSWD, SHADOW = "/etc/nsswitch.conf", "/etc/passwd", "/etc/shadow"

-- the users a rule never deletes
local BLACKLIST = {
  "root", "bin", "daemon", "adm", "lp", "sync", "shutdown", "halt", "mail",
  "news", "uucp", "operator", "nobody", "nscd", "vcsa", "pcap", "mailnull",
  "smmsp", "sshd", "rpc", "avahi", "rpcuser", "nfsnobody", "haldaemon",
  "avahi-autoipd", "ntp",
}

local STRINGS = { "shell", "home", "password", "gecos", "check_home" }

local obj = {
  class = "user",
  prefix = "OSVC_COMP_USER_",
  description = [[
* Verify a local system user configuration
* A minus (-) prefix to the user name indicates the user should not exist
* A uid or a gid written as a string of digits, as the former form could, is the integer; an empty shell, home, password or gecos is not checked
]],
  example = {
    user1 = { uid = 1001, gid = 1001, shell = "/bin/ksh", gecos = "a gecos" },
    user2 = { uid = 1002, gid = 1002, shell = "/bin/ksh", gecos = "another gecos" },
  },
  form = {
    desc = "A rule defining a list of Unix users and their properties. Used by the users and group_membership compliance objects.",
    -- a dict of users, keyed by the user name
    format = "dict of dict",
    key = "user",
    inputs = {
      { id = "user", label = "User name", type = "string", mandatory = true,
        help = "The Unix user name." },
      { id = "uid", label = "User id", type = "integer", mandatory = true,
        help = "The Unix uid of this user." },
      { id = "gid", label = "Group id", type = "integer", mandatory = true,
        help = "The Unix principal gid of this user." },
      { id = "shell", label = "Login shell", type = "string",
        help = "The Unix login shell for this user." },
      { id = "home", label = "Home directory", type = "string",
        help = "The Unix home directory full path for this user." },
      { id = "password", label = "Password hash", type = "string",
        help = "The password hash for this user. It is recommended to set it to '!!' or to set initial password to change upon first login. Leave empty to not check nor set the password." },
      { id = "gecos", label = "Gecos", type = "string",
        help = "A one-line comment field describing the user." },
      { id = "check_home", label = "Enforce homedir ownership", type = "string", default = "yes",
        candidates = { "yes", "no" },
        help = "Toggles the user home directory ownership checking." },
    },
  },
}

-- the users of the rules: a user of several rules is the one of the first
-- rule, its empty properties filled by the next ones
local users = af.merger(
  function(entries, name)
    for _, e in ipairs(entries) do
      if e.name == name then return e end
    end
  end,
  function(e, _, u)
    local cur = e.data
    for _, k in ipairs({ "gecos", "shell", "home", "password" }) do
      if (cur[k] or "") == "" then cur[k] = u[k] end
    end
    if cur.check_home ~= "yes" then cur.check_home = u.check_home end
  end)

local function invalid_user(name, u, rule)
  if name == "" then return "name should be in the dict: " .. tostring(json.encode(rule)) end
  local err = account.valid_name(name, true)
  if err ~= nil then return err end
  if type(u) ~= "table" then return string.format("the properties of the user %s are not a dict", name) end
  for _, k in ipairs(STRINGS) do
    if u[k] ~= nil and type(u[k]) ~= "string" then
      return string.format("%s: %s must be a string", name, k)
    end
  end
  for _, k in ipairs({ "uid", "gid" }) do
    if type(u[k]) == "string" and u[k]:find("^%s*%d+%s*$") then u[k] = tonumber(u[k]) end
    if u[k] ~= nil and not af.is_int(u[k]) then
      return string.format("%s: %s must be an integer", name, k)
    end
  end
  if u.password ~= nil then
    err = account.valid_hash(u.password)
    if err ~= nil then return name .. ": " .. err end
  end
  if name:sub(1, 1) ~= "-" then
    if u.uid == nil then return "uid should be in the dict: " .. tostring(json.encode(rule)) end
    if u.gid == nil then return "gid should be in the dict: " .. tostring(json.encode(rule)) end
  end
  return nil
end

function obj.validate(rule)
  if type(rule) ~= "table" then return "a rule is a dict of users" end
  users.start()
  for _, name in ipairs(af.sorted_names(rule)) do
    local err = invalid_user(name, rule[name], rule)
    if err ~= nil then return err end
    local u = {}
    for k, v in pairs(rule[name]) do u[k] = v end
    users.add(name, u)
  end
end

-- entries returns the users of a rule to check or fix.
local function entries(rule)
  return users.take(rule, function(r)
    local l = {}
    for _, name in ipairs(af.sorted_names(r)) do l[#l + 1] = { name = name, data = r[name] } end
    return l
  end)
end

-- load returns the content of /etc/passwd and /etc/shadow, nil when the
-- users are not in the local files.
local function load()
  local ok, err = af.nsswitch_files({ "passwd", "shadow" })
  if not ok then
    if err ~= nil then
      log.err("can't open /etc/nsswitch.conf to check if shadow and password are using files: %s", err)
    end
    log.err("shadow or passwd are not using files (in /etc/nsswitch.conf)")
    return nil
  end
  local shadow, passwd
  shadow, err = fs.read(SHADOW)
  if shadow == nil then
    log.err("can't open %s: %s", SHADOW, err)
    return nil
  end
  passwd, err = fs.read(PASSWD)
  if passwd == nil then
    log.err("can't open %s: %s", PASSWD, err)
    return nil
  end
  return { passwd = passwd, shadow = shadow }
end

-- existence returns the fields of the user in passwd and whether it is as
-- the rule wants it: present, or absent for a name with a "-".
local function existence(name, files)
  local del = name:sub(1, 1) == "-"
  if del then name = name:sub(2) end
  local f = af.entry(files.passwd, name)
  if f ~= nil then
    if del then
      af.verr("user %s exist and should not", name)
      return f, NOK
    end
    return f, OK
  end
  if del then
    af.vinfo("user %s doesn't exist", name)
    return nil, OK
  end
  af.verr("user %s missing in /etc/passwd", name)
  return nil, NOK
end

local function field_id(f, i, what)
  local n = tonumber(f[i] or "")
  if n == nil or n % 1 ~= 0 then
    log.err("invalid %s %q of the user %s in %s", what, tostring(f[i]), f[1], PASSWD)
    return nil
  end
  return n
end

local function check_id(name, u, f, i, what)
  local id = field_id(f, i, what)
  if id == nil then return NOK end
  local want = u[what]
  if id ~= want then
    af.verr("the %s of the user %s is %d and should be %d", what, name, id, want)
    return NOK
  end
  af.vinfo("the %s of the user %s is %d and should be %d", what, name, id, want)
  return OK
end

local function check_field(name, what, have, want)
  if have ~= want then
    af.verr("for the user %s the %s is %s and should be %s", name, what, have, want)
    return NOK
  end
  af.vinfo("for the user %s the %s is %s and should be %s", name, what, have, want)
  return OK
end

local function check_home(name, u, f)
  local home = f[6] or ""
  if fs.stat(home) == nil then
    af.verr("the home dir of the user %s does not exist", name)
    return NOK
  end
  return check_field(name, "home dir", home, u.home)
end

local function check_home_owner(name, u, f)
  local home = f[6] or ""
  local st, err = fs.stat(home)
  if st == nil then
    log.err("stat %s: %s", home, err or "no such file or directory")
    return NOK
  end
  if st.uid ~= u.uid then
    af.verr("the home dir of the user %s is owned be the uid %d and should be owned be the uid %d", name, st.uid, u.uid)
    return NOK
  end
  af.vinfo("the home dir of the user %s is owned be the uid %d and should be owned be the uid %d", name, st.uid, u.uid)
  return OK
end

local function check_hash(name, u, files)
  local f = af.entry(files.shadow, name, 3)
  if f == nil then
    af.verr("hash of the password for the user %s not found in /etc/shadow", name)
    return NOK
  end
  if f[2] == u.password then
    af.vinfo("for the user %s the hash of the password match expected value", name)
    return OK
  end
  af.verr("for the user %s the hash of the password doesn't match expected value", name)
  return NOK
end

local function nonempty(s) return s ~= nil and s ~= "" end

local function merge(a, b)
  if a == NOK or b == NOK then return NOK end
  if a == OK or b == OK then return OK end
  return NA
end

local function check_user(name, u, files)
  local f, e = existence(name, files)
  if name:sub(1, 1) == "-" or e == NOK then return e end
  e = merge(e, check_id(name, u, f, 4, "gid"))
  e = merge(e, check_id(name, u, f, 3, "uid"))
  if nonempty(u.shell) then e = merge(e, check_field(name, "shell", f[7] or "", u.shell)) end
  if nonempty(u.home) then e = merge(e, check_home(name, u, f)) end
  if u.check_home == "yes" then e = merge(e, check_home_owner(name, u, f)) end
  if nonempty(u.password) then e = merge(e, check_hash(name, u, files)) end
  if nonempty(u.gecos) then e = merge(e, check_field(name, "gecos", f[5] or "", u.gecos)) end
  return e
end

local loaded

function obj.check(rule)
  if loaded == nil then loaded = load() or false end
  if not loaded then return NOK end
  local e = NA
  for _, entry in ipairs(entries(rule)) do
    e = merge(e, check_user(entry.name, entry.data, loaded))
  end
  return e
end

function obj.fixable(rule)
  return NA
end

-- change runs an account command, the error logged with msg, the success
-- with done.
local function change(argv, opts, errfmt, done, ...)
  local ok, out = af.run(argv, opts)
  if not ok then
    log.err(errfmt, out)
    return NOK
  end
  log.info(done, ...)
  return OK
end

local function contains(list, v)
  for _, x in ipairs(list) do
    if x == v then return true end
  end
  return false
end

local function fix_del(name)
  if contains(BLACKLIST, name) then
    log.err("cowardly refusing to delete user: %s", name)
    return NOK
  end
  return change({ "userdel", name }, nil, "%s", "delete user %s", name)
end

local function fix_add(name, u)
  local argv = { "useradd", "-u", string.format("%d", u.uid), "-g", string.format("%d", u.gid) }
  if nonempty(u.home) then
    for _, a in ipairs({ "--home", u.home, "--create-home" }) do argv[#argv + 1] = a end
  end
  argv[#argv + 1] = name
  return change(argv, nil, "%s", "add user %s", name)
end

local function fix_home(name, u)
  local ok, err = pcall(fs.mkdir, u.home, "0755")
  if not ok then
    log.err("%s", err)
    return NOK
  end
  if fs.stat("/etc/skel") ~= nil then
    -- the content of the skeleton, its dot files included: no shell
    -- expands a '*' here
    local cok, out = af.run({ "cp", "-R", "/etc/skel/.", u.home })
    if not cok then log.err("%s", out) end
  end
  local mok, out = af.run({ "usermod", "-d", u.home, name })
  if not mok then log.err("%s", out) end
  log.info("set the home dir of the user %s to %s", name, u.home)
  return OK
end

local function fix_home_owner(name, u, f)
  local ok, err = pcall(fs.chown, f[6] or "", u.uid, -1)
  if not ok then
    log.err("%s", err)
    return NOK
  end
  log.info("set the user %s as the owner of his home directory", name)
  return OK
end

local function fix_user(name, u)
  local files = load()
  if files == nil then return NOK end
  if name:sub(1, 1) == "-" then
    local _, e = existence(name, files)
    if e == NOK then return fix_del(name:sub(2)) end
    return OK
  end
  local f, e = existence(name, files)
  if e == NOK then
    if fix_add(name, u) == NOK then return NOK end
    files = load()
    if files == nil then return NOK end
    f = af.entry(files.passwd, name)
    if f == nil then
      log.err("user %s missing in /etc/passwd after its creation", name)
      return NOK
    end
  end
  if check_id(name, u, f, 4, "gid") == NOK then
    if change({ "usermod", "-g", string.format("%d", u.gid), name }, nil, "%s",
      "set the primary gid of the user %s to %d", name, u.gid) == NOK then
      return NOK
    end
  end
  if check_id(name, u, f, 3, "uid") == NOK then
    if change({ "usermod", "-u", string.format("%d", u.uid), name }, nil, "%s",
      "set the uid of the user %s to %d", name, u.uid) == NOK then
      return NOK
    end
  end
  if nonempty(u.home) and check_home(name, u, f) == NOK then
    if fix_home(name, u) == NOK then return NOK end
    files = load()
    if files == nil then return NOK end
    f = af.entry(files.passwd, name) or f
  end
  if u.check_home == "yes" and check_home_owner(name, u, f) == NOK then
    if fix_home_owner(name, u, f) == NOK then return NOK end
  end
  if nonempty(u.shell) and check_field(name, "shell", f[7] or "", u.shell) == NOK then
    if change({ "usermod", "-s", u.shell, name }, nil, "%s",
      "set the shell of the user %s to %s", name, u.shell) == NOK then
      return NOK
    end
  end
  if nonempty(u.password) and check_hash(name, u, files) == NOK then
    -- the hash goes to chpasswd on its stdin, never on a command line
    if change({ "chpasswd", "-e" }, { stdin = name .. ":" .. u.password .. "\n" }, "%s",
      "set the password hash of the user %s", name) == NOK then
      return NOK
    end
  end
  if nonempty(u.gecos) and check_field(name, "gecos", f[5] or "", u.gecos) == NOK then
    local ok, out = af.run({ "usermod", "-c", u.gecos, name })
    if not ok then
      log.err("error when trying to change the gecos of the user %s: %s", name, out)
      return NOK
    end
    log.info("set the gecos of the user %s to %s", name, u.gecos)
  end
  return OK
end

function obj.fix(rule)
  local e = NA
  for _, entry in ipairs(entries(rule)) do
    e = merge(e, fix_user(entry.name, entry.data))
  end
  return e
end

local NSS = "passwd:         files systemd\ngroup:          files systemd\nshadow:         files\n"
local PW = "root:x:0:0:root:/root:/bin/bash\n" ..
  "daemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n" ..
  "zozo:x:2000:2000:i am zozo,,,:/home/zozo:/bin/bash\n"
local SH = "root:roothash:19632:0:99999:7:::\ndaemon:*:19576:0:99999:7:::\nzozo:zozohash:19590:0:99999:7:::\n"
local HOME = { type = "dir", uid = 2000, gid = 2000 }

local function files(extra)
  local t = { [NSSWITCH] = NSS, [PASSWD] = PW, [SHADOW] = SH, ["/home/zozo"] = HOME }
  for k, v in pairs(extra or {}) do
    if v == false then t[k] = nil else t[k] = v end
  end
  return t
end

local FULL = { uid = 2000, gid = 2000, shell = "/bin/bash", home = "/home/zozo",
  password = "zozohash", gecos = "i am zozo,,,", check_home = "yes" }

local function full(over)
  local u = {}
  for k, v in pairs(FULL) do u[k] = v end
  for k, v in pairs(over or {}) do u[k] = v end
  return { zozo = u }
end

obj.tests = {
  {
    name = "historical form: a dict of users, the empty fields not checked", files = files(),
    env = { OSVC_COMP_USER_1 = '{"zozo": {"uid": 2000, "gid": 2000, "shell": "", "home": "", "password": "", "gecos": "", "check_home": "yes"}}' },
    want = OK, want_out = "the uid of the user zozo is 2000 and should be 2000",
  },
  {
    name = "historical form: all the fields", files = files(),
    env = { OSVC_COMP_USER_1 = '{"zozo": {"uid": 2000, "gid": 2000, "shell": "/bin/bash", "home": "/home/zozo", "password": "zozohash", "gecos": "i am zozo,,,", "check_home": "no"}}' },
    want = OK,
  },
  {
    name = "historical form: uid and gid strings of digits", files = files(),
    env = { OSVC_COMP_USER_1 = '{"zozo": {"uid": "2000", "gid": " 2000", "check_home": "no"}}' },
    want = OK, want_out = "the gid of the user zozo is 2000 and should be 2000",
  },
  {
    name = "historical form: a user to delete, uid and gid 0 of the empty inputs", files = files(),
    env = { OSVC_COMP_USER_1 = '{"-ghost": {"uid": 0, "gid": 0, "shell": "", "home": "", "password": "", "gecos": "", "check_home": "yes"}}' },
    want = OK,
  },
  {
    name = "historical form: a uid not an integer", files = files(),
    env = { OSVC_COMP_USER_1 = '{"zozo": {"uid": "2000a", "gid": 2000}}' },
    want = NOK, want_out = "zozo: uid must be an integer",
  },
  {
    name = "only the mandatory fields, on target",
    files = files(), rule = { zozo = { uid = 2000, gid = 2000 } }, want = OK,
    want_out = "the uid of the user zozo is 2000 and should be 2000",
  },
  { name = "all the fields, on target", files = files(), rule = full(), want = OK },
  {
    name = "wrong uid", files = files(), rule = full({ uid = 3000, check_home = "no" }), want = NOK,
    want_out = "the uid of the user zozo is 2000 and should be 3000",
  },
  {
    name = "wrong gid", files = files(), rule = full({ gid = 3000, check_home = "no" }), want = NOK,
    want_out = "the gid of the user zozo is 2000 and should be 3000",
  },
  {
    name = "wrong shell", files = files(), rule = full({ shell = "/bin/wrongShell" }), want = NOK,
    want_out = "for the user zozo the shell is /bin/bash and should be /bin/wrongShell",
  },
  {
    name = "wrong home dir", files = files(), rule = full({ home = "/home/wrongHome" }), want = NOK,
    want_out = "the home dir is /home/zozo and should be /home/wrongHome",
  },
  {
    name = "home dir missing", files = { [NSSWITCH] = NSS, [PASSWD] = PW, [SHADOW] = SH },
    rule = full({ check_home = "no" }), want = NOK,
    want_out = "the home dir of the user zozo does not exist",
  },
  {
    name = "wrong password hash", files = files(), rule = full({ password = "wrongHash" }), want = NOK,
    want_out = "the hash of the password doesn't match expected value",
  },
  {
    name = "wrong gecos", files = files(), rule = full({ gecos = "i am a wrong gecos,,," }), want = NOK,
    want_out = "the gecos is i am zozo,,, and should be i am a wrong gecos,,,",
  },
  {
    name = "wrong home dir owner",
    files = files({ ["/home/zozo"] = { type = "dir", uid = 2001 } }), rule = full(), want = NOK,
    want_out = "owned be the uid 2001 and should be owned be the uid 2000",
  },
  {
    name = "a user to delete that exists", files = files(), rule = { ["-zozo"] = {} }, want = NOK,
    want_out = "user zozo exist and should not",
  },
  {
    name = "a user to delete that does not exist", files = files(), rule = { ["-iDontExist"] = {} }, want = OK,
    want_out = "user iDontExist doesn't exist",
  },
  {
    name = "a missing user", files = files(), rule = { zozoadd = { uid = 3000, gid = 3000 } }, want = NOK,
    want_out = "user zozoadd missing in /etc/passwd",
  },
  {
    name = "users not in the local files",
    files = files({ [NSSWITCH] = "passwd: files\nshadow: ldap\n" }),
    rule = { zozo = { uid = 2000, gid = 2000 } }, want = NOK,
    want_out = "shadow or passwd are not using files",
  },
  {
    -- musl has no nsswitch.conf: the local files
    name = "no nsswitch.conf, as on alpine",
    files = files({ [NSSWITCH] = false }), rule = full(), want = OK,
  },
  {
    name = "the rules of a user merge: the first wins, the next fill",
    files = files(),
    rules = { { zozo = { uid = 2000, gid = 2000 } }, { zozo = { uid = 3000, gid = 3000, shell = "/bin/bash" } } },
    want = OK, want_out = "for the user zozo the shell is /bin/bash and should be /bin/bash",
  },
  {
    name = "a user without uid is refused", files = files(),
    rule = { toto = { gid = 10100, check_home = "no" } }, want = NOK, want_out = "uid should be in the dict",
  },
  {
    name = "a user without gid is refused", files = files(),
    rule = { toto = { uid = 10100 } }, want = NOK, want_out = "gid should be in the dict",
  },
  {
    name = "an empty name is refused", files = files(),
    rule = { [""] = { uid = 1, gid = 1 } }, want = NOK, want_out = "name should be in the dict",
  },
  {
    name = "a name read as an option is refused", action = "fix", files = files(),
    rule = { ["--badname"] = {} }, want = NOK, want_out = "invalid user or group name", want_not_ran = "userdel",
  },
  {
    name = "a hash holding a line break is refused", action = "fix", files = files(),
    rule = { zozo = { uid = 2000, gid = 2000, password = "x\nroot:y" } }, want = NOK,
    want_out = "invalid password hash", want_not_ran = "chpasswd",
  },
  { name = "fixable", action = "fixable", files = files(), rule = full(), want = NA },
  {
    name = "fix on target changes nothing", action = "fix", files = files(), rule = full(), want = OK,
    want_not_ran = { "usermod", "useradd", "chpasswd", "userdel" },
  },
  {
    name = "fix the uid and the gid", action = "fix",
    files = files({ [PASSWD] = "zozo:x:2001:2002:i am zozo,,,:/home/zozo:/bin/bash\n" }),
    exec = { ["usermod -g 2000 zozo"] = {}, ["usermod -u 2000 zozo"] = {} },
    rule = { zozo = { uid = 2000, gid = 2000 } }, want = OK,
    want_ran = { "usermod -g 2000 zozo", "usermod -u 2000 zozo" },
  },
  {
    name = "fix the shell", action = "fix",
    files = files({ [PASSWD] = "zozo:x:2000:2000:i am zozo,,,:/home/zozo:/bin/sh\n" }),
    exec = { ["usermod -s /bin/bash zozo"] = {} },
    rule = full(), want = OK, want_ran = { "usermod -s /bin/bash zozo" },
  },
  {
    name = "fix the home dir, from the skeleton", action = "fix",
    files = files({
      [PASSWD] = "zozo:x:2000:2000:i am zozo,,,:/home/wrong:/bin/bash\n",
      ["/home/zozo"] = false, ["/etc/skel/.bashrc"] = "# rc\n",
    }),
    exec = { ["cp -R /etc/skel/. /home/zozo"] = {}, ["usermod -d /home/zozo zozo"] = {} },
    rule = full({ check_home = "no" }), want = OK,
    want_ran = { "cp -R /etc/skel/. /home/zozo", "usermod -d /home/zozo zozo" },
    want_files = { ["/home/zozo"] = { type = "dir" } },
  },
  {
    name = "fix the home dir owner", action = "fix",
    files = files({ ["/home/zozo"] = { type = "dir", uid = 2001 } }),
    rule = full(), want = OK, want_files = { ["/home/zozo"] = { type = "dir", uid = 2000 } },
  },
  {
    name = "fix the password hash through chpasswd", action = "fix",
    files = files({ [SHADOW] = "zozo:oldhash:19590:0:99999:7:::\n" }),
    exec = { ["chpasswd -e"] = {} },
    rule = full(), want = OK, want_ran = { "chpasswd -e" },
    want_stdin = { ["chpasswd -e"] = "zozo:zozohash\n" },
    want_out = "set the password hash of the user zozo",
  },
  {
    name = "fix the gecos", action = "fix",
    files = files({ [PASSWD] = "zozo:x:2000:2000:wrong:/home/zozo:/bin/bash\n" }),
    exec = { ["usermod -c i am zozo,,, zozo"] = {} },
    rule = full(), want = OK, want_ran = { "usermod -c i am zozo,,, zozo" },
  },
  {
    name = "fix a failing usermod", action = "fix",
    files = files({ [PASSWD] = "zozo:x:2000:2000:i am zozo,,,:/home/zozo:/bin/sh\n" }),
    exec = { ["usermod -s /bin/bash zozo"] = { rc = 6, stderr = "usermod: user zozo is locked\n" } },
    rule = full(), want = NOK, want_out = "user zozo is locked",
  },
  {
    name = "fix deletes a user", action = "fix",
    files = files({ [PASSWD] = PW .. "zozobis:x:2001:2001::/home/zozobis:/bin/bash\n" }),
    exec = { ["userdel zozobis"] = {} },
    rule = { ["-zozobis"] = { uid = 1234, shell = "randomShell" } }, want = OK,
    want_ran = { "userdel zozobis" }, want_out = "delete user zozobis",
  },
  {
    name = "fix of a user to delete that does not exist", action = "fix", files = files(),
    rule = { ["-zozobis"] = {} }, want = OK, want_not_ran = "userdel",
  },
  {
    name = "fix refuses to delete a system user", action = "fix", files = files(),
    rule = { ["-daemon"] = {} }, want = NOK,
    want_out = "cowardly refusing to delete user: daemon", want_not_ran = "userdel",
  },
  {
    name = "fix adds a user, then reads it back", action = "fix", files = files(),
    exec = { ["useradd -u 3000 -g 3000 --home /home/zozoadd --create-home zozoadd"] = {
      files = { [PASSWD] = PW .. "zozoadd:x:3000:3000::/home/zozoadd:/bin/sh\n",
                ["/home/zozoadd"] = { type = "dir", uid = 3000, gid = 3000 } } } },
    rule = { zozoadd = { uid = 3000, gid = 3000, home = "/home/zozoadd" } }, want = OK,
    want_ran = { "useradd -u 3000 -g 3000 --home /home/zozoadd --create-home zozoadd" },
    want_out = "add user zozoadd",
  },
  {
    -- useradd says it did, the user is still missing
    name = "fix adds a user useradd does not create", action = "fix", files = files(),
    exec = { ["useradd -u 3000 -g 3000 --home /home/zozoadd --create-home zozoadd"] = {} },
    rule = { zozoadd = { uid = 3000, gid = 3000, home = "/home/zozoadd" } }, want = NOK,
    want_ran = { "useradd -u 3000 -g 3000 --home /home/zozoadd --create-home zozoadd" },
    want_out = { "add user zozoadd", "user zozoadd missing in /etc/passwd after its creation" },
  },
}

return obj
