-- authkey: the ssh public keys a user accepts, in the authorized_keys files
-- sshd reads, the user in the AllowUsers and AllowGroups of sshd_config
-- when they are used, sshd reloaded when its configuration changed.
local text = require("text")
local account = require("account")
local keyval = require("keyval")

local SSHD_CONFIG = "/etc/ssh/sshd_config"

local EXAMPLE_KEY = "ssh-dss AAAAB3NzaC1kc3MAAACBAPiO1jlT+5yrdPLfQ7sYF52NkfCEzT0AUUNIl+14Sbkubqe+TcU7U3taUtiDJ5YOGOzIVFIDGGtwD0AqNHQbvsiS1ywtC5BJ9362FlrpVH4o1nVZPvMxRzz5hgh3HjxqIWqwZDx29qO8Rg1/g1Gm3QYCxqPFn2a5f2AUiYqc1wtxAAAAFQC49iboZGNqssicwUrX6TUrT9H0HQAAAIBo5dNRmTF+Vd/+PI0JUOIzPJiHNKK9rnySlaxSDml9hH2LuDSjYz7BWuNP8UnPOa2pcFA4meDp5u8d5dGOWxkuYO0bLnXwDZuHtDW/ySytjwEaBLPxoqRBAyfyQNlusGsuiqDYRA7j7bS0RxINBxvDw79KdyQhuOn8/lKVG+sjrQAAAIEAoShly/JlGLQxQzPyWADV5RFlaRSPaPvFzcYT3hS+glkVd6yrCbzc30Yc8Ndu4cflQiXSZzRoUMgsy5PzuiH1M8JjwHTGNl8r9OfJpnN/OaAhMpIyA06y1ZZD9iEME3UmthFQoZnfRuE3yxi7bqyXJU4rOq04iyCTpU1UKInPdXQ= testuser"

local obj = {
  class = "authkey",
  aliases = { "authkey_list" },
  prefix = "OSVC_COMP_AUTHKEY_",
  description = [[
* Installs or removes ssh public keys from authorized_key files
* Looks up the authorized_key and authorized_key2 file location in the running sshd daemon configuration.
* Add user to sshd_config AllowUser and AllowGroup if used
* Reload sshd if sshd_config has been changed
* The rules of the former form: the spaces around the values are trimmed, the line breaks of a key pasted on several lines removed; authdir is ignored, the paths come from the sshd configuration
]],
  example = { action = "add", authfile = "authorized_keys", user = "testuser", key = EXAMPLE_KEY },
  form = {
    desc = "Describe a list of ssh public keys to authorize login as the specified Unix user.",
    css = "comp48",
    inputs = {
      { id = "action", label = "Action", type = "string", mandatory = true,
        candidates = { "add", "del" },
        help = "Defines whether the public key must be installed or uninstalled." },
      { id = "user", label = "User", type = "string", mandatory = true,
        help = "Defines the Unix user name who will accept those ssh public keys." },
      { id = "key", label = "Public key", type = "text", mandatory = true, display_mode_trim = 60,
        help = "The ssh public key as seen in authorized_keys files." },
      { id = "authfile", label = "Authorized keys file name", type = "string", mandatory = true,
        candidates = { "authorized_keys", "authorized_keys2" }, default = "authorized_keys2",
        help = "The authorized_keys file to write the keys into." },
      { id = "configfile", label = "sshd config file path", type = "string", mandatory = false,
        default = SSHD_CONFIG,
        help = "The sshd configuration file path, if not precised the value used is /etc/ssh/sshd_config" },
    },
  },
}

-- The state of a run: the first action of each user and key, the users
-- whose rules conflict, the result of the Allow* checks of each user and
-- configuration, the configurations changed by the fix.
local actions, blacklisted, allows_checked = {}, {}, {}
local changed, changed_set = {}, {}

local function merge(a, b)
  if a == NOK or b == NOK then return NOK end
  if a == OK or b == OK then return OK end
  return NA
end

local function configfile(rule)
  if rule.configfile == nil or rule.configfile == "" then return SSHD_CONFIG end
  return rule.configfile
end

local function truncate(key)
  if #key < 50 then return key end
  return string.format("'%s ... %s'", key:sub(1, 17), key:sub(-30))
end

-- norm returns the rule as the former form wrote it made as the class
-- reads it: the values trimmed, a key pasted on several lines joined, a
-- text of several keys left as it is (refused).
local function norm(rule)
  if type(rule) ~= "table" then return rule end
  for _, k in ipairs({ "action", "user", "key", "authfile" }) do
    if type(rule[k]) == "string" then rule[k] = text.trim(rule[k]) end
  end
  if type(rule.key) == "string" and rule.key:find("[\r\n]") then
    local n = 0
    for _, line in ipairs(text.lines((rule.key:gsub("\r", "")))) do
      if line:find("%sAAAA") then n = n + 1 end
    end
    if n <= 1 then rule.key = rule.key:gsub("[\r\n]", "") end
  end
  return rule
end

function obj.validate(rule)
  if type(rule) ~= "table" then return "a rule is a dict" end
  rule = norm(rule)
  if rule.action ~= "add" and rule.action ~= "del" then
    return "action should be equal to add or del"
  end
  if rule.authfile ~= "authorized_keys" and rule.authfile ~= "authorized_keys2" then
    return "authfile should be equal to authorized_keys or authorized_keys2"
  end
  if type(rule.user) ~= "string" or rule.user == "" then return "user should be in the dict" end
  if type(rule.key) ~= "string" or rule.key == "" then return "key should be in the dict" end
  -- a key is a line of the authorized_keys files
  if rule.key:find("[\r\n]") then return "the key holds a line break" end
  if rule.configfile ~= nil and type(rule.configfile) ~= "string" then return "configfile should be a string" end
  -- an add and a del of the same key for a user: the rules of the user
  -- are not applied
  local id = rule.user .. "\0" .. rule.key
  if actions[id] ~= nil and actions[id] ~= rule.action and not blacklisted[rule.user] then
    log.err("the authkeys rules for the user %s generate some conflicts (add and del action for the same key) the user is now blacklisted from check and fix", rule.user)
    blacklisted[rule.user] = true
  end
  actions[id] = actions[id] or rule.action
end

-- replace returns s with each old replaced by new, plain strings.
local function replace(s, old, new)
  local out, start = {}, 1
  while true do
    local i, j = s:find(old, start, true)
    if i == nil then break end
    out[#out + 1] = s:sub(start, i - 1)
    out[#out + 1] = new
    start = j + 1
  end
  out[#out + 1] = s:sub(start)
  return table.concat(out)
end

local function clean(p)
  p = p:gsub("/+", "/"):gsub("/%./", "/"):gsub("/%.$", "")
  if #p > 1 then p = p:gsub("/$", "") end
  return p
end

local function dirname(p)
  local d = p:match("^(.*)/[^/]*$")
  if d == nil or d == "" then return "/" end
  return d
end

-- expand returns the paths of AuthorizedKeysFile values for the user, as
-- sshd: %u the user name, %h and ~ the home, relative to the home.
local function expand(paths, u)
  local l, seen = {}, {}
  local tilde = "~" .. u.name
  for _, p in ipairs(paths) do
    p = replace(p, "%u", u.name)
    p = replace(p, "~", tilde)
    p = replace(p, "%h", tilde)
    if p:sub(1, 1) ~= "/" and p:sub(1, 1) ~= "~" then p = tilde .. "/" .. p end
    p = clean(replace(p, tilde, u.home))
    if not seen[p] then
      seen[p] = true
      l[#l + 1] = p
    end
  end
  return l
end

-- config_paths returns the AuthorizedKeysFile values of the sshd
-- configuration, the first one only unless all, the default of sshd
-- otherwise.
local function config_paths(cfg, all)
  local content, err = fs.read(cfg)
  if content == nil then return nil, err end
  local f = keyval.first(content, "AuthorizedKeysFile", true)
  if f == nil then
    if all then return { ".ssh/authorized_keys2" } end
    return { ".ssh/authorized_keys" }
  end
  if all then return f end
  return { f[1] }
end

-- add_path returns the file to add the key to: ~/.ssh/authorized_keys for
-- authorized_keys, the first AuthorizedKeysFile for authorized_keys2.
local function add_path(rule, u)
  if rule.authfile == "authorized_keys" then return expand({ ".ssh/authorized_keys" }, u)[1] end
  local paths, err = config_paths(configfile(rule), false)
  if paths == nil then return nil, err end
  return expand(paths, u)[1]
end

-- all_paths returns the files sshd reads the keys of the user from.
local function all_paths(rule, u)
  local paths, err = config_paths(configfile(rule), true)
  if paths == nil then return nil, err end
  paths[#paths + 1] = ".ssh/authorized_keys"
  return expand(paths, u)
end

-- installed returns whether a file of the user holds the key as a line,
-- nil and an error when a file can't be read.
local function installed(rule, u)
  local paths, err = all_paths(rule, u)
  if paths == nil then return nil, err end
  for _, p in ipairs(paths) do
    if fs.stat(p) ~= nil then
      local content, rerr = fs.read(p)
      if content == nil then return nil, rerr end
      if text.contains(text.split(content, "\n"), rule.key) then return true end
    end
  end
  return false
end

local function check_key(rule, u)
  local ok, err = installed(rule, u)
  if ok == nil then
    log.err("error when trying to read the authKeys: %s", err)
    return NOK
  end
  if rule.action == "add" then
    if ok then
      log.info("the key %s is installed and should be installed for the user %s", truncate(rule.key), rule.user)
      return OK
    end
    log.err("the key %s is not installed and should be installed for the user %s", truncate(rule.key), rule.user)
    return NOK
  end
  if ok then
    log.err("the key %s is installed and should not be installed for the user %s", truncate(rule.key), rule.user)
    return NOK
  end
  log.info("the key %s is not installed and should not be installed for the user %s", truncate(rule.key), rule.user)
  return OK
end

local function primary_group(u)
  local g, err = account.group(u.gid)
  if g == nil then return nil, err or ("unknown group " .. tostring(u.gid)) end
  return g.name
end

-- allowed returns whether the list of the first line of the keyword holds
-- the name, true when no line sets the keyword.
local function allowed(content, keyword, name)
  local l = keyval.first(content, keyword)
  if l == nil then return true, false end
  return text.contains(l, name), true
end

local function check_allows(rule, u)
  local cfg = configfile(rule)
  local content, err = fs.read(cfg)
  if content == nil then
    log.err("error when trying to read AllowGroups field in sshd config file: %s", err)
    return NOK
  end
  local ret = OK
  if keyval.first(content, "AllowGroups") ~= nil then
    local group, gerr = primary_group(u)
    if group == nil then
      log.err("can't check the primary group of the user %s: %s", rule.user, gerr)
      ret = NOK
    elseif allowed(content, "AllowGroups", group) then
      log.info("the primary group of the user %s is in AllowGroups in the sshd config file (%s)", rule.user, cfg)
    else
      log.err("the primary group of the user %s is not in AllowGroups in the sshd config file (%s)", rule.user, cfg)
      ret = NOK
    end
  end
  local ok, set = allowed(content, "AllowUsers", rule.user)
  if set and ok then
    log.info("the user %s is in AllowUsers in the sshd config file (%s)", rule.user, cfg)
  elseif set then
    log.err("the user %s is not in AllowUsers in the sshd config file (%s)", rule.user, cfg)
    ret = NOK
  end
  return ret
end

-- lookup returns the user, nil and the exit code of the rule when it does
-- not exist or can't be looked up.
local function lookup(rule, verbose)
  local u, err = account.user(rule.user)
  if u ~= nil then return u end
  if err ~= nil then
    log.err("%s", err)
    return nil, NOK
  end
  if rule.action == "add" then
    log.err("the key %s is not installed for the user %s: user does not exist", truncate(rule.key), rule.user)
    return nil, NOK
  end
  if verbose then
    log.info("the key %s is not installed for the user %s: user does not exist", truncate(rule.key), rule.user)
  end
  return nil, OK
end

function obj.check(rule)
  rule = norm(rule)
  if blacklisted[rule.user] then return NOK end
  local u, ret = lookup(rule, true)
  if u == nil then return ret end
  ret = check_key(rule, u)
  if rule.action == "add" then
    local id = rule.user .. "\0" .. configfile(rule)
    if allows_checked[id] == nil then allows_checked[id] = check_allows(rule, u) end
    ret = merge(ret, allows_checked[id])
  end
  return ret
end

function obj.fixable(rule)
  return NA
end

local function add_key(rule, u)
  local p, err = add_path(rule, u)
  if p == nil then
    log.err("error when trying to get the authorized keys file path: %s", err)
    return NOK
  end
  if fs.stat(p) == nil then
    local dir = dirname(p)
    if fs.stat(dir) == nil then
      fs.mkdir(dir, "0700")
      fs.chown(dir, u.uid, u.gid)
    end
    fs.write(p, rule.key .. "\n", { mode = "0600", uid = u.uid, gid = u.gid })
  else
    local content, rerr = fs.read(p)
    if content == nil then
      log.err("error when trying to open : %s to add the key: %s:%s", p, truncate(rule.key), rerr)
      return NOK
    end
    fs.write(p, keyval.append(content, rule.key))
  end
  log.info("adding the key %s in the file %s", rule.key, p)
  return OK
end

local function del_key(rule, u)
  local paths, err = all_paths(rule, u)
  if paths == nil then
    log.err("error when trying to get the authKey files paths: %s", err)
    return NOK
  end
  for _, p in ipairs(paths) do
    if fs.stat(p) ~= nil then
      local content, rerr = fs.read(p)
      if content == nil then
        log.err("%s", rerr)
        return NOK
      end
      local out, deleted = {}, false
      for _, line in ipairs(text.lines(content)) do
        if text.trim(line) == rule.key then
          deleted = true
        else
          out[#out + 1] = line
        end
      end
      if deleted then
        fs.write(p, text.join(out))
        log.info("delete the key %s from the file %s", rule.key, p)
      end
    end
  end
  return OK
end

-- add_to returns the content with the name added to each line of the
-- keyword holding a list.
local function add_to(content, keyword, name)
  return keyval.edit(content, keyword, function(f, line)
    if #f == 0 then return line end
    return keyword .. " " .. table.concat(f, " ") .. " " .. name
  end)
end

local function fix_allows(rule, u)
  local cfg = configfile(rule)
  local content, err = fs.read(cfg)
  if content == nil then
    log.err("%s", err)
    return NOK
  end
  local new, msgs = content, {}
  if keyval.first(content, "AllowGroups") ~= nil then
    local group, gerr = primary_group(u)
    if group == nil then
      log.err("can't get the primary group of the user %s: %s", rule.user, gerr)
      return NOK
    end
    if not allowed(new, "AllowGroups", group) then
      new = add_to(new, "AllowGroups", group)
      if not allowed(new, "AllowGroups", group) then
        log.err("can't add the group %s in the field AllowGroups of the sshd config file (%s): its first line has no value", group, cfg)
        return NOK
      end
      msgs[#msgs + 1] = string.format("adding the group %s in the field AllowGroups of the sshd config file (%s)", group, cfg)
    end
  end
  if not allowed(new, "AllowUsers", rule.user) then
    new = add_to(new, "AllowUsers", rule.user)
    if not allowed(new, "AllowUsers", rule.user) then
      log.err("can't add the user %s in the field AllowUsers of the sshd config file (%s): its first line has no value", rule.user, cfg)
      return NOK
    end
    msgs[#msgs + 1] = string.format("adding the user %s in the field AllowUsers of the sshd config file (%s)", rule.user, cfg)
  end
  if new == content then return OK end
  fs.write(cfg, new)
  for _, m in ipairs(msgs) do log.info("%s", m) end
  if not changed_set[cfg] then
    changed_set[cfg] = true
    changed[#changed + 1] = cfg
  end
  return OK
end

function obj.fix(rule)
  rule = norm(rule)
  if blacklisted[rule.user] then
    log.err("the user %s is blacklisted can't fix the rule", rule.user)
    return NOK
  end
  local u, ret = lookup(rule, false)
  if u == nil then return ret end
  ret = OK
  local ok, err = installed(rule, u)
  if ok == nil then
    log.err("error when trying to read the authKeys: %s", err)
    return NOK
  end
  if rule.action == "add" then
    if not ok then ret = add_key(rule, u) end
    ret = merge(ret, fix_allows(rule, u))
  elseif ok then
    ret = del_key(rule, u)
  end
  return ret
end

-- port returns the Port of the sshd configuration, 22 by default.
local function port(cfg)
  local content, err = fs.read(cfg)
  if content == nil then return nil, err end
  for _, line in ipairs(text.lines(content)) do
    local f = text.split(line)
    if #f == 2 and f[1] == "Port" then
      if not f[2]:match("^[+-]?%d+$") then return nil, string.format("invalid port %q", f[2]) end
      return tonumber(f[2])
    end
  end
  return 22
end

-- sshd_pids returns the pids of the processes named sshd, as pgrep.
local function sshd_pids()
  local l = {}
  for _, p in ipairs(fs.glob("/proc/[0-9]*/comm") or {}) do
    local pid = p:match("^/proc/(%d+)/comm$")
    local comm = fs.read(p)
    if pid ~= nil and comm ~= nil and comm:find("sshd", 1, true) then l[#l + 1] = tonumber(pid) end
  end
  return l
end

-- listening returns the inodes of the sockets listening on the tcp port.
local function listening(n)
  local set, found = {}, false
  for _, f in ipairs({ "/proc/net/tcp", "/proc/net/tcp6" }) do
    for _, line in ipairs(text.lines(fs.read(f) or "")) do
      local w = text.split(line)
      local hex = w[2] and w[2]:match(":(%x+)$")
      if #w >= 10 and w[4] == "0A" and hex ~= nil and tonumber(hex, 16) == n then
        set[w[10]] = true
        found = true
      end
    end
  end
  return found and set or nil
end

-- master returns the first ancestor of the pid running another program.
local function master(pid)
  for _ = 1, 32 do
    local stat, err = fs.read("/proc/" .. pid .. "/stat")
    if stat == nil then return nil, err end
    local ppid = tonumber(stat:match(".*%)%s+%S+%s+(%d+)"))
    if ppid == nil then return nil, string.format("the stat file of the pid %d, is in the wrong format", pid) end
    local exe, xerr = fs.readlink("/proc/" .. pid .. "/exe")
    if exe == nil then return nil, xerr end
    if ppid <= 1 or fs.readlink("/proc/" .. ppid .. "/exe") ~= exe then return pid end
    pid = ppid
  end
  return pid
end

-- sshd_pid returns the pid of the sshd daemon listening on the port, nil
-- when sshd does not run, nil and an error when it is not found.
local function sshd_pid(n)
  local pids = sshd_pids()
  if #pids == 0 then return nil end
  local inodes = listening(n)
  if inodes == nil then return nil, string.format("there is no process listening on port %d", n) end
  for _, pid in ipairs(pids) do
    for _, fd in ipairs(fs.glob("/proc/" .. pid .. "/fd/*") or {}) do
      local target = fs.readlink(fd)
      local inode = target and target:match("^socket:%[(%d+)%]$")
      if inode ~= nil and inodes[inode] then return master(pid) end
    end
  end
  return nil, string.format("there is no sshd process listening on port %d", n)
end

-- finish reloads the sshd daemons of the configurations the fix changed.
function obj.finish(action)
  if action ~= "fix" then return nil end
  local signaled = {}
  for _, cfg in ipairs(changed) do
    local n, err = port(cfg)
    if n == nil then
      log.err("error when trying to get the port of sshd: %s", err)
    else
      local pid
      pid, err = sshd_pid(n)
      if pid == nil and err == nil then
        log.info("there is no need to reload sshd because sshd is not up")
      elseif pid == nil then
        log.err("error when trying to reload sshd: %s", err)
      elseif pid <= 1 then
        log.err("error when trying to reload sshd: refusing to signal the pid %d", pid)
      elseif not signaled[pid] then
        signaled[pid] = true
        sys.signal(pid, "HUP")
        log.info("reload sshd")
      end
    end
  end
  return nil
end

-- The fixtures of the tests.
local KEY_ZOZO = "ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAjh1Lg2P379jLg0Szazerty2qWuYWgDDtt6uR5gB968= zozo@pc"
local KEY_LOLO = "ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAACAQDPiTjBH9tZIif82+pglhkHOxGiCV9abcZDAO8o6mBHlw== lolo"
local KEY_LALA = "ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAACAQDPiTjBH9tZI59YtzQiMQPMpUzLPfci3p0Eew+pB+pglhkHOxGiCV9abcZDAO8o6mBHlw== lala"
local KEY_DEL = "ssh-rsa AAAAB3NzaC1yc2EAAdeldeldeldeldleldldkzdeleldldeleldledl== delMe"
local KEYS = KEY_ZOZO .. "\n" .. KEY_LOLO .. "\n" .. KEY_LALA .. "\n"
local AK = "/home/toto/.ssh/authorized_keys"
local AK2 = "/home/toto/.ssh/authorized_keys2"

local USERS = {
  ["getent passwd toto"] = { stdout = "toto:x:1000:1000:toto zozo:/home/toto:/bin/bash\n" },
  ["getent group 1000"] = { stdout = "totoGroup:x:1000:\n" },
  ["getent passwd ghost"] = { rc = 2 },
}

local function cfg_with(allows)
  return "Include /etc/ssh/sshd_config.d/*.conf\n\n# Authentication:\n\n" .. allows ..
    "\n#LoginGraceTime 2m\nUsePAM yes\n"
end

-- with returns a copy of the tables merged, the last ones winning.
local function with(...)
  local t = {}
  for _, x in ipairs({ ... }) do
    for k, v in pairs(x) do t[k] = v end
  end
  return t
end

-- an sshd daemon, pid 100, listening on the port, its connection child 101
local function sshd(port_hex)
  local listen = string.format("   0: 00000000:%s 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 4242 1 0000000000000000 100 0 0 10 0\n", port_hex)
  local established = string.format("   1: 0100007F:%s 0100007F:D431 01 00000000:00000000 02:000AFB2A 00000000     0        0 5151 2 0000000000000000 20 4 30 10 -1\n", port_hex)
  return {
    ["/proc/net/tcp"] = "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n" .. listen .. established,
    ["/proc/net/tcp6"] = "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n",
    ["/proc/1/comm"] = "systemd\n",
    ["/proc/1/exe"] = { type = "link", target = "/usr/lib/systemd/systemd" },
    ["/proc/100/comm"] = "sshd\n",
    ["/proc/100/stat"] = "100 (sshd) S 1 100 100 0 -1 4194560\n",
    ["/proc/100/exe"] = { type = "link", target = "/usr/sbin/sshd" },
    ["/proc/100/fd/0"] = { type = "link", target = "/dev/null" },
    ["/proc/100/fd/3"] = { type = "link", target = "socket:[4242]" },
    ["/proc/101/comm"] = "sshd\n",
    ["/proc/101/stat"] = "101 (sshd) S 100 101 101 0 -1 4194560\n",
    ["/proc/101/exe"] = { type = "link", target = "/usr/sbin/sshd" },
    ["/proc/101/fd/4"] = { type = "link", target = "socket:[5151]" },
  }
end

local function rule(action, key, extra)
  return with({ action = action, authfile = "authorized_keys", user = "toto", key = key }, extra or {})
end

obj.tests = {
  {
    name = "a key installed and to install",
    exec = USERS,
    files = { [SSHD_CONFIG] = "UsePAM yes\n", [AK] = KEYS },
    rule = rule("add", KEY_LOLO), want = OK,
    want_out = "is installed and should be installed for the user toto",
  },
  {
    name = "a key installed and to remove",
    exec = USERS,
    files = { [SSHD_CONFIG] = "UsePAM yes\n", [AK] = KEYS },
    rule = rule("del", KEY_LOLO), want = NOK,
    want_out = "is installed and should not be installed for the user toto",
  },
  {
    name = "a key in authorized_keys2, the default second file",
    exec = USERS,
    files = { [SSHD_CONFIG] = "UsePAM yes\n", [AK] = KEY_ZOZO .. "\n", [AK2] = KEYS },
    rules = { rule("add", KEY_LOLO), rule("del", KEY_DEL) }, want = OK,
    want_out = "is not installed and should not be installed",
  },
  {
    name = "a key not installed and to install, the keys files missing",
    exec = USERS,
    files = { [SSHD_CONFIG] = "UsePAM yes\n" },
    rule = rule("add", "ssh-rsa ceheubvniernveu iAmeNot@present"), want = NOK,
    want_out = "is not installed and should be installed for the user toto",
  },
  {
    name = "a line holding more than the key does not hold it",
    exec = USERS,
    files = { [SSHD_CONFIG] = "UsePAM yes\n", [AK] = "  " .. KEY_LOLO .. "\n" },
    rule = rule("add", KEY_LOLO), want = NOK,
  },
  {
    name = "the user does not exist",
    exec = USERS,
    files = { [SSHD_CONFIG] = "UsePAM yes\n" },
    rules = { rule("add", KEY_LOLO, { user = "ghost" }) }, want = NOK,
    want_out = "is not installed for the user ghost: user does not exist",
  },
  {
    name = "a key to remove of a user that does not exist",
    exec = USERS,
    files = { [SSHD_CONFIG] = "UsePAM yes\n" },
    rules = { rule("del", KEY_LOLO, { user = "ghost" }) }, want = OK,
  },
  {
    name = "the sshd configuration can't be read",
    exec = USERS,
    files = { [AK] = KEYS },
    rule = rule("add", KEY_LOLO), want = NOK,
    want_out = "error when trying to read the authKeys",
  },
  {
    name = "the AuthorizedKeysFile paths of the configuration, expanded",
    exec = USERS,
    files = {
      ["/etc/ssh/alt_config"] = "#AuthorizedKeysFile /nowhere\nAuthorizedKeysFile .ssh/authorized_keys2 ~/testTilde %h/testH /normal/path /home/%u/testU\n",
      ["/home/toto/testTilde"] = KEY_ZOZO .. "\n",
      ["/home/toto/testH"] = KEY_LOLO .. "\n",
      ["/normal/path"] = KEY_LALA .. "\n",
      ["/home/toto/testU"] = KEY_DEL .. "\n",
      ["/nowhere"] = "ssh-rsa nowhere\n",
    },
    rules = {
      rule("add", KEY_ZOZO, { configfile = "/etc/ssh/alt_config" }),
      rule("add", KEY_LOLO, { configfile = "/etc/ssh/alt_config" }),
      rule("add", KEY_LALA, { configfile = "/etc/ssh/alt_config" }),
      rule("add", KEY_DEL, { configfile = "/etc/ssh/alt_config" }),
      rule("del", "ssh-rsa nowhere", { configfile = "/etc/ssh/alt_config" }),
    },
    want = OK,
  },
  {
    name = "AllowUsers and AllowGroups empty",
    exec = USERS,
    files = { [SSHD_CONFIG] = cfg_with("AllowUsers\nAllowGroups\n"), [AK] = KEYS },
    rule = rule("add", KEY_LOLO), want = NOK,
    want_out = { "the user toto is not in AllowUsers", "the primary group of the user toto is not in AllowGroups" },
  },
  {
    name = "AllowUsers and AllowGroups without the user nor its group",
    exec = USERS,
    files = { [SSHD_CONFIG] = cfg_with("AllowUsers root lalaal\nAllowGroups root lalaal\n"), [AK] = KEYS },
    rule = rule("add", KEY_LOLO), want = NOK,
    want_out = "not in AllowUsers in the sshd config file (/etc/ssh/sshd_config)",
  },
  {
    name = "AllowUsers without the user, AllowGroups with its group",
    exec = USERS,
    files = { [SSHD_CONFIG] = cfg_with("AllowUsers root lalaal\nAllowGroups totoGroup\n"), [AK] = KEYS },
    rule = rule("add", KEY_LOLO), want = NOK,
    want_out = { "the primary group of the user toto is in AllowGroups", "the user toto is not in AllowUsers" },
  },
  {
    name = "AllowUsers and AllowGroups with the user and its group alone",
    exec = USERS,
    files = { [SSHD_CONFIG] = cfg_with("AllowUsers toto\nAllowGroups totoGroup\n"), [AK] = KEYS },
    rule = rule("add", KEY_LOLO), want = OK,
    want_out = "the user toto is in AllowUsers",
  },
  {
    name = "AllowUsers and AllowGroups with the user and its group among others",
    exec = USERS,
    files = { [SSHD_CONFIG] = cfg_with("AllowUsers root toto lalaal\nAllowGroups root totoGroup lalaal\n"), [AK] = KEYS },
    rules = { rule("add", KEY_LOLO), rule("add", KEY_ZOZO) }, want = OK,
  },
  {
    name = "AllowUsers matters to an add only",
    exec = USERS,
    files = { [SSHD_CONFIG] = cfg_with("AllowUsers root\n"), [AK] = KEYS },
    rule = rule("del", KEY_DEL), want = OK,
  },
  {
    name = "an invalid action runs no rule",
    exec = USERS,
    files = { [SSHD_CONFIG] = "UsePAM yes\n", [AK] = KEYS },
    rules = { rule("add", KEY_LOLO), rule("lalaal", KEY_LOLO) }, want = NOK,
    want_out = "action should be equal to add or del", want_not_ran = "getent",
  },
  {
    name = "an invalid authfile",
    rule = rule("add", KEY_LOLO, { authfile = "lalala" }), want = NOK,
    want_out = "authfile should be equal to authorized_keys or authorized_keys2",
  },
  {
    name = "no authfile",
    rule = { action = "add", user = "toto", key = KEY_LOLO }, want = NOK,
    want_out = "authfile should be",
  },
  {
    name = "no user",
    rule = rule("add", KEY_LOLO, { user = "" }), want = NOK, want_out = "user should be in the dict",
  },
  {
    name = "no key",
    rule = rule("add", ""), want = NOK, want_out = "key should be in the dict",
  },
  {
    name = "a key of two lines",
    rule = rule("add", KEY_LOLO .. "\n" .. KEY_LALA), want = NOK, want_out = "the key holds a line break",
  },
  {
    name = "historical form: authdir, spaces and a key wrapped on several lines",
    exec = USERS,
    files = { [SSHD_CONFIG] = "UsePAM yes\n", [AK] = KEYS },
    rule = { action = "add", user = " toto", authfile = "authorized_keys", authdir = "%h/.ssh",
      key = KEY_LOLO:sub(1, 40) .. "\r\n" .. KEY_LOLO:sub(41) .. "\n" },
    want = OK, want_out = "is installed and should be installed for the user toto",
  },
  {
    name = "historical form: an empty authdir, the default authfile",
    exec = USERS,
    files = { [SSHD_CONFIG] = "UsePAM yes\n", [AK] = KEY_ZOZO .. "\n", [AK2] = KEYS },
    rule = { action = "del", user = "toto", authfile = "authorized_keys2", authdir = "", key = KEY_DEL },
    want = OK, want_out = "is not installed and should not be installed",
  },
  {
    name = "historical form: fix adds the key wrapped, on one line",
    action = "fix",
    exec = USERS,
    files = { [SSHD_CONFIG] = "UsePAM yes\n", [AK] = KEY_ZOZO .. "\n" },
    rule = { action = "add", user = "toto", authfile = "authorized_keys", authdir = "%h/.ssh",
      key = KEY_LOLO:sub(1, 40) .. "\n" .. KEY_LOLO:sub(41) },
    want = OK, want_files = { [AK] = KEY_ZOZO .. "\n" .. KEY_LOLO .. "\n" },
  },
  {
    name = "an add and a del of the same key blacklist the user",
    exec = USERS,
    files = { [SSHD_CONFIG] = "UsePAM yes\n", [AK] = KEYS },
    rules = { rule("add", KEY_LOLO), rule("del", KEY_LOLO), rule("add", KEY_ZOZO) }, want = NOK,
    want_out = "the authkeys rules for the user toto generate some conflicts",
  },
  {
    name = "the same rule twice",
    exec = USERS,
    files = { [SSHD_CONFIG] = "UsePAM yes\n", [AK] = KEYS },
    rules = { rule("add", KEY_LOLO), rule("add", KEY_LOLO) }, want = OK,
  },
  {
    name = "a blacklisted user is not fixed",
    action = "fix",
    exec = USERS,
    files = { [SSHD_CONFIG] = "UsePAM yes\n", [AK] = KEY_ZOZO .. "\n" },
    rules = { rule("add", KEY_LOLO), rule("del", KEY_LOLO) }, want = NOK,
    want_out = "the user toto is blacklisted can't fix the rule",
    want_files = { [AK] = KEY_ZOZO .. "\n" },
  },
  {
    name = "fixable is not applicable",
    action = "fixable",
    rule = rule("add", KEY_LOLO), want = NA,
  },
  {
    name = "fix adds the key at the end of the file, its mode and owner kept",
    action = "fix",
    exec = USERS,
    files = {
      [SSHD_CONFIG] = "UsePAM yes\n",
      [AK] = { content = KEY_ZOZO .. "\n" .. KEY_LOLO, mode = "0640", uid = 1000, gid = 1000 },
    },
    rule = rule("add", KEY_LALA), want = OK,
    want_out = "adding the key " .. KEY_LALA .. " in the file " .. AK,
    want_files = { [AK] = { content = KEYS, mode = "0640", uid = 1000, gid = 1000 } },
  },
  {
    name = "fix creates the .ssh directory and the file of the user",
    action = "fix",
    exec = USERS,
    files = { [SSHD_CONFIG] = "UsePAM yes\n", ["/home/toto"] = { type = "dir", uid = 1000, gid = 1000 } },
    rule = rule("add", KEY_LOLO), want = OK,
    want_files = {
      ["/home/toto/.ssh"] = { type = "dir", mode = "0700", uid = 1000, gid = 1000 },
      [AK] = { content = KEY_LOLO .. "\n", mode = "0600", uid = 1000, gid = 1000 },
    },
  },
  {
    name = "fix adds to the first AuthorizedKeysFile for authorized_keys2",
    action = "fix",
    exec = USERS,
    files = {
      [SSHD_CONFIG] = "AuthorizedKeysFile /etc/ssh/keys/%u .ssh/authorized_keys\n",
      ["/etc/ssh/keys"] = { type = "dir" },
    },
    rule = rule("add", KEY_LOLO, { authfile = "authorized_keys2" }), want = OK,
    want_files = { ["/etc/ssh/keys/toto"] = KEY_LOLO .. "\n", [AK] = false },
  },
  {
    name = "fix removes the key at the end of the file",
    action = "fix",
    exec = USERS,
    files = {
      [SSHD_CONFIG] = "UsePAM yes\n",
      [AK] = { content = KEYS .. KEY_DEL .. "\n", mode = "0600", uid = 1000, gid = 1000 },
    },
    rule = rule("del", KEY_DEL), want = OK,
    want_out = "delete the key " .. KEY_DEL .. " from the file " .. AK,
    want_files = { [AK] = { content = KEYS, mode = "0600", uid = 1000, gid = 1000 } },
  },
  {
    name = "fix removes the key in the middle of the files",
    action = "fix",
    exec = USERS,
    files = {
      [SSHD_CONFIG] = "UsePAM yes\n",
      [AK] = KEY_ZOZO .. "\n" .. KEY_LOLO .. "\n" .. KEY_DEL .. "\n" .. KEY_LALA .. "\n",
      [AK2] = KEY_DEL .. "  \n" .. KEY_ZOZO .. "\n",
    },
    rule = rule("del", KEY_DEL), want = OK,
    want_files = { [AK] = KEYS, [AK2] = KEY_ZOZO .. "\n" },
  },
  {
    name = "fix adds the user and its group to AllowUsers and AllowGroups, reloads sshd",
    action = "fix",
    exec = USERS,
    files = with(sshd("0016"), {
      [SSHD_CONFIG] = { content = cfg_with("AllowUsers root lalaal\nAllowGroups root   lalaal\n"), mode = "0600" },
      [AK] = KEYS,
    }),
    rules = { rule("add", KEY_LOLO), rule("add", KEY_ZOZO) }, want = OK,
    want_out = {
      "adding the group totoGroup in the field AllowGroups of the sshd config file (/etc/ssh/sshd_config)",
      "adding the user toto in the field AllowUsers of the sshd config file (/etc/ssh/sshd_config)",
      "reload sshd",
    },
    want_files = {
      [SSHD_CONFIG] = { content = cfg_with("AllowUsers root lalaal toto\nAllowGroups root lalaal totoGroup\n"), mode = "0600" },
    },
    want_signals = { "HUP 100" },
  },
  {
    name = "fix reloads the sshd of the Port of the configuration, the parent of the socket owner",
    action = "fix",
    exec = USERS,
    files = with(sshd("08AE"), {
      ["/proc/100/fd/3"] = { type = "link", target = "socket:[1]" },
      ["/proc/101/fd/4"] = { type = "link", target = "socket:[4242]" },
      ["/etc/ssh/alt_config"] = "Port 2222\nAllowUsers root\n",
      [AK] = KEYS,
    }),
    rule = rule("add", KEY_LOLO, { configfile = "/etc/ssh/alt_config" }), want = OK,
    want_files = { ["/etc/ssh/alt_config"] = "Port 2222\nAllowUsers root toto\n" },
    want_signals = { "HUP 100" },
  },
  {
    name = "fix does not reload an sshd that does not run",
    action = "fix",
    exec = USERS,
    files = { [SSHD_CONFIG] = "AllowUsers root\n", [AK] = KEYS },
    rule = rule("add", KEY_LOLO), want = OK,
    want_out = "there is no need to reload sshd because sshd is not up",
  },
  {
    name = "fix with no sshd listening on the port",
    action = "fix",
    exec = USERS,
    files = with(sshd("0016"), { [SSHD_CONFIG] = "Port 2200\nAllowUsers root\n", [AK] = KEYS }),
    rule = rule("add", KEY_LOLO), want = OK,
    want_out = "error when trying to reload sshd: there is no process listening on port 2200",
  },
  {
    name = "fix of an empty AllowUsers",
    action = "fix",
    exec = USERS,
    files = { [SSHD_CONFIG] = "AllowUsers\n", [AK] = KEYS },
    rule = rule("add", KEY_LOLO), want = NOK,
    want_out = "can't add the user toto in the field AllowUsers",
    want_files = { [SSHD_CONFIG] = "AllowUsers\n" },
  },
  {
    name = "fix on target changes nothing",
    action = "fix",
    exec = USERS,
    files = with(sshd("0016"), { [SSHD_CONFIG] = cfg_with("AllowUsers toto\n"), [AK] = KEYS }),
    rules = { rule("add", KEY_LOLO), rule("del", KEY_DEL) }, want = OK,
    want_files = { [SSHD_CONFIG] = cfg_with("AllowUsers toto\n"), [AK] = KEYS },
  },
  {
    name = "fix for a user that does not exist",
    action = "fix",
    exec = USERS,
    files = { [SSHD_CONFIG] = "UsePAM yes\n" },
    rules = { rule("add", KEY_LOLO, { user = "ghost" }), rule("del", KEY_LOLO, { user = "ghost" }) }, want = NOK,
    want_files = { ["/home/ghost/.ssh/authorized_keys"] = false },
  },
}

return obj
