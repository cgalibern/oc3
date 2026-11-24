-- sefcontext: a persistent SELinux file context rule of the local
-- customizations, as semanage fcontext manages them, and the files it
-- labels relabeled.
local text = require("text")
local args = require("args")

local ENFORCE = "/sys/fs/selinux/enforce"

local KNOWN = { target = true, setype = true, seuser = true, selevel = true, ftype = true, state = true, reload = true,
  restore_paths = true, ignore_selinux_state = true }

-- The file types of semanage fcontext -f, and the names its list shows.
local FTYPES = {
  a = "all files", f = "regular file", d = "directory", c = "character device", b = "block device",
  s = "socket", l = "symbolic link", p = "named pipe",
}

local obj = {
  class = "sefcontext",
  prefix = "OSVC_COMP_SEFCONTEXT_",
  description = [[
* Verify a SELinux file context rule of the local customizations (semanage fcontext -l -C) is present with its type, user and level, or absent
* target: the regular expression of the paths, as /srv/www(/.*)?; ftype: the file type the rule applies to (a for all files, the default, f, d, c, b, s, l, p)
* The fix adds the rule (semanage fcontext -a, -m for a rule the policy defines already), changes it (-m), or deletes it (-d)
* state absent concerns the local customizations only: a rule of the policy can't be deleted
* seuser and selevel are compared when set only
* With reload, the files of restore_paths are relabeled (restorecon -R) after a change of the rule, and the check verifies their labels (restorecon -n -v -R): restorecon needs paths, not a regular expression. restore_paths defaults to the head of target before its first special character, as /srv/www for /srv/www(/.*)?
* restorecon changes the type of a file, not its user, role and level
* On a host where SELinux is disabled, NOK, or NA with ignore_selinux_state
* semanage is in the package policycoreutils-python-utils (policycoreutils-python on older distributions), restorecon in policycoreutils
]],
  example = { target = "/srv/www(/.*)?", setype = "httpd_sys_content_t", ftype = "a", state = "present", reload = true },
  form = {
    desc = "A rule setting a persistent SELinux file context.",
    inputs = {
      { id = "target", label = "Target", type = "string", mandatory = true,
        help = "The regular expression of the paths, as /srv/www(/.*)?." },
      { id = "setype", label = "Type", type = "string",
        help = "The SELinux type of the files, as httpd_sys_content_t. Mandatory for state present." },
      { id = "seuser", label = "User", type = "string",
        help = "The SELinux user of the files, as system_u. Not verified if empty." },
      { id = "selevel", label = "Level", type = "string",
        help = "The MLS/MCS level of the files, as s0. Not verified if empty." },
      { id = "ftype", label = "File type", type = "string", default = "a",
        candidates = { "a", "f", "d", "c", "b", "s", "l", "p" },
        help = "The file type the rule applies to: a all files, f regular file, d directory, c character device, b block device, s socket, l symbolic link, p named pipe." },
      { id = "state", label = "State", type = "string", mandatory = true, default = "present",
        candidates = { "present", "absent" },
        help = "present: the rule is in the local customizations. absent: it is not." },
      { id = "reload", label = "Relabel", type = "boolean", default = false,
        help = "Relabel the files of restore_paths after a change, and verify their labels." },
      { id = "restore_paths", label = "Paths to relabel", type = "list of string",
        help = "The paths restorecon relabels, recursively. Default: the head of target before its first special character." },
      { id = "ignore_selinux_state", label = "Ignore SELinux state", type = "boolean", default = false,
        help = "On a host where SELinux is disabled, the rule is not applicable (NA) instead of NOK." },
    },
  },
}

local function state(rule) return rule.state or "present" end
local function ftype(rule) return rule.ftype or "a" end

-- head returns the path the target names before its first special
-- character, the directory of it when the cut is inside a name; nil for
-- the root.
local function head(target)
  local i = target:find("[%.%*%+%?%[%]%(%)%{%}%^%$|\\]")
  local h = target
  if i ~= nil then
    h = target:sub(1, i - 1)
    if not (target:sub(i, i + 1) == "(/" or h:sub(-1) == "/") then h = h:match("^(.*)/[^/]*$") or "" end
  end
  h = h:gsub("/+$", "")
  if h == "" then return nil end
  return h
end

local function restore_paths(rule)
  if rule.restore_paths == nil then return { head(rule.target) } end
  if type(rule.restore_paths) == "string" then return { rule.restore_paths } end
  return rule.restore_paths
end

-- The rules seen by validate, by target and file type.
local seen = {}

function obj.validate(rule)
  if type(rule) ~= "table" then return "a rule is a dict" end
  local err = args.check_keys(rule, KNOWN)
  if err then return err end
  err = args.check_bools(rule, { "reload", "ignore_selinux_state" })
  if err then return err end
  if type(rule.target) ~= "string" or rule.target:sub(1, 1) ~= "/" or rule.target:find("[%s%c]") then
    return "target must be the regular expression of absolute paths, without space"
  end
  if rule.state ~= nil and rule.state ~= "present" and rule.state ~= "absent" then
    return "state must be present or absent"
  end
  if not FTYPES[ftype(rule)] then return "ftype must be a, f, d, c, b, s, l or p" end
  if state(rule) == "present" then
    if rule.setype == nil then return "setype is mandatory for state present" end
    if rule.setype ~= "<<none>>" and not args.is_word(rule.setype, "%w_") then
      return "invalid setype " .. tostring(rule.setype)
    end
    if rule.seuser ~= nil and not args.is_word(rule.seuser, "%w_") then return "invalid seuser " .. tostring(rule.seuser) end
    if rule.selevel ~= nil and not args.is_word(rule.selevel, "%w:,.%-") then return "invalid selevel " .. tostring(rule.selevel) end
  else
    for _, k in ipairs({ "setype", "seuser", "selevel" }) do
      if rule[k] ~= nil then return k .. " is for state present" end
    end
  end
  if rule.restore_paths ~= nil then
    if not args.bool(rule.reload) then return "restore_paths is for reload" end
    local l = rule.restore_paths
    if type(l) == "string" then l = { l } end
    if type(l) ~= "table" or #l == 0 then return "restore_paths must be a list of absolute paths" end
    for _, p in ipairs(l) do
      if type(p) ~= "string" or p:sub(1, 1) ~= "/" or p:find("%c") then
        return "restore_paths must be a list of absolute paths: " .. tostring(p)
      end
    end
  elseif args.bool(rule.reload) and head(rule.target) == nil then
    return "reload needs restore_paths for the target " .. rule.target .. ": its head is the root"
  end
  local k = rule.target .. "\0" .. ftype(rule)
  local want = state(rule) == "present" and (rule.setype .. ":" .. tostring(rule.seuser) .. ":" .. tostring(rule.selevel)) or "absent"
  if seen[k] ~= nil and seen[k] ~= want then
    return string.format("conflicting rules for the file context %s (%s)", rule.target, ftype(rule))
  end
  seen[k] = want
end

local function output(r) return text.trim(r.stderr .. r.stdout) end

-- local_rules, the file context rules of the local customizations, by
-- target and file type: {seuser=, serole=, setype=, selevel=}; loaded once
-- a run, again after a change.
local local_rules

local function load()
  if local_rules ~= nil then return local_rules end
  local r = cmd.read({ "semanage", "fcontext", "-l", "-C", "-n" })
  if r.rc == 127 then return nil, "semanage is not installed (policycoreutils-python-utils)" end
  if r.rc ~= 0 then return nil, "semanage fcontext -l -C: " .. output(r) end
  local l = {}
  for _, line in ipairs(text.lines(r.stdout)) do
    -- /srv/www(/.*)?    all files    system_u:object_r:httpd_sys_content_t:s0
    -- The equivalences (/web = /var/www) and the headings are no rules.
    if not line:find("%s=%s") then
      for letter, name in pairs(FTYPES) do
        local target, ctx = line:match("^(%S+)%s+" .. name .. "%s+(%S+)%s*$")
        if target then
          local c = {}
          if ctx:lower() == "<<none>>" then
            c.setype = "<<none>>"
          else
            c.seuser, c.serole, c.setype, c.selevel = ctx:match("^([^:]+):([^:]+):([^:]+):?(.*)$")
          end
          if c.setype ~= nil then l[target .. "\0" .. letter] = c end
        end
      end
    end
  end
  local_rules = l
  return l
end

-- selinux returns nil when SELinux is enabled, else the exit code.
local function selinux(rule)
  if fs.exists(ENFORCE) then return nil end
  if args.bool(rule.ignore_selinux_state) then
    log.info("SELinux is disabled, the file context %s is not applicable", rule.target)
    return NA
  end
  log.err("SELinux is disabled: can't verify the file context %s", rule.target)
  return NOK
end

local function show(c)
  if c.setype == "<<none>>" then return "<<none>>" end
  local s = (c.seuser or "") .. ":" .. (c.serole or "") .. ":" .. c.setype
  if c.selevel ~= nil and c.selevel ~= "" then s = s .. ":" .. c.selevel end
  return s
end

-- diff returns what differs between the rule and the local one, nil and
-- "add" or "modify" for a change, nil when on target.
local function diff(rule, cur)
  local name = string.format("file context %s (%s)", rule.target, FTYPES[ftype(rule)])
  if state(rule) == "absent" then
    if cur == nil then return name .. " is not a local customization, on target" end
    return nil, name .. " is " .. show(cur) .. ", target: absent", "delete"
  end
  if cur == nil then return nil, name .. " is not a local customization, target: " .. rule.setype, "add" end
  local off = {}
  if cur.setype ~= rule.setype then off[#off + 1] = "type " .. cur.setype .. ", target: " .. rule.setype end
  if rule.seuser ~= nil and cur.seuser ~= rule.seuser then
    off[#off + 1] = "user " .. tostring(cur.seuser) .. ", target: " .. rule.seuser
  end
  if rule.selevel ~= nil and cur.selevel ~= rule.selevel then
    off[#off + 1] = "level " .. (cur.selevel ~= "" and cur.selevel or "none") .. ", target: " .. rule.selevel
  end
  if #off == 0 then return name .. " is " .. show(cur) .. ", on target" end
  return nil, name .. " has the " .. table.concat(off, ", the "), "modify"
end

-- mislabeled returns the number of the files of the path restorecon would
-- relabel, nil and why on failure.
local function mislabeled(p)
  local r = cmd.read({ "restorecon", "-n", "-v", "-R", p })
  if r.rc == 127 then return nil, "restorecon is not installed (policycoreutils)" end
  if r.rc ~= 0 then return nil, "restorecon -n: " .. output(r) end
  local n = 0
  for _, line in ipairs(text.lines(r.stdout)) do
    if text.trim(line) ~= "" then n = n + 1 end
  end
  return n
end

-- labels returns the exit code of the verification of the labels of the
-- files of restore_paths, and the paths to relabel.
local function labels(rule)
  local ret, todo = OK, {}
  for _, p in ipairs(restore_paths(rule)) do
    if not fs.exists(p) then
      log.info("%s does not exist: nothing to relabel", p)
    else
      local n, err = mislabeled(p)
      if n == nil then
        log.err("%s: %s", p, err)
        ret = NOK
      elseif n > 0 then
        log.err("%d files of %s are not labeled as the file contexts say", n, p)
        ret = NOK
        todo[#todo + 1] = p
      else
        log.info("the files of %s are labeled as the file contexts say", p)
      end
    end
  end
  return ret, todo
end

function obj.check(rule)
  local ret = selinux(rule)
  if ret ~= nil then return ret end
  local rules, err = load()
  if rules == nil then
    log.err("file context %s: %s", rule.target, err)
    return NOK
  end
  local ok, why = diff(rule, rules[rule.target .. "\0" .. ftype(rule)])
  if ok then
    log.info(ok)
    ret = OK
  else
    log.err(why)
    ret = NOK
  end
  if args.bool(rule.reload) then
    local lret = labels(rule)
    if lret ~= OK then ret = NOK end
  end
  return ret
end

function obj.fixable(rule)
  return NA
end

local function semanage(op, rule)
  local argv = { "semanage", "fcontext", op }
  if op ~= "-d" then
    argv[#argv + 1] = "-t"
    argv[#argv + 1] = rule.setype
    if rule.seuser ~= nil then
      argv[#argv + 1] = "-s"
      argv[#argv + 1] = rule.seuser
    end
    if rule.selevel ~= nil then
      argv[#argv + 1] = "-r"
      argv[#argv + 1] = rule.selevel
    end
  end
  argv[#argv + 1] = "-f"
  argv[#argv + 1] = ftype(rule)
  argv[#argv + 1] = rule.target
  return cmd.change(argv)
end

local function restore(p)
  local r = cmd.change({ "restorecon", "-R", p })
  if r.rc ~= 0 then
    if r.rc == 127 then
      log.err("%s: restorecon is not installed (policycoreutils)", p)
    else
      log.err("%s: restorecon: %s", p, output(r))
    end
    return NOK
  end
  log.info("relabeled the files of %s", p)
  return OK
end

function obj.fix(rule)
  local ret = selinux(rule)
  if ret ~= nil then return ret end
  local rules, err = load()
  if rules == nil then
    log.err("file context %s: %s", rule.target, err)
    return NOK
  end
  local ok, why, change = diff(rule, rules[rule.target .. "\0" .. ftype(rule)])
  local changed = false
  if ok then
    log.info(ok)
  else
    local op = ({ add = "-a", modify = "-m", delete = "-d" })[change]
    local r = semanage(op, rule)
    -- A rule of the policy is no local customization, and -a refuses it.
    if r.rc ~= 0 and op == "-a" and output(r):find("already defined") then
      op = "-m"
      r = semanage(op, rule)
    end
    local_rules = nil
    if r.rc ~= 0 then
      log.err("%s: semanage fcontext %s: %s", why, op, output(r))
      return NOK
    end
    changed = true
    if change == "delete" then
      log.info("deleted the file context %s (%s)", rule.target, FTYPES[ftype(rule)])
    else
      log.info("set the file context %s (%s): %s", rule.target, FTYPES[ftype(rule)], rule.setype)
    end
  end
  if not args.bool(rule.reload) then return OK end
  local todo
  if changed then
    todo = {}
    for _, p in ipairs(restore_paths(rule)) do
      if fs.exists(p) then todo[#todo + 1] = p end
    end
  else
    ret, todo = labels(rule)
    if ret ~= OK and #todo == 0 then return ret end
  end
  ret = OK
  for _, p in ipairs(todo) do
    if restore(p) ~= OK then ret = NOK end
  end
  return ret
end

local LIST = "semanage fcontext -l -C -n"
local ON = { [ENFORCE] = "1" }
local WWW = [[
/srv/www(/.*)?                                     all files          system_u:object_r:httpd_sys_content_t:s0
/srv/logs(/.*)?                                    directory          system_u:object_r:httpd_log_t:s0
/srv/none                                          regular file       <<None>>
/web = /var/www
]]
local NOMLS = "/srv/www(/.*)?                                     all files          system_u:object_r:httpd_sys_content_t\n"
local R = { target = "/srv/www(/.*)?", setype = "httpd_sys_content_t" }

local function with(t)
  local r = {}
  for k, v in pairs(R) do r[k] = v end
  for k, v in pairs(t) do r[k] = v end
  return r
end

obj.tests = {
  -- check
  {
    name = "on target",
    files = ON, exec = { [LIST] = { stdout = WWW } },
    rule = R, want = OK, want_out = "file context /srv/www(/.*)? (all files) is system_u:object_r:httpd_sys_content_t:s0, on target",
  },
  {
    name = "on target with user and level",
    files = ON, exec = { [LIST] = { stdout = WWW } },
    rule = with({ seuser = "system_u", selevel = "s0", ftype = "a", state = "present" }), want = OK,
  },
  {
    name = "without MLS",
    files = ON, exec = { [LIST] = { stdout = NOMLS } },
    rule = with({ seuser = "system_u" }), want = OK,
  },
  {
    name = "without MLS, a level asked",
    files = ON, exec = { [LIST] = { stdout = NOMLS } },
    rule = with({ selevel = "s0" }), want = NOK, want_out = "has the level none, target: s0",
  },
  {
    name = "another type",
    files = ON, exec = { [LIST] = { stdout = WWW } },
    rule = with({ setype = "public_content_t" }), want = NOK,
    want_out = "file context /srv/www(/.*)? (all files) has the type httpd_sys_content_t, target: public_content_t",
  },
  {
    name = "another user and level",
    files = ON, exec = { [LIST] = { stdout = WWW } },
    rule = with({ seuser = "user_u", selevel = "s0:c1" }), want = NOK,
    want_out = "has the user system_u, target: user_u, the level s0, target: s0:c1",
  },
  {
    name = "the file type matters",
    files = ON, exec = { [LIST] = { stdout = WWW } },
    rule = with({ ftype = "d" }), want = NOK,
    want_out = "file context /srv/www(/.*)? (directory) is not a local customization, target: httpd_sys_content_t",
  },
  {
    name = "a directory rule",
    files = ON, exec = { [LIST] = { stdout = WWW } },
    rule = { target = "/srv/logs(/.*)?", setype = "httpd_log_t", ftype = "d" }, want = OK,
  },
  {
    name = "a <<none>> rule",
    files = ON, exec = { [LIST] = { stdout = WWW } },
    rule = { target = "/srv/none", setype = "<<none>>", ftype = "f" }, want = OK,
  },
  {
    name = "not a local customization",
    files = ON, exec = { [LIST] = { stdout = "" } },
    rule = R, want = NOK, want_out = "is not a local customization, target: httpd_sys_content_t",
  },
  {
    name = "an equivalence is no rule",
    files = ON, exec = { [LIST] = { stdout = WWW } },
    rule = { target = "/web", setype = "httpd_sys_content_t" }, want = NOK,
  },
  {
    name = "absent, on target",
    files = ON, exec = { [LIST] = { stdout = WWW } },
    rule = { target = "/srv/www(/.*)?", ftype = "d", state = "absent" }, want = OK,
    want_out = "is not a local customization, on target",
  },
  {
    name = "absent, present",
    files = ON, exec = { [LIST] = { stdout = WWW } },
    rule = { target = "/srv/www(/.*)?", state = "absent" }, want = NOK,
    want_out = "is system_u:object_r:httpd_sys_content_t:s0, target: absent",
  },
  {
    name = "the list read once",
    files = ON, exec = { [LIST] = { stdout = WWW } },
    rules = { R, { target = "/srv/logs(/.*)?", setype = "httpd_log_t", ftype = "d" } }, want = OK,
  },
  {
    name = "semanage not installed",
    files = ON, paths = { semanage = "" },
    rule = R, want = NOK, want_out = "semanage is not installed (policycoreutils-python-utils)",
  },
  {
    name = "semanage fails",
    files = ON, exec = { [LIST] = { rc = 1, stderr = "ValueError: SELinux policy is not managed or store cannot be accessed.\n" } },
    rule = R, want = NOK, want_out = "store cannot be accessed",
  },
  {
    name = "SELinux disabled",
    rule = R, want = NOK, want_out = "SELinux is disabled", want_not_ran = "semanage",
  },
  {
    name = "SELinux disabled, ignored",
    rule = with({ ignore_selinux_state = true }), want = NA, want_not_ran = "semanage",
  },
  -- labels
  {
    name = "reload: the labels verified, on target",
    files = { [ENFORCE] = "1", ["/srv/www"] = { type = "dir" } },
    exec = { [LIST] = { stdout = WWW }, ["restorecon -n -v -R /srv/www"] = { stdout = "" } },
    rule = with({ reload = true }), want = OK, want_out = "the files of /srv/www are labeled as the file contexts say",
  },
  {
    name = "reload: files mislabeled",
    files = { [ENFORCE] = "1", ["/srv/www"] = { type = "dir" } },
    exec = {
      [LIST] = { stdout = WWW },
      ["restorecon -n -v -R /srv/www"] = { stdout = "Would relabel /srv/www/a from unconfined_u:object_r:var_t:s0 to unconfined_u:object_r:httpd_sys_content_t:s0\nWould relabel /srv/www/b from unconfined_u:object_r:var_t:s0 to unconfined_u:object_r:httpd_sys_content_t:s0\n" },
    },
    rule = with({ reload = true }), want = NOK, want_out = "2 files of /srv/www are not labeled as the file contexts say",
  },
  {
    name = "reload: restore_paths",
    files = { [ENFORCE] = "1", ["/srv/www/a"] = { type = "dir" } },
    exec = { [LIST] = { stdout = WWW }, ["restorecon -n -v -R /srv/www/a"] = { stdout = "" } },
    rule = with({ reload = true, restore_paths = { "/srv/www/a", "/srv/www/missing" } }), want = OK,
    want_out = "/srv/www/missing does not exist: nothing to relabel",
  },
  {
    name = "reload: a target without special character",
    files = { [ENFORCE] = "1", ["/srv/data"] = { type = "dir" } },
    exec = { [LIST] = { stdout = "/srv/data   directory   system_u:object_r:var_t:s0\n" }, ["restorecon -n -v -R /srv/data"] = { stdout = "" } },
    rule = { target = "/srv/data/", setype = "var_t", ftype = "d", reload = true }, want = NOK,
    want_ran = { "restorecon -n -v -R /srv/data" },
  },
  {
    name = "reload: restorecon not installed",
    files = { [ENFORCE] = "1", ["/srv/www"] = { type = "dir" } }, exec = { [LIST] = { stdout = WWW } }, paths = { restorecon = "" },
    rule = with({ reload = true }), want = NOK, want_out = "restorecon is not installed (policycoreutils)",
  },
  {
    name = "reload: the head of a target cut in a name",
    files = { [ENFORCE] = "1", ["/srv"] = { type = "dir" } },
    exec = { [LIST] = { stdout = "/srv/www.*   all files   system_u:object_r:httpd_sys_content_t:s0\n" }, ["restorecon -n -v -R /srv"] = { stdout = "" } },
    rule = { target = "/srv/www.*", setype = "httpd_sys_content_t", reload = true }, want = OK,
    want_ran = { "restorecon -n -v -R /srv" },
  },
  {
    name = "reload: the head of a target with an escaped dot",
    files = { [ENFORCE] = "1", ["/srv/www/index.html"] = "x" },
    exec = { [LIST] = { stdout = "/srv/www/index\\.html   regular file   system_u:object_r:httpd_sys_content_t:s0\n" }, ["restorecon -n -v -R /srv/www"] = { stdout = "" } },
    rule = { target = "/srv/www/index\\.html", setype = "httpd_sys_content_t", ftype = "f", reload = true },
    want = OK, want_ran = { "restorecon -n -v -R /srv/www" },
  },
  -- invalid rules
  { name = "no target", rule = { setype = "httpd_sys_content_t" }, want = NOK, want_out = "target must be the regular expression of absolute paths" },
  { name = "relative target", rule = { target = "srv(/.*)?", setype = "httpd_sys_content_t" }, want = NOK, want_out = "target must be" },
  { name = "target with a space", rule = { target = "/srv/a b", setype = "httpd_sys_content_t" }, want = NOK, want_out = "target must be" },
  { name = "no setype", rule = { target = "/srv" }, want = NOK, want_out = "setype is mandatory for state present" },
  { name = "invalid setype", rule = { target = "/srv", setype = "-a" }, want = NOK, want_out = "invalid setype -a" },
  { name = "invalid seuser", rule = { target = "/srv", setype = "var_t", seuser = "a b" }, want = NOK, want_out = "invalid seuser" },
  { name = "invalid selevel", rule = { target = "/srv", setype = "var_t", selevel = "s0 x" }, want = NOK, want_out = "invalid selevel" },
  { name = "invalid ftype", rule = { target = "/srv", setype = "var_t", ftype = "all files" }, want = NOK, want_out = "ftype must be a, f, d, c, b, s, l or p" },
  { name = "invalid state", rule = { target = "/srv", setype = "var_t", state = "query" }, want = NOK, want_out = "state must be present or absent" },
  { name = "setype of an absent rule", rule = { target = "/srv", setype = "var_t", state = "absent" }, want = NOK, want_out = "setype is for state present" },
  { name = "restore_paths without reload", rule = { target = "/srv", setype = "var_t", restore_paths = { "/srv" } }, want = NOK, want_out = "restore_paths is for reload" },
  { name = "relative restore_paths", rule = { target = "/srv", setype = "var_t", reload = true, restore_paths = { "srv" } }, want = NOK, want_out = "restore_paths must be a list of absolute paths" },
  { name = "reload of the root", rule = { target = "/.*", setype = "var_t", reload = true }, want = NOK, want_out = "reload needs restore_paths for the target /.*" },
  { name = "reload of a target cut at the root", rule = { target = "/srv.*", setype = "var_t", reload = true }, want = NOK, want_out = "reload needs restore_paths" },
  { name = "invalid boolean", rule = { target = "/srv", setype = "var_t", reload = "maybe" }, want = NOK, want_out = "reload must be a boolean" },
  { name = "unknown argument", rule = { target = "/srv", setype = "var_t", serole = "object_r" }, want = NOK, want_out = "unknown argument serole" },
  {
    name = "conflicting rules",
    rules = { R, with({ setype = "var_t" }) },
    want = NOK, want_out = "conflicting rules for the file context /srv/www(/.*)? (a)",
  },
  {
    name = "same target, other file types: no conflict",
    files = ON, exec = { [LIST] = { stdout = WWW } },
    rules = { R, { target = "/srv/www(/.*)?", ftype = "d", state = "absent" } }, want = OK,
  },
  -- fix
  {
    name = "fix: add",
    action = "fix",
    files = ON,
    exec = { [LIST] = { stdout = "" }, ["semanage fcontext -a -t httpd_sys_content_t -f a /srv/www(/.*)?"] = {} },
    rule = R, want = OK, want_ran = { LIST, "semanage fcontext -a -t httpd_sys_content_t -f a /srv/www(/.*)?" },
    want_out = "set the file context /srv/www(/.*)? (all files): httpd_sys_content_t",
  },
  {
    name = "fix: add with user and level",
    action = "fix",
    files = ON,
    exec = { [LIST] = { stdout = "" }, ["semanage fcontext -a -t httpd_sys_content_t -s system_u -r s0 -f d /srv/www(/.*)?"] = {} },
    rule = with({ seuser = "system_u", selevel = "s0", ftype = "d" }), want = OK,
    want_ran = { "semanage fcontext -a -t httpd_sys_content_t -s system_u -r s0 -f d /srv/www(/.*)?" },
  },
  {
    name = "fix: a rule of the policy is modified",
    action = "fix",
    files = ON,
    exec = {
      [LIST] = { stdout = "" },
      ["semanage fcontext -a -t httpd_sys_content_t -f a /srv/www(/.*)?"] = { rc = 1, stderr = "ValueError: File context for /srv/www(/.*)? already defined\n" },
      ["semanage fcontext -m -t httpd_sys_content_t -f a /srv/www(/.*)?"] = {},
    },
    rule = R, want = OK,
    want_ran = { "semanage fcontext -a -t httpd_sys_content_t -f a /srv/www(/.*)?", "semanage fcontext -m -t httpd_sys_content_t -f a /srv/www(/.*)?" },
  },
  {
    name = "fix: modify",
    action = "fix",
    files = ON,
    exec = { [LIST] = { stdout = WWW }, ["semanage fcontext -m -t public_content_t -f a /srv/www(/.*)?"] = {} },
    rule = with({ setype = "public_content_t" }), want = OK,
    want_ran = { "semanage fcontext -m -t public_content_t -f a /srv/www(/.*)?" }, want_not_ran = "semanage fcontext -a",
  },
  {
    name = "fix: delete",
    action = "fix",
    files = ON,
    exec = { [LIST] = { stdout = WWW }, ["semanage fcontext -d -f a /srv/www(/.*)?"] = {} },
    rule = { target = "/srv/www(/.*)?", state = "absent" }, want = OK,
    want_ran = { "semanage fcontext -d -f a /srv/www(/.*)?" }, want_out = "deleted the file context /srv/www(/.*)? (all files)",
  },
  {
    name = "fix on target changes nothing",
    action = "fix",
    files = ON, exec = { [LIST] = { stdout = WWW } },
    rule = R, want = OK, want_not_ran = { "semanage fcontext -a", "semanage fcontext -m", "semanage fcontext -d", "restorecon" },
  },
  {
    name = "fix: semanage fails",
    action = "fix",
    files = ON,
    exec = { [LIST] = { stdout = "" }, ["semanage fcontext -a -t nosuch_t -f a /srv/www(/.*)?"] = { rc = 1, stderr = "ValueError: Type nosuch_t is invalid, must be a file or device type\n" } },
    rule = with({ setype = "nosuch_t" }), want = NOK, want_out = "Type nosuch_t is invalid",
  },
  {
    name = "fix: the change relabels the files",
    action = "fix",
    files = { [ENFORCE] = "1", ["/srv/www"] = { type = "dir" } },
    exec = {
      [LIST] = { stdout = "" },
      ["semanage fcontext -a -t httpd_sys_content_t -f a /srv/www(/.*)?"] = {},
      ["restorecon -R /srv/www"] = {},
    },
    rule = with({ reload = true }), want = OK,
    want_ran = { "semanage fcontext -a -t httpd_sys_content_t -f a /srv/www(/.*)?", "restorecon -R /srv/www" },
    want_not_ran = "restorecon -n", want_out = "relabeled the files of /srv/www",
  },
  {
    name = "fix: no change, the files mislabeled are relabeled",
    action = "fix",
    files = { [ENFORCE] = "1", ["/srv/www"] = { type = "dir" } },
    exec = {
      [LIST] = { stdout = WWW },
      ["restorecon -n -v -R /srv/www"] = { stdout = "Would relabel /srv/www/a from a to b\n" },
      ["restorecon -R /srv/www"] = {},
    },
    rule = with({ reload = true }), want = OK,
    want_ran = { "restorecon -n -v -R /srv/www", "restorecon -R /srv/www" }, want_not_ran = "semanage fcontext -a",
  },
  {
    name = "fix: no change, the files on target",
    action = "fix",
    files = { [ENFORCE] = "1", ["/srv/www"] = { type = "dir" } },
    exec = { [LIST] = { stdout = WWW }, ["restorecon -n -v -R /srv/www"] = { stdout = "" } },
    rule = with({ reload = true }), want = OK, want_not_ran = "restorecon -R",
  },
  {
    name = "fix: restorecon fails",
    action = "fix",
    files = { [ENFORCE] = "1", ["/srv/www"] = { type = "dir" } },
    exec = {
      [LIST] = { stdout = "" },
      ["semanage fcontext -a -t httpd_sys_content_t -f a /srv/www(/.*)?"] = {},
      ["restorecon -R /srv/www"] = { rc = 1, stderr = "restorecon: Could not set context for /srv/www/a: Operation not supported\n" },
    },
    rule = with({ reload = true }), want = NOK, want_out = "Could not set context",
  },
  {
    name = "fix: a deletion relabels the files",
    action = "fix",
    files = { [ENFORCE] = "1", ["/data"] = { type = "dir" } },
    exec = {
      [LIST] = { stdout = WWW },
      ["semanage fcontext -d -f a /srv/www(/.*)?"] = {},
      ["restorecon -R /data"] = {},
    },
    rule = { target = "/srv/www(/.*)?", state = "absent", reload = true, restore_paths = "/data" }, want = OK,
    want_ran = { "semanage fcontext -d -f a /srv/www(/.*)?", "restorecon -R /data" },
  },
  {
    name = "fix: the list read again after a change",
    action = "fix",
    files = ON,
    exec = {
      [LIST] = { { stdout = "" }, { stdout = NOMLS } },
      ["semanage fcontext -a -t httpd_sys_content_t -f a /srv/www(/.*)?"] = {},
    },
    rules = { R, R }, want = OK,
    want_ran = { LIST, "semanage fcontext -a -t httpd_sys_content_t -f a /srv/www(/.*)?", LIST },
  },
  {
    name = "fix: SELinux disabled",
    action = "fix",
    rule = R, want = NOK, want_not_ran = "semanage",
  },
  { name = "fixable", action = "fixable", files = ON, rule = R, want = NA },
}

return obj
