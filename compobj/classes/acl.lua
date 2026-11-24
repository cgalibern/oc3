-- acl: an entry of the POSIX ACL of a file or a directory, or of the
-- default ACL of a directory, on the path alone or on its whole tree.
local text = require("text")
local args = require("args")
local account = require("account")

local KNOWN = { path = true, entity = true, etype = true, permissions = true, default = true, recursive = true,
  state = true, use_nfsv4_acls = true }

local ETYPES = { user = true, group = true, mask = true, other = true }

local obj = {
  class = "acl",
  prefix = "OSVC_COMP_ACL_",
  description = [[
* Verify an entry of the POSIX ACL of a file or a directory is present with its permissions, or absent
* An entry: etype user or group with an entity (a user or group name, or a numeric id) for a named entry; user, group, mask or other without entity for a base entry
* The default ACL of a directory with default, the one its new files inherit
* The whole tree of a directory with recursive; the check tells how many files differ, and the first one; a default entry concerns the directories of the tree only
* The permissions compared are the ones of the entry, not its effective ones under the mask
* A base entry always exists: it can't be absent
* setfacl recalculates the mask when it changes an entry, unless a rule of the same path and ACL sets the mask: it then keeps it. A recursive rule recalculates the masks of its tree: a rule setting the mask of a file of the tree goes after it
* A named entity is resolved to its id (getent, the account files without it) and the entries are compared by id: a user named by its name and by its uid is one entry. The rules are resolved when validated, to refuse two rules of one entry with different targets
* A user or group that does not exist: NOK for state present, OK for state absent
* Read with getfacl, changed with setfacl (package acl); a filesystem without ACL support fails the fix
* A missing path: NOK for state present, OK for state absent; the fix creates no file
* The NFSv4 ACLs are not supported
]],
  example = { path = "/srv/data", etype = "group", entity = "webadm", permissions = "rwx", default = true, state = "present" },
  form = {
    desc = "A rule setting an entry of the POSIX ACL of a file or a directory.",
    inputs = {
      { id = "path", label = "Path", type = "string", mandatory = true,
        help = "The absolute path of the file or the directory." },
      { id = "etype", label = "Entry type", type = "string", mandatory = true,
        candidates = { "user", "group", "mask", "other" },
        help = "The type of the entry: user, group, mask or other." },
      { id = "entity", label = "Entity", type = "string",
        help = "The user or group name, or numeric id, of a named user or group entry. Empty for a base entry: the owner, the owning group, the mask or the others." },
      { id = "permissions", label = "Permissions", type = "string",
        help = "The permissions of the entry for state present, as rwx, r-x, rx, or an octal digit. Empty for state absent." },
      { id = "default", label = "Default", type = "boolean", default = false,
        help = "The entry of the default ACL of a directory, inherited by the files created in it." },
      { id = "recursive", label = "Recursive", type = "boolean", default = false,
        help = "The entry on every file of the tree of the directory." },
      { id = "state", label = "State", type = "string", mandatory = true, default = "present",
        candidates = { "present", "absent" },
        help = "present: the entry exists with the permissions. absent: the named entry does not exist." },
    },
  },
}

-- perms returns the permissions as getfacl writes them (r-x), nil for
-- an invalid value: letters r, w, x and dashes, or an octal digit.
local function perms(v)
  if type(v) == "number" then v = tostring(v) end
  if type(v) ~= "string" then return nil end
  if v:find("^[0-7]$") then
    local n = tonumber(v)
    return (n >= 4 and "r" or "-") .. (n % 4 >= 2 and "w" or "-") .. (n % 2 == 1 and "x" or "-")
  end
  if v == "" or v:find("[^rwx%-]") then return nil end
  for _, c in ipairs({ "r", "w", "x" }) do
    local _, n = v:gsub(c, "")
    if n > 1 then return nil end
  end
  return (v:find("r") and "r" or "-") .. (v:find("w") and "w" or "-") .. (v:find("x") and "x" or "-")
end

local function entity(rule)
  if rule.entity == nil then return "" end
  if type(rule.entity) == "number" then return string.format("%d", rule.entity) end
  return rule.entity
end

local function state(rule) return rule.state or "present" end

-- key returns the entry of the rule as getfacl writes it, without its
-- permissions: default:user:bob, mask:.
local function key(rule)
  return (args.bool(rule.default) and "default:" or "") .. rule.etype .. ":" .. entity(rule)
end

-- ids caches the ids of the named entities, by etype and name: {id=} or
-- {err=}, err nil for a user or group that does not exist.
local ids = {}

-- resolve returns the id of the entity of the rule as getfacl -n writes
-- it, "" for a base entry; nil and the error of the lookup, nil alone for
-- a user or group that does not exist.
local function resolve(rule)
  local e = entity(rule)
  if e == "" or e:find("^%d+$") then return e end
  local k = rule.etype .. ":" .. e
  local c = ids[k]
  if c == nil then
    local a, err
    if rule.etype == "user" then a, err = account.user(e) else a, err = account.group(e) end
    if a ~= nil then
      c = { id = string.format("%d", rule.etype == "user" and a.uid or a.gid) }
    else
      c = { err = err }
    end
    ids[k] = c
  end
  return c.id, c.err
end

-- id_key returns the entry of the rule as getfacl -n writes it, without
-- its permissions: default:user:1001.
local function id_key(rule, id)
  return (args.bool(rule.default) and "default:" or "") .. rule.etype .. ":" .. id
end

-- The rules seen by validate, by path and entry, to find the conflicting
-- ones; the paths and ACLs whose mask a rule sets.
local seen, masks = {}, {}

local function mask_key(rule) return rule.path .. "\0" .. tostring(args.bool(rule.default) == true) end

function obj.validate(rule)
  if type(rule) ~= "table" then return "a rule is a dict" end
  local err = args.check_keys(rule, KNOWN)
  if err then return err end
  err = args.check_bools(rule, { "default", "recursive", "use_nfsv4_acls" })
  if err then return err end
  if args.bool(rule.use_nfsv4_acls) then
    return "use_nfsv4_acls is not supported: the NFSv4 ACLs are not POSIX ACLs, getfacl and setfacl don't read nor set them"
  end
  if type(rule.path) ~= "string" or rule.path:sub(1, 1) ~= "/" or rule.path:find("%c") then
    return "path must be an absolute path"
  end
  if rule.state == "query" then return "state query is no compliance: present or absent" end
  if rule.state ~= nil and rule.state ~= "present" and rule.state ~= "absent" then
    return "state must be present or absent"
  end
  if rule.etype == nil then return "etype is mandatory" end
  if not ETYPES[rule.etype] then return "etype must be user, group, mask or other" end
  local e = entity(rule)
  if type(e) ~= "string" then return "entity must be a string" end
  if e ~= "" then
    if rule.etype == "mask" or rule.etype == "other" then return "an entry " .. rule.etype .. " has no entity" end
    -- The entity is a field of the entry: no separator of the fields nor
    -- of the entries, no space getfacl would escape.
    if e:find("[%s%c:,]") or e:sub(1, 1) == "-" then return "invalid entity " .. string.format("%q", e) end
  end
  if state(rule) == "present" then
    if rule.permissions == nil then return "permissions is mandatory for state present" end
    if perms(rule.permissions) == nil then
      return "invalid permissions " .. tostring(rule.permissions) .. ": r, w, x and dashes, as rwx, r-x or rx, or an octal digit"
    end
  else
    if rule.permissions ~= nil then return "permissions is for state present" end
    if e == "" then
      return "a base entry (" .. rule.etype .. " without entity) always exists: it can't be absent"
    end
  end
  -- The lookup is a read, allowed in validate: a name and its id are one
  -- entry. An entity that does not resolve is compared by its name, and
  -- judged by the check.
  local id = resolve(rule)
  local k = rule.path .. "\0" .. id_key(rule, id or e)
  local want = state(rule) == "present" and perms(rule.permissions) or "absent"
  local prev = seen[k]
  if prev ~= nil and (prev.want ~= want or prev.recursive ~= (args.bool(rule.recursive) == true)) then
    return string.format("conflicting rules for the entry %s of %s, named %s by another rule", key(rule), rule.path, prev.name)
  end
  seen[k] = { want = want, recursive = args.bool(rule.recursive) == true, name = key(rule) }
  if rule.etype == "mask" then masks[mask_key(rule)] = true end
end

local function output(r) return text.trim(r.stderr .. r.stdout) end

-- unescape returns a name of getfacl, its special characters written \ooo.
local function unescape(s)
  return (s:gsub("\\(%d%d%d)", function(o) return string.char(tonumber(o, 8)) end))
end

-- read returns the ACLs of the path, of its tree with recursive: a list
-- of {file=, entries={[default:user:1001]=r-x}}; nil and why on failure.
local function read(rule)
  -- The ids, not the names getfacl would resolve: the entries are compared
  -- by id.
  local argv = { "getfacl", "--absolute-names", "-n" }
  if args.bool(rule.recursive) then argv[#argv + 1] = "-R" end
  argv[#argv + 1] = rule.path
  local r = cmd.read(argv)
  if r.rc == 127 then return nil, "getfacl is not installed (package acl)" end
  if r.rc ~= 0 then return nil, "getfacl: " .. output(r) end
  local blocks, cur = {}, nil
  for _, line in ipairs(text.lines(r.stdout)) do
    local file = line:match("^# file: (.*)$")
    if file then
      cur = { file = unescape(file), entries = {} }
      blocks[#blocks + 1] = cur
    elseif line ~= "" and line:sub(1, 1) ~= "#" then
      if cur == nil then
        cur = { file = rule.path, entries = {} }
        blocks[#blocks + 1] = cur
      end
      line = line:gsub("%s*#.*$", "")
      local k, p = line:match("^(.*):([rwxtTsS%-]+)$")
      if k == nil then return nil, "unexpected getfacl output: " .. line end
      cur.entries[unescape(k)] = p:sub(1, 3)
    end
  end
  if #blocks == 0 then return nil, "getfacl: no ACL for " .. rule.path end
  return blocks
end

local function has_default(block)
  for k in pairs(block.entries) do
    if text.startswith(k, "default:") then return true end
  end
  return false
end

-- diff returns why the entry of the block is off target, nil on target.
-- The default entry of a file of the tree of a directory is out of scope:
-- skip is true then.
local function diff(rule, block, top, id)
  local k = key(rule)
  local got = block.entries[id_key(rule, id)]
  if state(rule) == "absent" then
    if got ~= nil then return string.format("%s has the entry %s:%s, target: absent", block.file, k, got) end
    return nil
  end
  if args.bool(rule.default) and not top and got == nil and not has_default(block) then
    local st = fs.stat(block.file)
    if st ~= nil and st.type ~= "dir" then return nil, true end
  end
  local want = perms(rule.permissions)
  if got == nil then
    return string.format("%s has no entry %s, target: %s:%s", block.file, entity(rule) == "" and k .. ":" or k, k, want)
  end
  if got ~= want then return string.format("%s has the entry %s:%s, target: %s:%s", block.file, k, got, k, want) end
  return nil
end

-- status returns the exit code of the check and, when NOK, true for an
-- entry to change.
local function status(rule)
  local st = fs.stat(rule.path)
  if st == nil then
    if state(rule) == "absent" then
      log.info("%s does not exist: no entry %s", rule.path, key(rule))
      return OK
    end
    log.err("%s does not exist", rule.path)
    return NOK
  end
  if args.bool(rule.default) and st.type ~= "dir" then
    log.err("%s is not a directory: a default ACL is the one of a directory", rule.path)
    return NOK
  end
  if args.bool(rule.recursive) and st.type ~= "dir" then
    log.err("%s is not a directory: recursive is for a tree", rule.path)
    return NOK
  end
  local id, err = resolve(rule)
  if id == nil then
    if err ~= nil then
      log.err("%s: entry %s: %s", rule.path, key(rule), err)
      return NOK
    end
    if state(rule) == "absent" then
      log.info("%s: no such %s %s: no entry %s", rule.path, rule.etype, entity(rule), key(rule))
      return OK
    end
    log.err("%s: no such %s %s", rule.path, rule.etype, entity(rule))
    return NOK
  end
  local blocks
  blocks, err = read(rule)
  if blocks == nil then
    log.err("%s: %s", rule.path, err)
    return NOK
  end
  local first, n, total = nil, 0, 0
  for i, block in ipairs(blocks) do
    local why, skip = diff(rule, block, i == 1, id)
    if not skip then total = total + 1 end
    if why then
      n = n + 1
      first = first or why
    end
  end
  local target = state(rule) == "absent" and "absent" or (key(rule) .. ":" .. perms(rule.permissions))
  if n == 0 then
    if args.bool(rule.recursive) then
      log.info("the %d files of the tree %s are on target: %s", total, rule.path, target)
    else
      log.info("%s is on target: %s", rule.path, target)
    end
    return OK
  end
  if args.bool(rule.recursive) then
    log.err("%d of the %d files of the tree %s are off target (%s), as %s", n, total, rule.path, target, first)
  else
    log.err(first)
  end
  return NOK, true
end

function obj.check(rule)
  return (status(rule))
end

function obj.fixable(rule)
  return NA
end

function obj.fix(rule)
  local ret, change = status(rule)
  if not change then return ret end
  local argv = { "setfacl" }
  if args.bool(rule.recursive) then argv[#argv + 1] = "-R" end
  if args.bool(rule.default) then argv[#argv + 1] = "-d" end
  -- The mask a rule sets is not recalculated by the change of another entry.
  if rule.etype ~= "mask" and masks[mask_key(rule)] then argv[#argv + 1] = "-n" end
  local spec = rule.etype .. ":" .. resolve(rule)
  if state(rule) == "present" then
    argv[#argv + 1] = "-m"
    argv[#argv + 1] = spec .. ":" .. perms(rule.permissions)
  else
    argv[#argv + 1] = "-x"
    argv[#argv + 1] = spec
  end
  argv[#argv + 1] = rule.path
  local r = cmd.change(argv)
  if r.rc ~= 0 then
    if r.rc == 127 then
      log.err("%s: setfacl is not installed (package acl)", rule.path)
    else
      log.err("%s: setfacl: %s", rule.path, output(r))
    end
    return NOK
  end
  if state(rule) == "present" then
    log.info("set the entry %s:%s of %s%s", key(rule), perms(rule.permissions), rule.path,
      args.bool(rule.recursive) and " and its tree" or "")
  else
    log.info("removed the entry %s of %s%s", key(rule), rule.path, args.bool(rule.recursive) and " and its tree" or "")
  end
  return OK
end

local D = { type = "dir" }

local PASSWD = "root:x:0:0:root:/root:/bin/sh\nbob:x:1001:1001::/home/bob:/bin/sh\nnobody:x:65534:65534:nobody:/nonexistent:/usr/sbin/nologin\n"
local GROUP = "root:x:0:\nweb:x:2001:bob\nnogroup:x:65534:\n"

local function with_accounts(files)
  files["/etc/passwd"] = PASSWD
  files["/etc/group"] = GROUP
  return files
end

local DATA = with_accounts({ ["/srv/data"] = D })

local function acl(file, lines)
  return "# file: " .. file .. "\n# owner: root\n# group: root\n" .. table.concat(lines, "\n") .. "\n\n"
end

local PLAIN = acl("/srv/data", { "user::rwx", "group::r-x", "other::r-x" })
local NAMED = acl("/srv/data", { "user::rwx", "user:1001:rwx", "group::r-x", "group:2001:r-x\t#effective:r--",
  "mask::r--", "other::---", "default:user::rwx", "default:user:1001:r-x", "default:group::r-x", "default:mask::r-x",
  "default:other::---" })
local FILE = acl("/srv/data/f", { "user::rw-", "user:1001:rw-", "group::r--", "mask::rw-", "other::r--" })
local GET = "getfacl --absolute-names -n /srv/data"
local GETR = "getfacl --absolute-names -n -R /srv/data"

local TREE = acl("/srv/data", { "user::rwx", "user:1001:rwx", "group::r-x", "mask::rwx", "other::r-x" })
  .. acl("/srv/data/a", { "user::rw-", "user:1001:rwx", "group::r--", "mask::rwx", "other::r--" })
  .. acl("/srv/data/b", { "user::rw-", "user:1001:r--", "group::r--", "mask::r--", "other::r--" })
  .. acl("/srv/data/sub", { "user::rwx", "group::r-x", "other::r-x" })
  .. acl("/srv/data/sub/my\\040file", { "user::rw-", "group::r--", "other::r--" })
local TREE_FIXED = acl("/srv/data", { "user::rwx", "user:1001:rwx", "group::r-x", "mask::rwx", "other::r-x" })
  .. acl("/srv/data/a", { "user::rw-", "user:1001:rwx", "group::r--", "mask::rwx", "other::r--" })

local DTREE = acl("/srv/data", { "user::rwx", "group::r-x", "other::r-x", "default:user::rwx", "default:group:2001:rwx",
  "default:group::r-x", "default:mask::rwx", "default:other::r-x" })
  .. acl("/srv/data/f", { "user::rw-", "group::r--", "other::r--" })
  .. acl("/srv/data/sub", { "user::rwx", "group::r-x", "other::r-x" })

obj.tests = {
  -- check
  {
    name = "named user entry, on target",
    files = DATA, exec = { [GET] = { stdout = NAMED } },
    rule = { path = "/srv/data", etype = "user", entity = "bob", permissions = "rwx" }, want = OK,
    want_out = "/srv/data is on target: user:bob:rwx", want_not_ran = "setfacl",
  },
  {
    name = "permissions without dashes, in another order",
    files = DATA, exec = { [GET] = { stdout = NAMED } },
    rule = { path = "/srv/data", etype = "user", entity = "bob", permissions = "xwr", state = "present" }, want = OK,
  },
  {
    name = "permissions as an octal digit",
    files = DATA, exec = { [GET] = { stdout = NAMED } },
    rule = { path = "/srv/data", etype = "group", entity = "web", permissions = 5 }, want = OK,
  },
  {
    name = "the entry is compared, not its effective permissions",
    files = DATA, exec = { [GET] = { stdout = NAMED } },
    rule = { path = "/srv/data", etype = "group", entity = "web", permissions = "r-x" }, want = OK,
  },
  {
    name = "named entry with other permissions",
    files = DATA, exec = { [GET] = { stdout = NAMED } },
    rule = { path = "/srv/data", etype = "user", entity = "bob", permissions = "r-x" }, want = NOK,
    want_out = "/srv/data has the entry user:bob:rwx, target: user:bob:r-x",
  },
  {
    name = "named entry missing",
    files = DATA, exec = { [GET] = { stdout = PLAIN } },
    rule = { path = "/srv/data", etype = "user", entity = "bob", permissions = "rwx" }, want = NOK,
    want_out = "/srv/data has no entry user:bob, target: user:bob:rwx",
  },
  {
    name = "base entries",
    files = DATA, exec = { [GET] = { stdout = NAMED } },
    rules = {
      { path = "/srv/data", etype = "user", permissions = "rwx" },
      { path = "/srv/data", etype = "group", entity = "", permissions = "r-x" },
      { path = "/srv/data", etype = "mask", permissions = "r--" },
      { path = "/srv/data", etype = "other", permissions = "---" },
    },
    want = OK,
  },
  {
    name = "base entry off target",
    files = DATA, exec = { [GET] = { stdout = NAMED } },
    rule = { path = "/srv/data", etype = "other", permissions = "r-x" }, want = NOK,
    want_out = "/srv/data has the entry other::---, target: other::r-x",
  },
  {
    name = "default entry, on target",
    files = DATA, exec = { [GET] = { stdout = NAMED } },
    rule = { path = "/srv/data", etype = "user", entity = "bob", permissions = "rx", default = true }, want = OK,
    want_out = "/srv/data is on target: default:user:bob:r-x",
  },
  {
    name = "default entry, no default ACL",
    files = DATA, exec = { [GET] = { stdout = PLAIN } },
    rule = { path = "/srv/data", etype = "mask", permissions = "rwx", default = "yes" }, want = NOK,
    want_out = "has no entry default:mask::, target: default:mask::rwx",
  },
  {
    name = "default entry of a file",
    files = with_accounts({ ["/srv/data/f"] = "x" }),
    rule = { path = "/srv/data/f", etype = "user", entity = "bob", permissions = "r", default = true }, want = NOK,
    want_out = "/srv/data/f is not a directory", want_not_ran = "getfacl",
  },
  {
    name = "a file",
    files = with_accounts({ ["/srv/data/f"] = "x" }), exec = { ["getfacl --absolute-names -n /srv/data/f"] = { stdout = FILE } },
    rule = { path = "/srv/data/f", etype = "user", entity = "bob", permissions = "rw-" }, want = OK,
  },
  {
    name = "absent, on target",
    files = DATA, exec = { [GET] = { stdout = PLAIN } },
    rule = { path = "/srv/data", etype = "user", entity = "bob", state = "absent" }, want = OK,
    want_out = "/srv/data is on target: absent",
  },
  {
    name = "absent, the entry exists",
    files = DATA, exec = { [GET] = { stdout = NAMED } },
    rule = { path = "/srv/data", etype = "group", entity = "web", state = "absent" }, want = NOK,
    want_out = "/srv/data has the entry group:web:r-x, target: absent",
  },
  {
    name = "absent default entry, only the access one exists",
    files = DATA, exec = { [GET] = { stdout = NAMED } },
    rule = { path = "/srv/data", etype = "group", entity = "web", state = "absent", default = true }, want = OK,
  },
  {
    name = "numeric entity, numeric ids read",
    files = DATA,
    exec = { ["getfacl --absolute-names -n /srv/data"] = { stdout = acl("/srv/data", { "user::rwx", "user:1001:r-x", "group::r-x", "mask::r-x", "other::r-x" }) } },
    rule = { path = "/srv/data", etype = "user", entity = 1001, permissions = "r-x" }, want = OK,
  },
  {
    name = "missing path, present",
    rule = { path = "/srv/data", etype = "user", entity = "bob", permissions = "rwx" }, want = NOK,
    want_out = "/srv/data does not exist", want_not_ran = "getfacl",
  },
  {
    name = "missing path, absent",
    rule = { path = "/srv/data", etype = "user", entity = "bob", state = "absent" }, want = OK,
    want_out = "/srv/data does not exist: no entry user:bob",
  },
  {
    name = "getfacl not installed",
    files = DATA, paths = { getfacl = "" },
    rule = { path = "/srv/data", etype = "user", entity = "bob", permissions = "rwx" }, want = NOK,
    want_out = "getfacl is not installed (package acl)",
  },
  {
    name = "getfacl fails",
    files = DATA,
    exec = { [GET] = { rc = 1, stderr = "getfacl: /srv/data: Permission denied\n" } },
    rule = { path = "/srv/data", etype = "user", entity = "bob", permissions = "rwx" }, want = NOK,
    want_out = "Permission denied",
  },
  {
    name = "unexpected getfacl output",
    files = DATA, exec = { [GET] = { stdout = "garbage\n" } },
    rule = { path = "/srv/data", etype = "user", entity = "bob", permissions = "rwx" }, want = NOK,
    want_out = "unexpected getfacl output: garbage",
  },
  -- names and ids
  {
    name = "getfacl -n: a name compared with the id",
    files = DATA,
    exec = { [GET] = { stdout = acl("/srv/data", { "user::rwx", "user:65534:r-x", "group::r-x", "group:65534:r--", "mask::r-x", "other::r-x" }) } },
    rules = {
      { path = "/srv/data", etype = "user", entity = "nobody", permissions = "r-x" },
      { path = "/srv/data", etype = "group", entity = "nogroup", permissions = "r--" },
    },
    want = OK, want_out = "/srv/data is on target: user:nobody:r-x",
  },
  {
    name = "a user by name and by id, the same target",
    files = DATA,
    exec = { [GET] = { stdout = acl("/srv/data", { "user::rwx", "user:65534:r-x", "group::r-x", "mask::r-x", "other::r-x" }) } },
    rules = {
      { path = "/srv/data", etype = "user", entity = "nobody", permissions = "r-x" },
      { path = "/srv/data", etype = "user", entity = 65534, permissions = "rx" },
    },
    want = OK, want_out = { "/srv/data is on target: user:nobody:r-x", "/srv/data is on target: user:65534:r-x" },
  },
  {
    name = "a user by name and by id, other targets",
    files = DATA,
    rules = {
      { path = "/srv/data", etype = "user", entity = "nobody", permissions = "r-x" },
      { path = "/srv/data", etype = "user", entity = "65534", permissions = "rw-" },
    },
    want = NOK, want_out = "conflicting rules for the entry user:65534 of /srv/data, named user:nobody by another rule",
    want_not_ran = "getfacl",
  },
  {
    name = "a group by name and by id, other targets",
    files = DATA,
    rules = {
      { path = "/srv/data", etype = "group", entity = 2001, state = "absent" },
      { path = "/srv/data", etype = "group", entity = "web", permissions = "r-x" },
    },
    want = NOK, want_out = "conflicting rules for the entry group:web of /srv/data, named group:2001 by another rule",
  },
  {
    name = "a user and a group of the same id are not the same entry",
    files = DATA,
    exec = { [GET] = { stdout = acl("/srv/data", { "user::rwx", "user:65534:r-x", "group::r-x", "mask::r-x", "other::r-x" }) } },
    rules = {
      { path = "/srv/data", etype = "user", entity = "nobody", permissions = "r-x" },
      { path = "/srv/data", etype = "group", entity = "65534", state = "absent" },
    },
    want = OK,
  },
  {
    name = "an unknown user, present",
    files = DATA,
    rule = { path = "/srv/data", etype = "user", entity = "alice", permissions = "r-x" }, want = NOK,
    want_out = "/srv/data: no such user alice", want_not_ran = "getfacl",
  },
  {
    name = "an unknown group, absent",
    files = DATA,
    rule = { path = "/srv/data", etype = "group", entity = "nosuch", state = "absent" }, want = OK,
    want_out = "/srv/data: no such group nosuch: no entry group:nosuch", want_not_ran = "getfacl",
  },
  {
    name = "an unknown user, fix",
    action = "fix",
    files = DATA,
    rule = { path = "/srv/data", etype = "user", entity = "alice", permissions = "r-x" }, want = NOK,
    want_not_ran = { "getfacl", "setfacl" },
  },
  {
    name = "the lookup fails",
    files = { ["/srv/data"] = D },
    rule = { path = "/srv/data", etype = "user", entity = "bob", permissions = "r-x" }, want = NOK,
    want_out = "/srv/data: entry user:bob:", want_not_ran = "getfacl",
  },
  {
    name = "resolved by getent",
    files = { ["/srv/data"] = D },
    exec = {
      ["getent passwd carol"] = { stdout = "carol:*:5000:5000:Carol:/home/carol:/bin/sh\n" },
      [GET] = { stdout = acl("/srv/data", { "user::rwx", "user:5000:r-x", "group::r-x", "mask::r-x", "other::r-x" }) },
    },
    rule = { path = "/srv/data", etype = "user", entity = "carol", permissions = "r-x" }, want = OK,
    want_ran = { "getent passwd carol", GET },
  },
  {
    name = "the fix sets the id",
    action = "fix",
    files = DATA,
    exec = { [GET] = { stdout = PLAIN }, ["setfacl -m group:65534:r-- /srv/data"] = {} },
    rule = { path = "/srv/data", etype = "group", entity = "nogroup", permissions = "r" }, want = OK,
    want_ran = { "setfacl -m group:65534:r-- /srv/data" }, want_out = "set the entry group:nogroup:r-- of /srv/data",
  },
  -- recursive check
  {
    name = "recursive: the number of files off target, and the first",
    files = DATA, exec = { [GETR] = { stdout = TREE } },
    rule = { path = "/srv/data", etype = "user", entity = "bob", permissions = "rwx", recursive = true }, want = NOK,
    want_out = "3 of the 5 files of the tree /srv/data are off target (user:bob:rwx), as /srv/data/b has the entry user:bob:r--, target: user:bob:rwx",
  },
  {
    name = "recursive: on target",
    files = DATA, exec = { [GETR] = { stdout = TREE_FIXED } },
    rule = { path = "/srv/data", etype = "user", entity = "bob", permissions = "rwx", recursive = true }, want = OK,
    want_out = "the 2 files of the tree /srv/data are on target",
  },
  {
    name = "recursive: absent",
    files = DATA, exec = { [GETR] = { stdout = TREE } },
    rule = { path = "/srv/data", etype = "user", entity = "bob", state = "absent", recursive = true }, want = NOK,
    want_out = "3 of the 5 files of the tree /srv/data are off target (absent), as /srv/data has the entry user:bob:rwx",
  },
  {
    name = "recursive default: the files are out of scope",
    files = with_accounts({ ["/srv/data"] = D, ["/srv/data/f"] = "x", ["/srv/data/sub"] = D }), exec = { [GETR] = { stdout = DTREE } },
    rule = { path = "/srv/data", etype = "group", entity = "web", permissions = "rwx", recursive = true, default = true },
    want = NOK, want_out = "1 of the 2 files of the tree /srv/data are off target (default:group:web:rwx), as /srv/data/sub has no entry",
  },
  {
    name = "recursive on a file",
    files = with_accounts({ ["/srv/data/f"] = "x" }),
    rule = { path = "/srv/data/f", etype = "user", entity = "bob", permissions = "rwx", recursive = true }, want = NOK,
    want_out = "recursive is for a tree",
  },
  -- invalid rules
  { name = "no path", rule = { etype = "user", entity = "bob", permissions = "rwx" }, want = NOK, want_out = "path must be an absolute path" },
  { name = "relative path", rule = { path = "srv", etype = "user", entity = "bob", permissions = "rwx" }, want = NOK, want_out = "path must be an absolute path" },
  { name = "no etype", rule = { path = "/srv", entity = "bob", permissions = "rwx" }, want = NOK, want_out = "etype is mandatory" },
  { name = "invalid etype", rule = { path = "/srv", etype = "owner", permissions = "rwx" }, want = NOK, want_out = "etype must be user, group, mask or other" },
  { name = "entity of a mask", rule = { path = "/srv", etype = "mask", entity = "bob", permissions = "rwx" }, want = NOK, want_out = "an entry mask has no entity" },
  { name = "entity with a separator", rule = { path = "/srv", etype = "user", entity = "bob,user:root", permissions = "rwx" }, want = NOK, want_out = "invalid entity" },
  { name = "entity as an option", rule = { path = "/srv", etype = "user", entity = "-R", permissions = "rwx" }, want = NOK, want_out = "invalid entity" },
  { name = "no permissions", rule = { path = "/srv", etype = "user", entity = "bob" }, want = NOK, want_out = "permissions is mandatory for state present" },
  { name = "invalid permissions", rule = { path = "/srv", etype = "user", entity = "bob", permissions = "rwX" }, want = NOK, want_out = "invalid permissions rwX" },
  { name = "a permission twice", rule = { path = "/srv", etype = "user", entity = "bob", permissions = "rr" }, want = NOK, want_out = "invalid permissions rr" },
  { name = "invalid octal permissions", rule = { path = "/srv", etype = "user", entity = "bob", permissions = 8 }, want = NOK, want_out = "invalid permissions 8" },
  { name = "permissions of an absent entry", rule = { path = "/srv", etype = "user", entity = "bob", permissions = "r", state = "absent" }, want = NOK, want_out = "permissions is for state present" },
  { name = "absent base entry", rule = { path = "/srv", etype = "mask", state = "absent" }, want = NOK, want_out = "always exists: it can't be absent" },
  { name = "state query", rule = { path = "/srv", etype = "user", entity = "bob", state = "query" }, want = NOK, want_out = "state query is no compliance" },
  { name = "invalid state", rule = { path = "/srv", etype = "user", entity = "bob", permissions = "r", state = "on" }, want = NOK, want_out = "state must be present or absent" },
  { name = "nfsv4 acls", rule = { path = "/srv", etype = "user", entity = "bob", permissions = "r", use_nfsv4_acls = true }, want = NOK, want_out = "use_nfsv4_acls is not supported" },
  {
    name = "nfsv4 acls false is accepted",
    files = DATA, exec = { [GET] = { stdout = NAMED } },
    rule = { path = "/srv/data", etype = "user", entity = "bob", permissions = "rwx", use_nfsv4_acls = false }, want = OK,
  },
  { name = "invalid boolean", rule = { path = "/srv", etype = "user", entity = "bob", permissions = "r", recursive = "maybe" }, want = NOK, want_out = "recursive must be a boolean" },
  { name = "unknown argument", rule = { path = "/srv", etype = "user", entity = "bob", permissions = "r", follow = true }, want = NOK, want_out = "unknown argument follow" },
  {
    name = "conflicting rules",
    rules = {
      { path = "/srv", etype = "user", entity = "bob", permissions = "r" },
      { path = "/srv", etype = "user", entity = "bob", state = "absent" },
    },
    want = NOK, want_out = "conflicting rules for the entry user:bob of /srv",
  },
  -- fix
  {
    name = "fix: add a named entry",
    action = "fix",
    files = DATA,
    exec = { [GET] = { stdout = PLAIN }, ["setfacl -m user:1001:rwx /srv/data"] = {} },
    rule = { path = "/srv/data", etype = "user", entity = "bob", permissions = "rwx" }, want = OK,
    want_ran = { GET, "setfacl -m user:1001:rwx /srv/data" }, want_out = "set the entry user:bob:rwx of /srv/data",
  },
  {
    name = "fix on target changes nothing",
    action = "fix",
    files = DATA, exec = { [GET] = { stdout = NAMED } },
    rule = { path = "/srv/data", etype = "user", entity = "bob", permissions = "rwx" }, want = OK,
    want_not_ran = "setfacl",
  },
  {
    name = "fix: a base entry",
    action = "fix",
    files = DATA,
    exec = { [GET] = { stdout = NAMED }, ["setfacl -m other::r-x /srv/data"] = {} },
    rule = { path = "/srv/data", etype = "other", permissions = "5" }, want = OK,
    want_ran = { "setfacl -m other::r-x /srv/data" },
  },
  {
    name = "fix: a default entry, recursive",
    action = "fix",
    files = with_accounts({ ["/srv/data"] = D, ["/srv/data/f"] = "x", ["/srv/data/sub"] = D }),
    exec = { [GETR] = { stdout = DTREE }, ["setfacl -R -d -m group:2001:rwx /srv/data"] = {} },
    rule = { path = "/srv/data", etype = "group", entity = "web", permissions = "rwx", recursive = true, default = true },
    want = OK, want_ran = { "setfacl -R -d -m group:2001:rwx /srv/data" }, want_out = "of /srv/data and its tree",
  },
  {
    name = "fix: remove an entry",
    action = "fix",
    files = DATA,
    exec = { [GET] = { stdout = NAMED }, ["setfacl -d -x user:1001 /srv/data"] = {} },
    rule = { path = "/srv/data", etype = "user", entity = "bob", state = "absent", default = true }, want = OK,
    want_ran = { "setfacl -d -x user:1001 /srv/data" }, want_out = "removed the entry default:user:bob of /srv/data",
  },
  {
    name = "fix: absent on a missing path changes nothing",
    action = "fix",
    rule = { path = "/srv/data", etype = "user", entity = "bob", state = "absent" }, want = OK,
    want_not_ran = "setfacl",
  },
  {
    name = "fix: a missing path is not created",
    action = "fix",
    rule = { path = "/srv/data", etype = "user", entity = "bob", permissions = "r" }, want = NOK,
    want_not_ran = "setfacl",
  },
  {
    name = "fix: the mask a rule sets is kept",
    action = "fix",
    files = DATA,
    exec = {
      [GET] = { stdout = PLAIN },
      ["setfacl -n -m user:1001:rwx /srv/data"] = {},
      ["setfacl -m mask::r-x /srv/data"] = {},
    },
    rules = {
      { path = "/srv/data", etype = "mask", permissions = "r-x" },
      { path = "/srv/data", etype = "user", entity = "bob", permissions = "rwx" },
    },
    want = OK, want_ran = { "setfacl -m mask::r-x /srv/data", "setfacl -n -m user:1001:rwx /srv/data" },
  },
  {
    name = "fix: the mask of the access ACL is no mask of the default one",
    action = "fix",
    files = DATA,
    exec = {
      [GET] = { stdout = PLAIN },
      ["setfacl -d -m user:1001:rwx /srv/data"] = {},
      ["setfacl -m mask::r-x /srv/data"] = {},
    },
    rules = {
      { path = "/srv/data", etype = "mask", permissions = "r-x" },
      { path = "/srv/data", etype = "user", entity = "bob", permissions = "rwx", default = true },
    },
    want = OK, want_ran = { "setfacl -d -m user:1001:rwx /srv/data" },
  },
  {
    name = "fix: setfacl fails",
    action = "fix",
    files = DATA,
    exec = {
      [GET] = { stdout = PLAIN },
      ["setfacl -m user:1001:rwx /srv/data"] = { rc = 1, stderr = "setfacl: /srv/data: Operation not supported\n" },
    },
    rule = { path = "/srv/data", etype = "user", entity = "bob", permissions = "rwx" }, want = NOK,
    want_out = "setfacl: setfacl: /srv/data: Operation not supported",
  },
  {
    name = "fix: setfacl not installed",
    action = "fix",
    files = DATA, exec = { [GET] = { stdout = PLAIN } }, paths = { setfacl = "" },
    rule = { path = "/srv/data", etype = "user", entity = "bob", permissions = "rwx" }, want = NOK,
    want_out = "setfacl is not installed (package acl)",
  },
  {
    name = "fix then check: on target",
    action = "fix",
    files = DATA,
    exec = {
      [GET] = { { stdout = PLAIN }, { stdout = acl("/srv/data", { "user::rwx", "user:1001:rwx", "group::r-x", "mask::rwx", "other::r-x" }) } },
      ["setfacl -m user:1001:rwx /srv/data"] = {},
    },
    rules = {
      { path = "/srv/data", etype = "user", entity = "bob", permissions = "rwx" },
      { path = "/srv/data", etype = "user", entity = "bob", permissions = "rwx" },
    },
    want = OK, want_out = "/srv/data is on target: user:bob:rwx",
  },
  { name = "fixable", action = "fixable", files = DATA, rule = { path = "/srv/data", etype = "other", permissions = "r" }, want = NA },
}

return obj
