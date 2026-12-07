-- limits: a limit of pam_limits, a line of /etc/security/limits.conf or of
-- a file of /etc/security/limits.d.
local text = require("text")
local args = require("args")
local backup = require("backup")

local CONF = "/etc/security/limits.conf"
local DROPIN = "/etc/security/limits.d"

local TYPES = { soft = true, hard = true, ["-"] = true }

-- The items of limits.conf(5).
local ITEMS = {
  core = true, data = true, fsize = true, memlock = true, nofile = true, rss = true, stack = true,
  cpu = true, nproc = true, as = true, maxlogins = true, maxsyslogins = true, nonewprivs = true,
  priority = true, locks = true, sigpending = true, msgqueue = true, nice = true, rtprio = true,
}

-- The values standing for no limit.
local UNLIMITED = { unlimited = true, infinity = true, ["-1"] = true }

-- The items of a signed value, no limit having no meaning there.
local SIGNED = { nice = true, priority = true }

local KNOWN = {
  domain = true, limit_type = true, limit_item = true, value = true, dest = true,
  use_max = true, use_min = true, comment = true, backup = true, create = true,
}

local UNSUPPORTED = {
  mode = "a limits file keeps its mode, 0644 when created",
  owner = "a limits file keeps its owner, root when created",
  group = "a limits file keeps its group, root when created",
  attributes = "the file attributes are not set",
  seuser = "the SELinux context is not set",
  serole = "the SELinux context is not set",
  setype = "the SELinux context is not set",
  selevel = "the SELinux context is not set",
  unsafe_writes = "the file is always replaced atomically",
}

local obj = {
  class = "limits",
  prefix = "OSVC_COMP_LIMITS_",
  description = [[
* Verify a limit of pam_limits: the line of a domain, a type and an item, in /etc/security/limits.conf or in a file of /etc/security/limits.d (dest)
* The line of the domain, type and item is set in place, the later lines of the same domain, type and item removed; or a line is added at the end of the file
* With use_max (or use_min), a current value bigger (or smaller) than the rule's is kept; unlimited, infinity and -1 are bigger than any number
* The comments and the other lines are kept; a comment of the rule goes on the line written
* A missing file is created (create, the default), in an existing directory only
* pam_limits reads limits.conf, then the files of limits.d whose name ends with .conf, sorted by name, byte by byte; the effect is the one of the files concatenated in that order
* For an item, a line of a user wins over a line of a group, which wins over a line of *; between two lines of the same kind, the last read wins: a line of limits.conf is overridden by a line of limits.d. A check notes the other files setting the same limit
* Prefer a file of limits.d of the rules, as /etc/security/limits.d/90-compliance.conf, to an edit of limits.conf
* The group and * lines apply to root too, but maxlogins and maxsyslogins, which never limit root; set a limit of root with the domain root, as some older releases of pam_limits skip the other lines for it
* A line of a domain with the type - and no item disables every limit of that domain: no limit applies to its sessions
]],
  example = { domain = "*", limit_type = "hard", limit_item = "core", value = 0, dest = "/etc/security/limits.d/90-hardening.conf" },
  form = {
    desc = "A rule setting a limit of pam_limits, a line of limits.conf or of a file of limits.d.",
    inputs = {
      { id = "domain", label = "Domain", type = "string", mandatory = true,
        help = "A user name, a group name as @group, a wildcard *, a group for maxlogins as %group, or a uid or gid range as 1000: or @1000:2000." },
      { id = "limit_type", label = "Type", type = "string", mandatory = true, default = "-",
        candidates = { "soft", "hard", "-" },
        help = "soft, hard, or - for both." },
      { id = "limit_item", label = "Item", type = "string", mandatory = true,
        candidates = { "core", "data", "fsize", "memlock", "nofile", "rss", "stack", "cpu", "nproc", "as",
          "maxlogins", "maxsyslogins", "nonewprivs", "priority", "locks", "sigpending", "msgqueue", "nice", "rtprio" },
        help = "The resource limited." },
      { id = "value", label = "Value", type = "string or integer", mandatory = true,
        help = "A number, or unlimited, infinity or -1 for no limit; a number from -20 to 19 for nice, a signed number for priority, 0 or 1 for nonewprivs." },
      { id = "dest", label = "File", type = "string", default = CONF,
        help = "The limits file, as /etc/security/limits.d/90-compliance.conf. A file of limits.d must end with .conf." },
      { id = "use_max", label = "Use max", type = "boolean", default = false,
        help = "Keep a current value bigger than the value of the rule." },
      { id = "use_min", label = "Use min", type = "boolean", default = false,
        help = "Keep a current value smaller than the value of the rule." },
      { id = "comment", label = "Comment", type = "string",
        help = "A comment added at the end of the line written." },
      { id = "create", label = "Create", type = "boolean", default = true,
        help = "Create the file when missing." },
      { id = "backup", label = "Backup", type = "boolean", default = false,
        help = "Keep a copy of the file before a fix changes it, in the backup directory of the agent session." },
    },
  },
}

local function opt(rule, k, def)
  local v = args.bool(rule[k])
  if v == nil then return def end
  return v
end

local function dest(rule) return rule.dest or CONF end

-- str returns the value of the rule as written in the file.
local function str(v)
  if type(v) == "number" then return string.format("%d", v) end
  return v
end

local function is_int(s) return s:match("^%d+$") ~= nil end
local function is_signed(s) return s:match("^%-?%d+$") ~= nil end

-- valid returns whether a value suits the item.
local function valid(item, v)
  if item == "nice" then return is_signed(v) and tonumber(v) >= -20 and tonumber(v) <= 19 end
  if SIGNED[item] then return is_signed(v) end
  if item == "nonewprivs" then return v == "0" or v == "1" end
  return is_int(v) or UNLIMITED[v] == true
end

function obj.validate(rule)
  if type(rule) ~= "table" then return "a rule is a dict" end
  local err = args.check_keys(rule, KNOWN, UNSUPPORTED)
  if err then return err end
  err = args.check_bools(rule, { "use_max", "use_min", "backup", "create" })
  if err then return err end
  if type(rule.domain) ~= "string" or rule.domain == "" or rule.domain:find("[%s%c#]") then
    return "domain is mandatory: a user, @group, %group, *, or a uid or gid range, with no space nor #"
  end
  if not TYPES[rule.limit_type] then return "limit_type must be soft, hard or -" end
  if not ITEMS[rule.limit_item] then
    return "invalid limit_item " .. tostring(rule.limit_item) .. ": core, data, fsize, memlock, nofile, rss, stack, cpu, nproc, as, maxlogins, maxsyslogins, nonewprivs, priority, locks, sigpending, msgqueue, nice or rtprio"
  end
  local v = rule.value
  if type(v) == "number" and v % 1 ~= 0 then return "value must be an integer" end
  if (type(v) ~= "number" and type(v) ~= "string") or not valid(rule.limit_item, str(v)) then
    if rule.limit_item == "nice" then return "value must be a number from -20 to 19 for nice" end
    if rule.limit_item == "priority" then return "value must be a number for priority" end
    if rule.limit_item == "nonewprivs" then return "value must be 0 or 1 for nonewprivs" end
    return "value must be a number, unlimited, infinity or -1"
  end
  if opt(rule, "use_max", false) and opt(rule, "use_min", false) then return "use_max and use_min are mutually exclusive" end
  if rule.comment ~= nil and (type(rule.comment) ~= "string" or rule.comment:find("%c")) then
    return "comment must be a string on one line"
  end
  local d = dest(rule)
  if type(d) ~= "string" or d:sub(1, 1) ~= "/" or d:find("%c") or d:sub(-1) == "/" then
    return "dest must be the absolute path of a file"
  end
  if d:sub(1, #DROPIN + 1) == DROPIN .. "/" and d:sub(-5) ~= ".conf" then
    return "pam_limits reads the files of " .. DROPIN .. " ending with .conf only"
  end
end

-- parse returns the fields of a limit line, its comment, nil for a line
-- holding no limit.
local function parse(line)
  if line:sub(1, 1) == "#" then return nil end
  local body, comment = line, nil
  local i = line:find("#", 1, true)
  if i ~= nil then
    body, comment = line:sub(1, i - 1), line:sub(i + 1)
  end
  local f = text.split(body)
  if #f ~= 4 then return nil end
  return f, comment
end

-- target returns the value to set, given the current one.
local function target(rule, cur)
  local value = str(rule.value)
  if cur == value then return cur end
  local item = rule.limit_item
  local use_max, use_min = opt(rule, "use_max", false), opt(rule, "use_min", false)
  if not use_max and not use_min then return value end
  local num = SIGNED[item] and is_signed or is_int
  if num(value) and num(cur) then
    local a, b = tonumber(value), tonumber(cur)
    if use_max then return (a >= b) and value or cur end
    return (a <= b) and value or cur
  end
  if SIGNED[item] then return value end
  if use_max then
    if UNLIMITED[cur] then return cur end
    return value
  end
  -- use_min
  if UNLIMITED[value] and valid(item, cur) then return cur end
  return value
end

local function line_of(rule, value, comment)
  local l = table.concat({ rule.domain, rule.limit_type, rule.limit_item, value }, "\t")
  if comment ~= nil and comment ~= "" then l = l .. "\t#" .. comment end
  return l
end

local function label(rule)
  return string.format("%s %s %s", rule.domain, rule.limit_type, rule.limit_item)
end

-- edit returns the lines as the rule wants them, and the changes made.
local function edit(rule, lines)
  local out, changes = {}, {}
  local first, cur
  for _, line in ipairs(lines) do
    local f = parse(line)
    if f and f[1] == rule.domain and f[2] == rule.limit_type and f[3] == rule.limit_item then
      cur = f[4]
      if first == nil then
        out[#out + 1] = line
        first = #out
      else
        changes[#changes + 1] = string.format("line '%s' removed", line)
      end
    else
      out[#out + 1] = line
    end
  end
  local new_comment = rule.comment and (" " .. text.trim(rule.comment)) or nil
  if first == nil then
    local l = line_of(rule, target(rule, str(rule.value)), new_comment)
    out[#out + 1] = l
    changes[#changes + 1] = string.format("line '%s' added", l)
    return out, changes
  end
  -- the value read by pam_limits is the one of the last line
  local value = target(rule, cur)
  local f, old_comment = parse(out[first])
  if value ~= f[4] then
    local l = line_of(rule, value, new_comment or old_comment)
    changes[#changes + 1] = string.format("line '%s' replaced by '%s'", out[first], l)
    out[first] = l
  end
  return out, changes
end

local function same(a, b)
  if #a ~= #b then return false end
  for i = 1, #a do
    if a[i] ~= b[i] then return false end
  end
  return true
end

-- read returns the content of the file, false for a missing file, or nil
-- and the error.
local function read(path)
  local st = fs.stat(path)
  if st == nil then return false end
  if st.type ~= "file" then return nil, "not a regular file" end
  return fs.read(path)
end

-- current returns the value of the last line of the limit in the lines.
local function current(rule, lines)
  local v
  for _, line in ipairs(lines) do
    local f = parse(line)
    if f and f[1] == rule.domain and f[2] == rule.limit_type and f[3] == rule.limit_item then v = f[4] end
  end
  return v
end

-- note logs the other files pam_limits reads setting the limit, and
-- whether they are read before or after the file of the rule.
local function note(rule)
  local path = dest(rule)
  local files = { CONF }
  for _, p in ipairs(fs.glob(DROPIN .. "/*.conf") or {}) do files[#files + 1] = p end
  local pos
  for i, p in ipairs(files) do
    if p == path then pos = i end
  end
  if pos == nil then return end
  for i, p in ipairs(files) do
    local content = i ~= pos and read(p)
    if content then
      local v = current(rule, text.lines(content))
      if v ~= nil then
        log.info("%s also sets %s to %s, read %s %s", p, label(rule), v, i < pos and "before" or "after", path)
      end
    end
  end
end

function obj.check(rule)
  local path = dest(rule)
  local content, err = read(path)
  if content == nil then
    log.err("%s: %s", path, err)
    return NOK
  end
  local ret = OK
  if content == false then
    if opt(rule, "create", true) then
      log.err("%s does not exist, a fix creates it with %s", path, line_of(rule, str(rule.value)))
    else
      log.err("%s does not exist, and create is false", path)
    end
    ret = NOK
  else
    local lines = text.lines(content)
    local new, changes = edit(rule, lines)
    if same(lines, new) then
      log.info("%s: %s is %s, on target", path, label(rule), current(rule, lines))
    else
      for _, c in ipairs(changes) do log.err("%s: %s, to do", path, c) end
      ret = NOK
    end
  end
  note(rule)
  return ret
end

function obj.fixable(rule)
  return NA
end

function obj.fix(rule)
  local path = dest(rule)
  local content, err = read(path)
  if content == nil then
    log.err("%s: %s", path, err)
    return NOK
  end
  if content == false then
    if not opt(rule, "create", true) then
      log.err("%s does not exist, and create is false", path)
      return NOK
    end
    local dir = path:match("^(.*)/[^/]*$")
    if dir ~= nil and dir ~= "" and not fs.exists(dir) then
      log.err("%s: the directory %s does not exist", path, dir)
      return NOK
    end
  end
  local lines = text.lines(content or "")
  local new, changes = edit(rule, lines)
  if same(lines, new) and content ~= false then return OK end
  local st = fs.lstat(path)
  if st ~= nil and st.type == "link" then
    log.err("%s is a symbolic link, not replaced by a file", path)
    return NOK
  end
  if opt(rule, "backup", false) and content ~= false then
    local ok, e = backup.save(path)
    if not ok then
      log.err("%s backup: %s", path, e)
      return NOK
    end
  end
  local ok, e = pcall(fs.write, path, text.join(new))
  if not ok then
    log.err("%s: write: %s", path, tostring(e))
    return NOK
  end
  if content == false then log.info("%s created", path) end
  for _, c in ipairs(changes) do log.info("%s: %s", path, c) end
  return OK
end

local DEBIAN = [[
# /etc/security/limits.conf
#
#<domain>      <type>  <item>         <value>
#

#*               soft    core            0
#root            hard    core            100000
#@student        -       maxlogins       4

# End of file
]]

local D = DROPIN .. "/90-hardening.conf"

local function fix(t)
  t.action = "fix"
  return t
end

local HARDCORE = { domain = "*", limit_type = "hard", limit_item = "core", value = 0, dest = D }

local function with(t, extra)
  local r = {}
  for k, v in pairs(t) do r[k] = v end
  for k, v in pairs(extra) do r[k] = v end
  return r
end

obj.tests = {
  -- check
  {
    name = "a limit on target",
    files = { [D] = "*\thard\tcore\t0\n" },
    rule = HARDCORE, want = OK, want_out = D .. ": * hard core is 0, on target",
  },
  {
    name = "a limit on target, spaces and a comment",
    files = { [D] = "  *   hard  core 0   # no core dumps\n" },
    rule = HARDCORE, want = OK,
  },
  {
    name = "a limit of another value",
    files = { [D] = "*\thard\tcore\tunlimited\n" },
    rule = HARDCORE, want = NOK, want_out = "line '*\thard\tcore\tunlimited' replaced by '*\thard\tcore\t0', to do",
  },
  {
    name = "a commented limit is no limit",
    files = { [CONF] = DEBIAN },
    rule = { domain = "*", limit_type = "soft", limit_item = "core", value = "0" }, want = NOK,
    want_out = "line '*\tsoft\tcore\t0' added, to do",
  },
  {
    name = "another type is another limit",
    files = { [D] = "*\t-\tcore\t0\n" },
    rule = HARDCORE, want = NOK, want_out = "added",
  },
  {
    name = "another domain is another limit",
    files = { [D] = "root\thard\tcore\t0\n" },
    rule = HARDCORE, want = NOK,
  },
  {
    name = "a missing file",
    files = { [DROPIN] = { type = "dir" } },
    rule = HARDCORE, want = NOK, want_out = "does not exist, a fix creates it with *\thard\tcore\t0",
  },
  {
    name = "a missing file, create false",
    rule = with(HARDCORE, { create = false }), want = NOK, want_out = "create is false",
  },
  {
    name = "a duplicate line",
    files = { [D] = "*\thard\tcore\t0\n*\thard\tcore\t0\n" },
    rule = HARDCORE, want = NOK, want_out = "line '*\thard\tcore\t0' removed, to do",
  },
  {
    name = "use_max keeps a bigger value",
    files = { [CONF] = "@dba\tsoft\tnofile\t131072\n" },
    rule = { domain = "@dba", limit_type = "soft", limit_item = "nofile", value = 65536, use_max = true }, want = OK,
  },
  {
    name = "use_max keeps unlimited",
    files = { [CONF] = "@dba\thard\tmemlock\tunlimited\n" },
    rule = { domain = "@dba", limit_type = "hard", limit_item = "memlock", value = 65536, use_max = true }, want = OK,
  },
  {
    name = "use_max raises a smaller value",
    files = { [CONF] = "@dba\tsoft\tnofile\t1024\n" },
    rule = { domain = "@dba", limit_type = "soft", limit_item = "nofile", value = 65536, use_max = true }, want = NOK,
    want_out = "replaced by '@dba\tsoft\tnofile\t65536'",
  },
  {
    name = "use_min keeps a smaller value",
    files = { [CONF] = "*\thard\tnproc\t2048\n" },
    rule = { domain = "*", limit_type = "hard", limit_item = "nproc", value = 4096, use_min = true }, want = OK,
  },
  {
    name = "use_min lowers unlimited",
    files = { [CONF] = "*\thard\tnproc\tunlimited\n" },
    rule = { domain = "*", limit_type = "hard", limit_item = "nproc", value = 4096, use_min = true }, want = NOK,
  },
  {
    name = "use_min with unlimited keeps a number",
    files = { [CONF] = "*\thard\tnproc\t4096\n" },
    rule = { domain = "*", limit_type = "hard", limit_item = "nproc", value = "unlimited", use_min = true }, want = OK,
  },
  {
    name = "use_max of a signed item",
    files = { [CONF] = "@audio\t-\tnice\t-5\n" },
    rule = { domain = "@audio", limit_type = "-", limit_item = "nice", value = -10, use_max = true }, want = OK,
  },
  {
    name = "use_min of a signed item",
    files = { [CONF] = "@audio\t-\tnice\t-5\n" },
    rule = { domain = "@audio", limit_type = "-", limit_item = "nice", value = -10, use_min = true }, want = NOK,
  },
  {
    name = "another file of limits.d read after overrides it",
    files = { [CONF] = "*\thard\tcore\t0\n", [DROPIN .. "/99-dev.conf"] = "*\thard\tcore\tunlimited\n" },
    rule = { domain = "*", limit_type = "hard", limit_item = "core", value = 0 }, want = OK,
    want_out = DROPIN .. "/99-dev.conf also sets * hard core to unlimited, read after " .. CONF,
  },
  {
    name = "limits.conf, read before",
    files = { [CONF] = "*\thard\tcore\tunlimited\n", [D] = "*\thard\tcore\t0\n" },
    rule = HARDCORE, want = OK,
    want_out = CONF .. " also sets * hard core to unlimited, read before " .. D,
  },
  {
    name = "a directory",
    files = { [D] = { type = "dir" } },
    rule = HARDCORE, want = NOK, want_out = "not a regular file",
  },
  -- invalid rules
  { name = "no domain", rule = { limit_type = "hard", limit_item = "core", value = 0 }, want = NOK, want_out = "domain is mandatory" },
  { name = "a domain with a space", rule = { domain = "a b", limit_type = "hard", limit_item = "core", value = 0 }, want = NOK, want_out = "domain is mandatory" },
  { name = "an invalid type", rule = { domain = "*", limit_type = "both", limit_item = "core", value = 0 }, want = NOK, want_out = "limit_type must be soft, hard or -" },
  { name = "an invalid item", rule = { domain = "*", limit_type = "hard", limit_item = "cores", value = 0 }, want = NOK, want_out = "invalid limit_item cores" },
  { name = "an invalid value", rule = { domain = "*", limit_type = "hard", limit_item = "core", value = "lots" }, want = NOK, want_out = "value must be a number, unlimited, infinity or -1" },
  { name = "a negative value", rule = { domain = "*", limit_type = "hard", limit_item = "core", value = -2 }, want = NOK, want_out = "value must be a number" },
  { name = "a float value", rule = { domain = "*", limit_type = "hard", limit_item = "core", value = 1.5 }, want = NOK, want_out = "value must be an integer" },
  { name = "no value", rule = { domain = "*", limit_type = "hard", limit_item = "core" }, want = NOK, want_out = "value must be" },
  { name = "nice out of range", rule = { domain = "*", limit_type = "-", limit_item = "nice", value = -21 }, want = NOK, want_out = "from -20 to 19" },
  { name = "nice unlimited", rule = { domain = "*", limit_type = "-", limit_item = "nice", value = "unlimited" }, want = NOK, want_out = "from -20 to 19" },
  { name = "nonewprivs 2", rule = { domain = "*", limit_type = "-", limit_item = "nonewprivs", value = 2 }, want = NOK, want_out = "0 or 1" },
  { name = "use_max and use_min", rule = with(HARDCORE, { use_max = true, use_min = "yes" }), want = NOK, want_out = "mutually exclusive" },
  { name = "a relative dest", rule = with(HARDCORE, { dest = "limits.conf" }), want = NOK, want_out = "dest must be the absolute path" },
  { name = "a file of limits.d not read", rule = with(HARDCORE, { dest = DROPIN .. "/90-hardening" }), want = NOK, want_out = "ending with .conf only" },
  { name = "a comment on two lines", rule = with(HARDCORE, { comment = "a\nb" }), want = NOK, want_out = "comment must be a string on one line" },
  { name = "an invalid boolean", rule = with(HARDCORE, { backup = "perhaps" }), want = NOK, want_out = "backup must be a boolean" },
  { name = "an unknown argument", rule = with(HARDCORE, { dset = "/x" }), want = NOK, want_out = "unknown argument dset" },
  { name = "mode is not supported", rule = with(HARDCORE, { mode = "0644" }), want = NOK, want_out = "mode is not supported" },
  { name = "fixable is not applicable", action = "fixable", rule = HARDCORE, want = NA },

  -- fix
  fix {
    name = "fix appends a limit, comments kept",
    files = { [CONF] = DEBIAN },
    rule = { domain = "*", limit_type = "hard", limit_item = "core", value = 0, comment = "no core dumps" },
    want = OK, want_files = { [CONF] = DEBIAN .. "*\thard\tcore\t0\t# no core dumps\n" },
  },
  fix {
    name = "fix creates a file of limits.d",
    files = { [DROPIN] = { type = "dir" } },
    rule = HARDCORE,
    want = OK, want_files = { [D] = { content = "*\thard\tcore\t0\n", mode = "0644" } },
  },
  fix {
    name = "fix does not create a missing directory",
    rule = HARDCORE,
    want = NOK, want_files = { [D] = false }, want_out = "the directory " .. DROPIN .. " does not exist",
  },
  fix {
    name = "fix with create false",
    files = { [DROPIN] = { type = "dir" } },
    rule = with(HARDCORE, { create = "no" }),
    want = NOK, want_files = { [D] = false },
  },
  fix {
    name = "fix sets a value in place, its comment kept",
    files = { [CONF] = "# limits\n*\thard\tcore\tunlimited # dumps\n@dba\tsoft\tnofile\t1024\n" },
    rule = { domain = "*", limit_type = "hard", limit_item = "core", value = "0" },
    want = OK, want_files = { [CONF] = "# limits\n*\thard\tcore\t0\t# dumps\n@dba\tsoft\tnofile\t1024\n" },
  },
  fix {
    name = "fix sets a value in place, the comment of the rule",
    files = { [CONF] = "*\thard\tcore\tunlimited # dumps\n" },
    rule = { domain = "*", limit_type = "hard", limit_item = "core", value = 0, comment = "CIS 1.5.1" },
    want = OK, want_files = { [CONF] = "*\thard\tcore\t0\t# CIS 1.5.1\n" },
  },
  fix {
    name = "fix on target keeps the comment of the line",
    files = { [CONF] = "*  hard  core  0 # dumps\n" },
    rule = { domain = "*", limit_type = "hard", limit_item = "core", value = 0, comment = "CIS 1.5.1" },
    want = OK, want_files = { [CONF] = "*  hard  core  0 # dumps\n" },
  },
  fix {
    name = "fix removes the duplicates, the first line set",
    files = { [CONF] = "*\thard\tcore\t10\n@dba\tsoft\tnofile\t1024\n*\thard\tcore\tunlimited\n" },
    rule = { domain = "*", limit_type = "hard", limit_item = "core", value = 0 },
    want = OK, want_files = { [CONF] = "*\thard\tcore\t0\n@dba\tsoft\tnofile\t1024\n" },
  },
  fix {
    name = "fix use_max from the last duplicate, the one read",
    files = { [CONF] = "@dba\tsoft\tnofile\t1024\n@dba\tsoft\tnofile\t131072\n" },
    rule = { domain = "@dba", limit_type = "soft", limit_item = "nofile", value = 65536, use_max = true },
    want = OK, want_files = { [CONF] = "@dba\tsoft\tnofile\t131072\n" },
  },
  fix {
    name = "fix use_max raises a value",
    files = { [CONF] = "@dba\tsoft\tnofile\t1024\n" },
    rule = { domain = "@dba", limit_type = "soft", limit_item = "nofile", value = 65536, use_max = true },
    want = OK, want_files = { [CONF] = "@dba\tsoft\tnofile\t65536\n" },
  },
  fix {
    name = "fix a signed value",
    files = { [CONF] = "@audio\t-\trtprio\t95\n" },
    rule = { domain = "@audio", limit_type = "-", limit_item = "nice", value = -19 },
    want = OK, want_files = { [CONF] = "@audio\t-\trtprio\t95\n@audio\t-\tnice\t-19\n" },
  },
  fix {
    name = "fix a file without a last line break",
    files = { [CONF] = "# end" },
    rule = { domain = "*", limit_type = "hard", limit_item = "core", value = 0 },
    want = OK, want_files = { [CONF] = "# end\n*\thard\tcore\t0\n" },
  },
  fix {
    name = "fix on target changes nothing, not even a missing last line break",
    files = { [CONF] = "*\thard\tcore\t0" },
    rule = { domain = "*", limit_type = "hard", limit_item = "core", value = 0 },
    want = OK, want_files = { [CONF] = "*\thard\tcore\t0" },
  },
  fix {
    name = "fix keeps the mode of the file",
    files = { [D] = { content = "*\thard\tcore\t1\n", mode = "0600" } },
    rule = HARDCORE,
    want = OK, want_files = { [D] = { content = "*\thard\tcore\t0\n", mode = "0600" } },
  },
  fix {
    name = "fix keeps a backup",
    env = { OSVC_SESSION_UUID = "s1", OSVC_PATH_VAR = "/var/lib/opensvc" },
    files = { [D] = "*\thard\tcore\t1\n" },
    rule = with(HARDCORE, { backup = true }),
    want = OK, want_files = {
      [D] = "*\thard\tcore\t0\n",
      ["/var/lib/opensvc/compliance_backup/s1" .. D] = "*\thard\tcore\t1\n",
    },
  },
  fix {
    name = "fix without backup keeps none",
    env = { OSVC_SESSION_UUID = "s1", OSVC_PATH_VAR = "/var/lib/opensvc" },
    files = { [D] = "*\thard\tcore\t1\n" },
    rule = HARDCORE,
    want = OK, want_files = { ["/var/lib/opensvc/compliance_backup/s1" .. D] = false },
  },
  fix {
    name = "fix refuses to replace a symbolic link",
    files = { ["/etc/limits.real"] = "", [D] = { type = "link", target = "/etc/limits.real" } },
    rule = HARDCORE,
    want = NOK, want_out = "is a symbolic link", want_files = { ["/etc/limits.real"] = "" },
  },
  fix {
    name = "several rules on the same file",
    files = { [DROPIN] = { type = "dir" } },
    rules = {
      HARDCORE,
      { domain = "*", limit_type = "soft", limit_item = "core", value = 0, dest = D },
      { domain = "root", limit_type = "hard", limit_item = "core", value = 0, dest = D },
      { domain = "*", limit_type = "hard", limit_item = "core", value = 0, dest = D },
    },
    want = OK, want_files = { [D] = "*\thard\tcore\t0\n*\tsoft\tcore\t0\nroot\thard\tcore\t0\n" },
  },
  {
    name = "several rules on the same file, fixed, are on target",
    files = { [D] = "*\thard\tcore\t0\n*\tsoft\tcore\t0\nroot\thard\tcore\t0\n" },
    rules = {
      HARDCORE,
      { domain = "*", limit_type = "soft", limit_item = "core", value = 0, dest = D },
      { domain = "root", limit_type = "hard", limit_item = "core", value = 0, dest = D },
    },
    want = OK,
  },
  {
    name = "a fixed use_max rule is on target",
    files = { [CONF] = "@dba\tsoft\tnofile\t65536\n" },
    rule = { domain = "@dba", limit_type = "soft", limit_item = "nofile", value = 65536, use_max = true },
    want = OK,
  },
}

return obj
