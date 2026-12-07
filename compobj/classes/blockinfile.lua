-- blockinfile: a block of lines of a text file between two marker lines,
-- present or absent.
local args = require("args")
local linefile = require("linefile")

local KNOWN = {
  path = true, block = true, marker = true, marker_begin = true, marker_end = true,
  insertafter = true, insertbefore = true, state = true, create = true, backup = true,
  append_newline = true, prepend_newline = true, mode = true, owner = true, group = true,
}

local ALIASES = { content = "block" }
for k, v in pairs(linefile.ALIASES) do ALIASES[k] = v end

local BOOLS = { "create", "backup", "append_newline", "prepend_newline" }

local MARKER = "# {mark} MANAGED BLOCK"

local obj = {
  class = "blockinfile",
  prefix = "OSVC_COMP_BLOCKINFILE_",
  description = [[
* Verify a block of lines of a text file, between two marker lines, is present or absent
* The marker lines are marker, "# {mark} MANAGED BLOCK" by default, {mark} replaced by marker_begin (BEGIN) and marker_end (END): a marker a block of a file
* state present (default): the lines between the markers are the block; a new block is inserted after the last line matching insertafter, or before the last line matching insertbefore, at the end of the file otherwise (insertafter EOF), at the beginning with insertbefore BOF; an existing block stays where it is
* An empty block, or state absent, removes the block and its markers
* insertafter and insertbefore are searched in each line, or in the whole file when the regular expression starts with the (?m) flag
* prepend_newline, append_newline: an empty line before and after the block inserted, unless at the beginning or the end of the file, or one is there already
* A missing file is created with create, else the rule is NOK; mode, owner and group are verified on the file whenever it exists; with state absent, a missing file is on target
* backup: a copy of the file before the fix changes it, in the backup directory of the session of the agent
* The lines are compared without their line breaks: a CRLF file keeps its line breaks, the lines added take the line break of the file
* The regular expressions are the ones of Go (RE2): no lookaround nor backreference; (?i) for case insensitive
* path aliases: dest, destfile, name; block alias: content
]],
  example = { path = "/etc/hosts", block = "192.0.2.10 db1\n192.0.2.11 db2", marker = "# {mark} DATABASES", insertafter = "^127\\.0\\.0\\.1\\s" },
  form = {
    desc = "A rule setting a block of lines of a text file, between two marker lines.",
    inputs = {
      { id = "path", label = "Path", type = "string", mandatory = true,
        help = "The absolute path of the file. A symbolic link is followed." },
      { id = "state", label = "State", type = "string", default = "present", candidates = { "present", "absent" },
        help = "present: the block is in the file. absent: the block and its markers are removed." },
      { id = "block", label = "Block", type = "text",
        help = "The lines of the block. Empty, the block and its markers are removed." },
      { id = "marker", label = "Marker", type = "string", default = MARKER,
        help = "The marker lines, {mark} replaced by marker_begin and marker_end. A marker a block of a file." },
      { id = "marker_begin", label = "Marker begin", type = "string", default = "BEGIN",
        help = "The {mark} of the first marker line." },
      { id = "marker_end", label = "Marker end", type = "string", default = "END",
        help = "The {mark} of the last marker line." },
      { id = "insertafter", label = "Insert after", type = "string",
        help = "EOF, or a regular expression: a new block is inserted after the last line matching it, at the end of the file when none does." },
      { id = "insertbefore", label = "Insert before", type = "string",
        help = "BOF, or a regular expression: a new block is inserted before the last line matching it, at the end of the file when none does." },
      { id = "prepend_newline", label = "Prepend newline", type = "boolean", default = false,
        help = "An empty line before the block, unless at the beginning of the file." },
      { id = "append_newline", label = "Append newline", type = "boolean", default = false,
        help = "An empty line after the block, unless at the end of the file." },
      { id = "create", label = "Create", type = "boolean", default = false,
        help = "Create the file, and its directory, when it does not exist. Without it, a missing file is NOK." },
      { id = "mode", label = "Mode", type = "string", help = "The octal mode of the file, as 0644." },
      { id = "owner", label = "Owner", type = "string", help = "The owner of the file, a name or an uid." },
      { id = "group", label = "Group", type = "string", help = "The group of the file, a name or a gid." },
      { id = "backup", label = "Backup", type = "boolean", default = false,
        help = "Copy the file to the backup directory of the session before the fix changes it." },
    },
  },
}

-- normalize returns the rule its aliases replaced, its defaults set.
local function normalize(rule)
  local r = linefile.normalize(rule, ALIASES)
  r.state = r.state or "present"
  r.block = r.block or ""
  if type(r.block) == "number" then r.block = tostring(r.block) end
  r.marker = r.marker or MARKER
  r.marker_begin = r.marker_begin or "BEGIN"
  r.marker_end = r.marker_end or "END"
  for _, k in ipairs(BOOLS) do r[k] = args.bool(r[k]) == true end
  return r
end

-- markers returns the begin and end marker lines of the rule.
local function markers(r)
  local b = r.marker:gsub("{mark}", function() return r.marker_begin end)
  local e = r.marker:gsub("{mark}", function() return r.marker_end end)
  return b, e
end

-- block_lines returns the lines of the block: a last line break adds no
-- line, the carriage returns ending the lines dropped.
local function block_lines(block)
  local l = {}
  if block == "" then return l end
  if block:sub(-1) ~= "\n" then block = block .. "\n" end
  for s in block:gmatch("([^\n]*)\n") do l[#l + 1] = (s:gsub("\r+$", "")) end
  return l
end

-- multiline returns whether the regular expression starts with the flag m:
-- searched in the whole file.
local function multiline(pattern)
  local flags = pattern:match("^%(%?(%a+)%)")
  return flags ~= nil and flags:find("m", 1, true) ~= nil
end

function obj.validate(rule)
  if type(rule) ~= "table" then return "a rule is a dict" end
  local r, err = linefile.normalize(rule, ALIASES)
  if r == nil then return err end
  err = args.check_keys(r, KNOWN, linefile.UNSUPPORTED)
  if err then return err end
  err = linefile.validate(r, BOOLS)
  if err then return err end
  r = normalize(rule)
  for _, k in ipairs({ "block", "marker", "marker_begin", "marker_end", "insertafter", "insertbefore" }) do
    if r[k] ~= nil and type(r[k]) ~= "string" then return k .. " must be a string" end
  end
  for _, k in ipairs({ "marker", "marker_begin", "marker_end" }) do
    if r[k]:find("[\r\n]") then return k .. " must be a single line" end
  end
  local b, e = markers(r)
  if b == e then return "the begin and end marker lines are the same: put {mark} in marker" end
  for _, s in ipairs(block_lines(r.block)) do
    if s == b or s == e then return "the block holds a marker line" end
  end
  if r.insertafter ~= nil and r.insertbefore ~= nil then return "insertafter and insertbefore are mutually exclusive" end
  if r.insertafter ~= nil and r.insertafter ~= "EOF" then
    local _, e2 = linefile.compile(r, "insertafter")
    if e2 then return e2 end
  end
  if r.insertbefore ~= nil and r.insertbefore ~= "BOF" then
    local _, e2 = linefile.compile(r, "insertbefore")
    if e2 then return e2 end
  end
end

local function count_lf(s)
  local _, n = s:gsub("\n", "")
  return n
end

-- where returns the index the block is inserted at in the lines of the file
-- f, and a message.
local function where(r, f)
  local l = f.lines
  local pattern = r.insertafter or r.insertbefore
  if r.insertbefore == "BOF" then return 1, "at the beginning" end
  if pattern == nil or pattern == "EOF" then return #l + 1, "at the end" end
  local n
  if multiline(pattern) then
    local content = linefile.render(f, l)
    local m = re.compile("^(?s:(.*?))(?:" .. pattern .. ")"):find(content)
    if m ~= nil then
      if r.insertafter then n = count_lf(m[1]) + 1 else n = count_lf(m[2]) end
      n = n + 1
    end
  else
    local x = re.compile(pattern)
    for i, line in ipairs(l) do
      if x:match(line.text) then n = i end
    end
    if n ~= nil and r.insertafter then n = n + 1 end
  end
  if n == nil then return #l + 1, "at the end" end
  if n > #l + 1 then n = #l + 1 end
  if r.insertafter then return n, string.format("after line %d", n - 1) end
  return n, string.format("before line %d", n)
end

-- plan returns the file, the lines it should hold and the changes, an empty
-- list when on target; nil and why when the rule can't apply.
local function plan(r)
  local f, err = linefile.load(r.path)
  if f == nil then return nil, err end
  if not f.exists then
    if r.state == "absent" then return f, f.lines, {} end
    if not r.create then return nil, "the file does not exist, and create is not set" end
  end
  local l = f.lines
  local b, e = markers(r)
  local n0, n1
  for i, x in ipairs(l) do
    if x.text == b then n0 = i end
    if x.text == e then n1 = i end
  end
  local out = {}
  for i, x in ipairs(l) do out[i] = x end
  local pos, msg, first, last
  if n0 == nil or n1 == nil then
    pos, msg = where(r, f)
  else
    first, last = math.min(n0, n1), math.max(n0, n1)
    for _ = first, last do table.remove(out, first) end
    pos = first
  end
  local new = {}
  if r.state == "present" and r.block ~= "" then
    new[1] = linefile.line(f, b)
    for _, s in ipairs(block_lines(r.block)) do new[#new + 1] = linefile.line(f, s) end
    new[#new + 1] = linefile.line(f, e)
  end
  if #new > 0 then
    if r.prepend_newline and pos > 1 and out[pos - 1].text ~= "" then
      table.insert(out, pos, linefile.line(f, ""))
      pos = pos + 1
    end
    for i, x in ipairs(new) do table.insert(out, pos + i - 1, x) end
    local after = pos + #new
    if r.append_newline and after <= #out and out[after].text ~= "" then
      table.insert(out, after, linefile.line(f, ""))
    end
  end
  local changes = {}
  if not linefile.same(out, l) then
    if first == nil then
      changes[1] = "insert the block " .. msg
    elseif #new == 0 then
      changes[1] = string.format("remove the block, lines %d-%d", first, last)
    else
      changes[1] = string.format("update the block, lines %d-%d", first, last)
    end
  end
  if not f.exists then table.insert(changes, 1, "create the file") end
  return f, out, changes
end

local function label(r)
  local b = markers(r)
  return string.format("%s: block '%s'", r.path, b)
end

function obj.check(rule)
  local r = normalize(rule)
  local f, lines, changes = plan(r)
  if f == nil then
    log.err("%s: %s", r.path, lines)
    return NOK
  end
  local ret = OK
  for _, c in ipairs(changes) do
    log.err("%s, not on target: %s", label(r), c)
    ret = NOK
  end
  if f.exists then
    local diffs, err = linefile.attrs(r, f.path)
    if diffs == nil then
      log.err("%s: %s", r.path, err)
      return NOK
    end
    for _, d in ipairs(diffs) do
      log.err("%s: %s", r.path, d.msg)
      ret = NOK
    end
  end
  if ret == OK then
    local present = r.state == "present" and r.block ~= ""
    log.info("%s, %s, on target", label(r), present and "present" or "absent")
  end
  return ret
end

function obj.fixable(rule)
  return NA
end

function obj.fix(rule)
  local r = normalize(rule)
  local f, lines, changes = plan(r)
  if f == nil then
    log.err("%s: %s", r.path, lines)
    return NOK
  end
  if #changes > 0 then
    local ret = linefile.write(r, f, lines, r.path)
    if ret ~= OK then return ret end
    for _, c in ipairs(changes) do log.info("%s: %s", label(r), c) end
    f.exists = true
  end
  if not f.exists then return OK end
  return linefile.fix_attrs(r, f.path, r.path)
end

local B, E = "# BEGIN MANAGED BLOCK\n", "# END MANAGED BLOCK\n"
local HOSTS = "127.0.0.1 localhost\n::1 localhost\n"

obj.tests = {
  {
    name = "a block missing",
    files = { ["/etc/hosts"] = HOSTS },
    rule = { path = "/etc/hosts", block = "192.0.2.10 db1" }, want = NOK,
    want_out = "/etc/hosts: block '# BEGIN MANAGED BLOCK', not on target: insert the block at the end",
  },
  {
    name = "a check changes nothing",
    files = { ["/etc/hosts"] = HOSTS },
    rule = { path = "/etc/hosts", block = "192.0.2.10 db1" }, want = NOK,
    want_files = { ["/etc/hosts"] = HOSTS },
  },
  {
    name = "fix inserts the block at the end, the mode and owner kept",
    action = "fix",
    files = { ["/etc/hosts"] = { content = HOSTS, mode = "0640", uid = 3, gid = 4 } },
    rule = { path = "/etc/hosts", block = "192.0.2.10 db1\n192.0.2.11 db2\n" }, want = OK,
    want_files = { ["/etc/hosts"] = { content = HOSTS .. B .. "192.0.2.10 db1\n192.0.2.11 db2\n" .. E, mode = "0640", uid = 3, gid = 4 } },
    want_out = "insert the block at the end",
  },
  {
    name = "a block on target",
    files = { ["/etc/hosts"] = HOSTS .. B .. "192.0.2.10 db1\n192.0.2.11 db2\n" .. E },
    rule = { path = "/etc/hosts", block = "192.0.2.10 db1\n192.0.2.11 db2" }, want = OK,
    want_out = "/etc/hosts: block '# BEGIN MANAGED BLOCK', present, on target",
  },
  {
    name = "a block off target",
    files = { ["/etc/hosts"] = B .. "192.0.2.10 db1\n" .. E .. HOSTS },
    rule = { path = "/etc/hosts", block = "192.0.2.10 db1\n192.0.2.11 db2" }, want = NOK,
    want_out = "not on target: update the block, lines 1-3",
  },
  {
    name = "fix updates the block where it is, insertafter ignored",
    action = "fix",
    files = { ["/etc/hosts"] = "127.0.0.1 localhost\n" .. B .. "192.0.2.10 db1\n" .. E .. "::1 localhost\n" },
    rule = { path = "/etc/hosts", block = "192.0.2.10 db0\n192.0.2.11 db2", insertafter = "^::1" }, want = OK,
    want_files = { ["/etc/hosts"] = "127.0.0.1 localhost\n" .. B .. "192.0.2.10 db0\n192.0.2.11 db2\n" .. E .. "::1 localhost\n" },
    want_out = "update the block, lines 2-4",
  },
  {
    name = "fix twice inserts the block once",
    action = "fix",
    files = { ["/etc/hosts"] = HOSTS },
    rules = { { path = "/etc/hosts", block = "a\nb", insertbefore = "BOF" }, { path = "/etc/hosts", block = "a\nb", insertbefore = "BOF" } }, want = OK,
    want_files = { ["/etc/hosts"] = B .. "a\nb\n" .. E .. HOSTS },
  },
  {
    name = "a block of empty lines, a last line break adding no line",
    action = "fix",
    files = { ["/etc/f"] = "x\n" },
    rule = { path = "/etc/f", block = "a\n\n" }, want = OK,
    want_files = { ["/etc/f"] = "x\n" .. B .. "a\n\n" .. E },
  },

  -- removal
  {
    name = "fix with an empty block removes the block",
    action = "fix",
    files = { ["/etc/hosts"] = "127.0.0.1 localhost\n" .. B .. "a\n" .. E .. "::1 localhost\n" },
    rule = { path = "/etc/hosts", block = "" }, want = OK,
    want_files = { ["/etc/hosts"] = HOSTS },
    want_out = "remove the block, lines 2-4",
  },
  {
    name = "fix with state absent removes the block",
    action = "fix",
    files = { ["/etc/hosts"] = HOSTS .. B .. "a\n" .. E },
    rule = { path = "/etc/hosts", block = "a", state = "absent" }, want = OK,
    want_files = { ["/etc/hosts"] = HOSTS },
  },
  {
    name = "a block absent",
    files = { ["/etc/hosts"] = HOSTS },
    rule = { path = "/etc/hosts", state = "absent" }, want = OK,
    want_out = "/etc/hosts: block '# BEGIN MANAGED BLOCK', absent, on target",
  },
  {
    name = "a block present, to remove",
    files = { ["/etc/hosts"] = HOSTS .. B .. E },
    rule = { path = "/etc/hosts", state = "absent" }, want = NOK,
    want_out = "not on target: remove the block, lines 3-4",
  },
  {
    name = "fix of an absent block on a file without last line break changes nothing",
    action = "fix",
    files = { ["/etc/hosts"] = "a" },
    rule = { path = "/etc/hosts", state = "absent" }, want = OK,
    want_files = { ["/etc/hosts"] = "a" },
  },
  {
    name = "state absent, a missing file is on target",
    action = "fix",
    rule = { path = "/etc/hosts", state = "absent", create = true }, want = OK,
    want_files = { ["/etc/hosts"] = false },
  },

  -- markers
  {
    name = "fix with a marker of its own",
    action = "fix",
    files = { ["/etc/f"] = "x\n" },
    rule = { path = "/etc/f", block = "a", marker = "<!-- {mark} app -->", marker_begin = "start", marker_end = "stop" }, want = OK,
    want_files = { ["/etc/f"] = "x\n<!-- start app -->\na\n<!-- stop app -->\n" },
  },
  {
    name = "two blocks of their markers in a file",
    action = "fix",
    files = { ["/etc/f"] = "x\n" },
    rules = {
      { path = "/etc/f", block = "a", marker = "# {mark} A" },
      { path = "/etc/f", block = "b", marker = "# {mark} B", insertbefore = "BOF" },
      { path = "/etc/f", block = "a2", marker = "# {mark} A" },
    }, want = OK,
    want_files = { ["/etc/f"] = "# BEGIN B\nb\n# END B\nx\n# BEGIN A\na2\n# END A\n" },
  },
  {
    name = "a marker with a % and a {mark} twice",
    action = "fix",
    files = { ["/etc/f"] = "" },
    rule = { path = "/etc/f", block = "a", marker = "# {mark} 100% {mark}", marker_begin = "%1" }, want = OK,
    want_files = { ["/etc/f"] = "# %1 100% %1\na\n# END 100% END\n" },
  },
  {
    name = "the end marker before the begin marker",
    action = "fix",
    files = { ["/etc/f"] = "x\n" .. E .. "old\n" .. B .. "y\n" },
    rule = { path = "/etc/f", block = "new" }, want = OK,
    want_files = { ["/etc/f"] = "x\n" .. B .. "new\n" .. E .. "y\n" },
  },
  {
    name = "a begin marker alone: a block inserted, the marker kept",
    action = "fix",
    files = { ["/etc/f"] = B .. "x\n" },
    rule = { path = "/etc/f", block = "new" }, want = OK,
    want_files = { ["/etc/f"] = B .. "x\n" .. B .. "new\n" .. E },
  },

  -- insertafter, insertbefore
  {
    name = "fix inserts after the last line matching insertafter",
    action = "fix",
    files = { ["/etc/f"] = "[a]\nk=1\n[b]\nk=2\n" },
    rule = { path = "/etc/f", block = "z=1", insertafter = "^\\[" }, want = OK,
    want_files = { ["/etc/f"] = "[a]\nk=1\n[b]\n" .. B .. "z=1\n" .. E .. "k=2\n" },
    want_out = "insert the block after line 3",
  },
  {
    name = "fix inserts before the last line matching insertbefore",
    action = "fix",
    files = { ["/etc/f"] = "[a]\nk=1\n[b]\nk=2\n" },
    rule = { path = "/etc/f", block = "z=1", insertbefore = "^\\[" }, want = OK,
    want_files = { ["/etc/f"] = "[a]\nk=1\n" .. B .. "z=1\n" .. E .. "[b]\nk=2\n" },
    want_out = "insert the block before line 3",
  },
  {
    name = "insertafter matching no line: at the end",
    action = "fix",
    files = { ["/etc/f"] = "a\n" },
    rule = { path = "/etc/f", block = "z", insertafter = "^nope" }, want = OK,
    want_files = { ["/etc/f"] = "a\n" .. B .. "z\n" .. E },
  },
  {
    name = "insertbefore matching no line: at the end",
    action = "fix",
    files = { ["/etc/f"] = "a\n" },
    rule = { path = "/etc/f", block = "z", insertbefore = "^nope" }, want = OK,
    want_files = { ["/etc/f"] = "a\n" .. B .. "z\n" .. E },
  },
  {
    name = "insertafter EOF",
    action = "fix",
    files = { ["/etc/f"] = "a\n" },
    rule = { path = "/etc/f", block = "z", insertafter = "EOF" }, want = OK,
    want_files = { ["/etc/f"] = "a\n" .. B .. "z\n" .. E },
  },
  {
    name = "insertbefore BOF",
    action = "fix",
    files = { ["/etc/f"] = "a\n" },
    rule = { path = "/etc/f", block = "z", insertbefore = "BOF" }, want = OK,
    want_files = { ["/etc/f"] = B .. "z\n" .. E .. "a\n" },
    want_out = "insert the block at the beginning",
  },
  {
    name = "a multiline insertafter, searched in the whole file",
    action = "fix",
    files = { ["/etc/f"] = "[a]\nk=1\n[b]\nk=1\nl=2\n" },
    rule = { path = "/etc/f", block = "z", insertafter = "(?m)^\\[b\\]\\nk=1$" }, want = OK,
    want_files = { ["/etc/f"] = "[a]\nk=1\n[b]\nk=1\n" .. B .. "z\n" .. E .. "l=2\n" },
  },
  {
    name = "a multiline insertafter matching the line break",
    action = "fix",
    files = { ["/etc/f"] = "a\nb\nc\n" },
    rule = { path = "/etc/f", block = "z", insertafter = "(?m)^a\\n" }, want = OK,
    want_files = { ["/etc/f"] = "a\nb\n" .. B .. "z\n" .. E .. "c\n" },
  },
  {
    name = "a multiline insertbefore, the first match",
    action = "fix",
    files = { ["/etc/f"] = "x\n[b]\nk=1\n[b]\nk=1\n" },
    rule = { path = "/etc/f", block = "z", insertbefore = "(?m)^\\[b\\]\\nk=1$" }, want = OK,
    want_files = { ["/etc/f"] = "x\n" .. B .. "z\n" .. E .. "[b]\nk=1\n[b]\nk=1\n" },
  },
  {
    name = "a multiline insertafter matching nothing: at the end",
    action = "fix",
    files = { ["/etc/f"] = "a\nb\n" },
    rule = { path = "/etc/f", block = "z", insertafter = "(?ms)^b\\na$" }, want = OK,
    want_files = { ["/etc/f"] = "a\nb\n" .. B .. "z\n" .. E },
  },

  -- empty lines around the block
  {
    name = "fix with prepend_newline and append_newline",
    action = "fix",
    files = { ["/etc/f"] = "a\nb\n" },
    rule = { path = "/etc/f", block = "z", insertafter = "^a", prepend_newline = true, append_newline = true }, want = OK,
    want_files = { ["/etc/f"] = "a\n\n" .. B .. "z\n" .. E .. "\nb\n" },
  },
  {
    name = "prepend_newline and append_newline on target",
    files = { ["/etc/f"] = "a\n\n" .. B .. "z\n" .. E .. "\nb\n" },
    rule = { path = "/etc/f", block = "z", insertafter = "^a", prepend_newline = true, append_newline = true }, want = OK,
  },
  {
    name = "no empty line at the beginning nor at the end of the file",
    action = "fix",
    files = { ["/etc/f"] = "" },
    rule = { path = "/etc/f", block = "z", prepend_newline = true, append_newline = true }, want = OK,
    want_files = { ["/etc/f"] = B .. "z\n" .. E },
  },
  {
    name = "an empty line there already",
    action = "fix",
    files = { ["/etc/f"] = "a\n\nb\n" },
    rule = { path = "/etc/f", block = "z", insertbefore = "^b", prepend_newline = true }, want = OK,
    want_files = { ["/etc/f"] = "a\n\n" .. B .. "z\n" .. E .. "b\n" },
  },

  -- line breaks
  {
    name = "fix after a last line without line break",
    action = "fix",
    files = { ["/etc/f"] = "a" },
    rule = { path = "/etc/f", block = "z" }, want = OK,
    want_files = { ["/etc/f"] = "a\n" .. B .. "z\n" .. E },
  },
  {
    name = "a block ending the file without line break is on target",
    files = { ["/etc/f"] = "a\n" .. B .. "z\n# END MANAGED BLOCK" },
    rule = { path = "/etc/f", block = "z" }, want = OK,
  },
  {
    name = "a CRLF block on target",
    files = { ["/etc/f"] = "a\r\n# BEGIN MANAGED BLOCK\r\nz\r\n# END MANAGED BLOCK\r\n" },
    rule = { path = "/etc/f", block = "z\r\n" }, want = OK,
  },
  {
    name = "fix of a CRLF file keeps its line breaks",
    action = "fix",
    files = { ["/etc/f"] = "a\r\n# BEGIN MANAGED BLOCK\r\nz\r\n# END MANAGED BLOCK\r\nb\r\n" },
    rule = { path = "/etc/f", block = "y\nz" }, want = OK,
    want_files = { ["/etc/f"] = "a\r\n# BEGIN MANAGED BLOCK\r\ny\r\nz\r\n# END MANAGED BLOCK\r\nb\r\n" },
  },

  -- missing files, create, mode, backup
  {
    name = "a missing file",
    rule = { path = "/etc/f", block = "z" }, want = NOK,
    want_out = "/etc/f: the file does not exist, and create is not set",
  },
  {
    name = "fix creates the file and its directory, its mode and owner set",
    action = "fix",
    rule = { path = "/etc/new/f", block = "z", create = true, mode = "0600", owner = 7, group = 8 }, want = OK,
    want_files = { ["/etc/new/f"] = { content = B .. "z\n" .. E, mode = "0600", uid = 7, gid = 8 } },
    want_out = { "create the file", "insert the block at the end" },
  },
  {
    name = "fix with create and an empty block creates an empty file",
    action = "fix",
    rule = { path = "/etc/f", block = "", create = true }, want = OK,
    want_files = { ["/etc/f"] = "" },
  },
  {
    name = "the mode of an existing file",
    files = { ["/etc/f"] = { content = B .. "z\n" .. E, mode = "0644" } },
    rule = { path = "/etc/f", block = "z", mode = "0600" }, want = NOK,
    want_out = "/etc/f: mode is 0644, target: 0600",
  },
  {
    name = "fix sets the mode of an existing file",
    action = "fix",
    files = { ["/etc/f"] = { content = "a\n", mode = "0644" } },
    rule = { path = "/etc/f", block = "z", mode = "0600" }, want = OK,
    want_files = { ["/etc/f"] = { content = "a\n" .. B .. "z\n" .. E, mode = "0600" } },
  },
  {
    name = "fix with backup",
    action = "fix",
    env = { OSVC_SESSION_UUID = "s1", OSVC_PATH_VAR = "/var/lib/opensvc" },
    files = { ["/etc/f"] = "a\n" },
    rule = { path = "/etc/f", block = "z", backup = "yes" }, want = OK,
    want_files = {
      ["/etc/f"] = "a\n" .. B .. "z\n" .. E,
      ["/var/lib/opensvc/compliance_backup/s1/etc/f"] = "a\n",
    },
  },
  {
    name = "fix through a symbolic link",
    action = "fix",
    files = { ["/etc/link"] = { type = "link", target = "/etc/real" }, ["/etc/real"] = "a\n" },
    rule = { path = "/etc/link", block = "z" }, want = OK,
    want_files = { ["/etc/link"] = { type = "link", target = "/etc/real" }, ["/etc/real"] = "a\n" .. B .. "z\n" .. E },
  },
  {
    name = "the aliases dest and content",
    action = "fix",
    files = { ["/etc/f"] = "a\n" },
    rule = { dest = "/etc/f", content = "z" }, want = OK,
    want_files = { ["/etc/f"] = "a\n" .. B .. "z\n" .. E },
  },

  -- invalid rules
  { name = "no path", rule = { block = "a" }, want = NOK, want_out = "path is mandatory" },
  { name = "an unknown argument", rule = { path = "/etc/f", blocks = "a" }, want = NOK, want_out = "unknown argument blocks" },
  { name = "an unsupported argument", rule = { path = "/etc/f", block = "a", unsafe_writes = true }, want = NOK, want_out = "unsafe_writes is not supported" },
  { name = "an invalid state", rule = { path = "/etc/f", block = "a", state = "on" }, want = NOK, want_out = "state must be present or absent" },
  {
    name = "a marker without {mark}",
    rule = { path = "/etc/f", block = "a", marker = "# managed" }, want = NOK,
    want_out = "the begin and end marker lines are the same",
  },
  { name = "a marker of two lines", rule = { path = "/etc/f", block = "a", marker = "# {mark}\nx" }, want = NOK, want_out = "marker must be a single line" },
  {
    name = "a block holding a marker line",
    rule = { path = "/etc/f", block = "a\n# END MANAGED BLOCK\nb" }, want = NOK,
    want_out = "the block holds a marker line",
  },
  {
    name = "insertafter and insertbefore",
    rule = { path = "/etc/f", block = "a", insertafter = "x", insertbefore = "y" }, want = NOK,
    want_out = "insertafter and insertbefore are mutually exclusive",
  },
  {
    name = "an insertafter that does not compile",
    rule = { path = "/etc/f", block = "a", insertafter = "(?<=x)a" }, want = NOK,
    want_out = "insertafter (?<=x)a: error parsing regexp",
  },
  { name = "an invalid boolean", rule = { path = "/etc/f", block = "a", append_newline = "sure" }, want = NOK, want_out = "append_newline must be a boolean" },
  { name = "a block not a string", rule = { path = "/etc/f", block = { "a" } }, want = NOK, want_out = "block must be a string" },
}

return obj
