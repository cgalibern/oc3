-- lineinfile: a line of a text file, present or absent: a line replacing
-- the last line matching a regular expression or holding a string, or
-- inserted after or before the last line matching another one, or at the
-- end of the file; the lines matching removed.
local args = require("args")
local linefile = require("linefile")

local KNOWN = {
  path = true, line = true, regexp = true, search_string = true, state = true,
  insertafter = true, insertbefore = true, backrefs = true, firstmatch = true,
  create = true, backup = true, mode = true, owner = true, group = true,
}

local ALIASES = { regex = "regexp", value = "line" }
for k, v in pairs(linefile.ALIASES) do ALIASES[k] = v end

local BOOLS = { "backrefs", "firstmatch", "create", "backup" }

local obj = {
  class = "lineinfile",
  prefix = "OSVC_COMP_LINEINFILE_",
  description = [[
* Verify a line of a text file is present, or the lines matching are absent
* state present (default): the line replaces the last line matching regexp, or holding search_string; with no such line and no line equal to it, it is inserted after the last line matching insertafter, or before the last line matching insertbefore, at the end of the file otherwise (insertafter EOF), at the beginning with BOF
* firstmatch: the first line matching regexp, search_string, insertafter or insertbefore instead of the last one
* backrefs: the line is expanded with the groups of the regexp match (\1, \g<name>, or ${1}, ${name}); the file is left unchanged when regexp matches no line
* state absent: the lines matching regexp, holding search_string, or equal to line are removed; a missing file is on target
* A missing file is created with create, else the rule is NOK; mode, owner and group are verified on the file whenever it exists
* backup: a copy of the file before the fix changes it, in the backup directory of the session of the agent
* The lines are compared without their line breaks: a CRLF file keeps its line breaks, a line added takes the line break of the file
* The regular expressions are the ones of Go (RE2): no lookaround nor backreference in a pattern; (?i) for case insensitive; a match is searched in a line, anchored with ^ and $
* path aliases: dest, destfile, name; regexp alias: regex
]],
  example = { path = "/etc/ssh/sshd_config", regexp = "^#?\\s*PermitRootLogin\\s", line = "PermitRootLogin no", insertafter = "^#\\s*Authentication:", backup = true },
  form = {
    desc = "A rule setting a line of a text file, or removing the lines matching.",
    inputs = {
      { id = "path", label = "Path", type = "string", mandatory = true,
        help = "The absolute path of the file. A symbolic link is followed." },
      { id = "state", label = "State", type = "string", default = "present", candidates = { "present", "absent" },
        help = "present: the line is in the file. absent: no line matches regexp, holds search_string, or equals line." },
      { id = "line", label = "Line", type = "string",
        help = "The line, mandatory with state present. With backrefs, \\1 or ${1} is the first group of the regexp match, \\g<name> or ${name} a named group, $$ a $." },
      { id = "regexp", label = "Regexp", type = "string",
        help = "A Go (RE2) regular expression searched in each line: the last line matching is replaced by line. Write it so that it matches line too, or the line is added again once replaced." },
      { id = "search_string", label = "Search string", type = "string",
        help = "A literal string, in place of regexp: the last line holding it is replaced by line." },
      { id = "insertafter", label = "Insert after", type = "string",
        help = "EOF, BOF, or a regular expression: with no line matching regexp or search_string, the line is inserted after the last line matching it, at the end of the file when none does." },
      { id = "insertbefore", label = "Insert before", type = "string",
        help = "BOF, or a regular expression: with no line matching regexp or search_string, the line is inserted before the last line matching it, at the end of the file when none does." },
      { id = "backrefs", label = "Backrefs", type = "boolean", default = false,
        help = "Expand the groups of the regexp match in line; the file is left unchanged when regexp matches no line." },
      { id = "firstmatch", label = "First match", type = "boolean", default = false,
        help = "Use the first line matching regexp, search_string, insertafter or insertbefore, instead of the last one." },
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

-- normalize returns the rule its aliases replaced, its defaults set, line
-- a string.
local function normalize(rule)
  local r = linefile.normalize(rule, ALIASES)
  r.state = r.state or "present"
  if type(r.line) == "number" then r.line = tostring(r.line) end
  for _, k in ipairs(BOOLS) do r[k] = args.bool(r[k]) == true end
  return r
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
  if r.line ~= nil then
    if type(r.line) ~= "string" then return "line must be a string" end
    if r.line:find("[\r\n]") then return "line must be a single line" end
  end
  for _, k in ipairs({ "search_string", "insertafter", "insertbefore" }) do
    if r[k] ~= nil and type(r[k]) ~= "string" then return k .. " must be a string" end
  end
  if r.regexp ~= nil and r.search_string ~= nil then return "regexp and search_string are mutually exclusive" end
  if r.insertafter ~= nil and r.insertbefore ~= nil then return "insertafter and insertbefore are mutually exclusive" end
  if r.backrefs and r.search_string ~= nil then return "backrefs and search_string are mutually exclusive" end
  if r.backrefs and r.regexp == nil then return "regexp is mandatory with backrefs" end
  if r.regexp == "" then return "an empty regexp matches every line" end
  if r.search_string == "" then return "an empty search_string matches every line" end
  if r.state == "present" and r.line == nil then return "line is mandatory with state present" end
  if r.state == "absent" and r.line == nil and r.regexp == nil and r.search_string == nil then
    return "line, regexp or search_string is mandatory with state absent"
  end
  if r.regexp ~= nil then
    local _, e = linefile.compile(r, "regexp")
    if e then return e end
  end
  if r.insertafter ~= nil and r.insertafter ~= "EOF" and r.insertafter ~= "BOF" then
    local _, e = linefile.compile(r, "insertafter")
    if e then return e end
  end
  if r.insertbefore ~= nil and r.insertbefore ~= "BOF" then
    local _, e = linefile.compile(r, "insertbefore")
    if e then return e end
  end
end

-- template returns the line, its groups written \1 or \g<name>, as the
-- template of a Go replacement: ${1}, ${name}. \\ is a backslash.
local function template(s)
  local out, i = {}, 1
  while i <= #s do
    local c = s:sub(i, i)
    if c == "\\" then
      local d = s:match("^%d%d?", i + 1)
      local name = s:match("^g<([%w_]+)>", i + 1)
      if d ~= nil then
        out[#out + 1] = "${" .. d .. "}"
        i = i + 1 + #d
      elseif name ~= nil then
        out[#out + 1] = "${" .. name .. "}"
        i = i + 4 + #name
      elseif s:sub(i + 1, i + 1) == "\\" then
        out[#out + 1] = "\\"
        i = i + 2
      else
        out[#out + 1] = c
        i = i + 1
      end
    else
      out[#out + 1] = c
      i = i + 1
    end
  end
  return table.concat(out)
end

-- expand returns the line expanded with the groups of the first match of
-- the regexp in s: the whole of s matched once, around the regexp.
local function expand(pattern, s, line)
  local x = re.compile("^(?s:.*?)(?:" .. pattern .. ")(?s:.*)$")
  return x:replace_all(s, template(line))
end

-- quote returns s quoted for the messages.
local function q(s) return "'" .. s .. "'" end

-- present returns the lines of the file f as the rule wants them, the
-- changes made, a list of messages, empty when on target, and a note on
-- a file left unchanged.
local function present(r, f)
  local l = f.lines
  local rm = r.regexp and re.compile(r.regexp)
  local ins_pattern = r.insertafter or r.insertbefore
  local ri
  if ins_pattern ~= nil and ins_pattern ~= "EOF" and ins_pattern ~= "BOF" then ri = re.compile(ins_pattern) end

  -- the line of regexp or search_string
  local found
  for i, x in ipairs(l) do
    local hit
    if rm then hit = rm:match(x.text) elseif r.search_string then hit = x.text:find(r.search_string, 1, true) ~= nil end
    if hit then
      found = i
      if r.firstmatch then break end
    end
  end

  -- else the line itself, and the line of insertafter or insertbefore
  local exact, anchor
  if found == nil then
    for i, x in ipairs(l) do
      if x.text == r.line then
        exact = i
      elseif ri ~= nil and not (r.firstmatch and anchor ~= nil) and ri:match(x.text) then
        if r.insertafter then anchor = i + 1 else anchor = i end
      end
    end
  end

  local out = {}
  for i, x in ipairs(l) do out[i] = x end
  local idx = found or exact
  if idx ~= nil then
    local new = r.line
    if r.backrefs and found then new = expand(r.regexp, l[found].text, r.line) end
    if l[idx].text == new then return out, {} end
    local eol = l[idx].eol
    if eol == "" then eol = f.eol end
    out[idx] = { text = new, eol = eol }
    return out, { string.format("replace line %d %s with %s", idx, q(l[idx].text), q(new)) }
  end
  if r.backrefs then return out, {}, string.format("regexp %s matches no line, the file is left unchanged", q(r.regexp)) end
  local at, where
  if r.insertafter == "BOF" or r.insertbefore == "BOF" then
    at, where = 1, "at the beginning"
  elseif anchor == nil then
    at, where = #l + 1, "at the end"
  elseif r.insertafter then
    at, where = anchor, string.format("after line %d", anchor - 1)
  else
    at, where = anchor, string.format("before line %d", anchor)
  end
  table.insert(out, at, linefile.line(f, r.line))
  return out, { string.format("add line %s %s", q(r.line), where) }
end

-- absent returns the lines of the file f without the lines matching the
-- rule, and the changes made.
local function absent(r, f)
  local rm = r.regexp and re.compile(r.regexp)
  local out, changes = {}, {}
  for i, x in ipairs(f.lines) do
    local hit
    if rm then
      hit = rm:match(x.text)
    elseif r.search_string then
      hit = x.text:find(r.search_string, 1, true) ~= nil
    else
      hit = x.text == r.line
    end
    if hit then
      changes[#changes + 1] = string.format("remove line %d %s", i, q(x.text))
    else
      out[#out + 1] = x
    end
  end
  return out, changes
end

-- plan returns the file, the lines it should hold, the changes, an empty
-- list when on target, and a note; nil and why when the rule can't apply.
local function plan(r)
  local f, err = linefile.load(r.path)
  if f == nil then return nil, err end
  if not f.exists then
    if r.state == "absent" then return f, f.lines, {} end
    if not r.create then return nil, "the file does not exist, and create is not set" end
  end
  local lines, changes, note
  if r.state == "absent" then
    lines, changes = absent(r, f)
  else
    lines, changes, note = present(r, f)
  end
  if not f.exists and #changes > 0 then table.insert(changes, 1, "create the file") end
  return f, lines, changes, note
end

local function label(r)
  if r.state == "absent" then
    return string.format("%s: lines %s %s", r.path,
      r.regexp and "matching" or (r.search_string and "holding" or "equal to"),
      q(r.regexp or r.search_string or r.line))
  end
  if r.backrefs then return string.format("%s: line matching %s", r.path, q(r.regexp)) end
  return string.format("%s: line %s", r.path, q(r.line))
end

function obj.check(rule)
  local r = normalize(rule)
  local f, lines, changes, note = plan(r)
  if f == nil then
    log.err("%s: %s", r.path, lines)
    return NOK
  end
  local ret = OK
  for _, c in ipairs(changes) do
    log.err("%s: not on target: %s", r.path, c)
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
    if note ~= nil then
      log.info("%s: %s", r.path, note)
    elseif r.state == "absent" then
      log.info("%s, absent, on target", label(r))
    else
      log.info("%s, present, on target", label(r))
    end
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
    for _, c in ipairs(changes) do log.info("%s: %s", r.path, c) end
    f.exists = true
  end
  if not f.exists then return OK end
  return linefile.fix_attrs(r, f.path, r.path)
end

local SSHD = "# Authentication:\n#PermitRootLogin yes\nPort 22\nUsePAM yes\n"
local INI = "[a]\nk=1\n[b]\nk=2\n"

obj.tests = {
  -- state present, the line alone
  {
    name = "a line present",
    files = { ["/etc/f"] = SSHD },
    rule = { path = "/etc/f", line = "Port 22" }, want = OK,
    want_out = "/etc/f: line 'Port 22', present, on target",
  },
  {
    name = "a line missing",
    files = { ["/etc/f"] = SSHD },
    rule = { path = "/etc/f", line = "X11Forwarding no" }, want = NOK,
    want_out = "/etc/f: not on target: add line 'X11Forwarding no' at the end",
  },
  {
    name = "a check changes nothing",
    files = { ["/etc/f"] = SSHD },
    rule = { path = "/etc/f", line = "X11Forwarding no", create = true, mode = "0600" }, want = NOK,
    want_files = { ["/etc/f"] = { content = SSHD, mode = "0644" } },
  },
  {
    name = "fix adds a line at the end, the mode and owner kept",
    action = "fix",
    files = { ["/etc/f"] = { content = SSHD, mode = "0600", uid = 5, gid = 6 } },
    rule = { path = "/etc/f", line = "X11Forwarding no" }, want = OK,
    want_files = { ["/etc/f"] = { content = SSHD .. "X11Forwarding no\n", mode = "0600", uid = 5, gid = 6 } },
    want_out = "/etc/f: add line 'X11Forwarding no' at the end",
  },
  {
    name = "fix twice adds the line once",
    action = "fix",
    files = { ["/etc/f"] = SSHD },
    rules = { { path = "/etc/f", line = "X11Forwarding no" }, { path = "/etc/f", line = "X11Forwarding no" } }, want = OK,
    want_files = { ["/etc/f"] = SSHD .. "X11Forwarding no\n" },
  },
  {
    name = "a line present twice is on target",
    files = { ["/etc/f"] = "a\nb\na\n" },
    rule = { path = "/etc/f", line = "a" }, want = OK,
  },
  {
    name = "a line differing by its spaces is not the line",
    files = { ["/etc/f"] = "Port 22 \n" },
    rule = { path = "/etc/f", line = "Port 22" }, want = NOK,
  },

  -- regexp
  {
    name = "fix replaces the last line matching regexp",
    action = "fix",
    files = { ["/etc/f"] = "a=1\nb=2\na=3\n" },
    rule = { path = "/etc/f", regexp = "^a=", line = "a=9" }, want = OK,
    want_files = { ["/etc/f"] = "a=1\nb=2\na=9\n" },
    want_out = "/etc/f: replace line 3 'a=3' with 'a=9'",
  },
  {
    name = "fix replaces the first line matching regexp with firstmatch",
    action = "fix",
    files = { ["/etc/f"] = "a=1\nb=2\na=3\n" },
    rule = { path = "/etc/f", regexp = "^a=", line = "a=9", firstmatch = "yes" }, want = OK,
    want_files = { ["/etc/f"] = "a=9\nb=2\na=3\n" },
  },
  {
    name = "the line matching regexp on target",
    files = { ["/etc/f"] = SSHD .. "PermitRootLogin no\n" },
    rule = { path = "/etc/f", regexp = "^#?PermitRootLogin\\s", line = "PermitRootLogin no" }, want = OK,
  },
  {
    name = "the last line matching regexp off target, the first one on target",
    files = { ["/etc/f"] = "PermitRootLogin no\n#PermitRootLogin yes\n" },
    rule = { path = "/etc/f", regexp = "^#?PermitRootLogin\\s", line = "PermitRootLogin no" }, want = NOK,
    want_out = "replace line 2 '#PermitRootLogin yes' with 'PermitRootLogin no'",
  },
  {
    name = "fix replaces a commented line",
    action = "fix",
    files = { ["/etc/f"] = SSHD },
    rule = { path = "/etc/f", regexp = "^#?PermitRootLogin\\s", line = "PermitRootLogin no" }, want = OK,
    want_files = { ["/etc/f"] = "# Authentication:\nPermitRootLogin no\nPort 22\nUsePAM yes\n" },
  },
  {
    name = "regexp matching no line, the line present elsewhere",
    files = { ["/etc/f"] = "x=1\n" },
    rule = { path = "/etc/f", regexp = "^y=", line = "x=1" }, want = OK,
  },
  {
    name = "regexp matching no line: the line added at the end",
    action = "fix",
    files = { ["/etc/f"] = "x=1\n" },
    rule = { path = "/etc/f", regexp = "^y=", line = "y=2" }, want = OK,
    want_files = { ["/etc/f"] = "x=1\ny=2\n" },
  },
  {
    name = "regexp is searched in the line, not anchored",
    action = "fix",
    files = { ["/etc/f"] = "export PATH=/bin\n" },
    rule = { path = "/etc/f", regexp = "PATH=", line = "export PATH=/usr/bin:/bin" }, want = OK,
    want_files = { ["/etc/f"] = "export PATH=/usr/bin:/bin\n" },
  },
  {
    name = "a case insensitive regexp, classes and repetitions",
    action = "fix",
    files = { ["/etc/f"] = "x11forwarding   YES\n" },
    rule = { path = "/etc/f", regexp = "(?i)^\\s*x11forwarding\\s+(yes|no)$", line = "X11Forwarding no" }, want = OK,
    want_files = { ["/etc/f"] = "X11Forwarding no\n" },
  },
  {
    name = "fix with regexp twice changes the line once",
    action = "fix",
    files = { ["/etc/f"] = SSHD },
    rules = {
      { path = "/etc/f", regexp = "^#?PermitRootLogin\\s", line = "PermitRootLogin no" },
      { path = "/etc/f", regexp = "^#?PermitRootLogin\\s", line = "PermitRootLogin no" },
    }, want = OK,
    want_files = { ["/etc/f"] = "# Authentication:\nPermitRootLogin no\nPort 22\nUsePAM yes\n" },
  },
  {
    name = "insertafter is ignored when regexp matches",
    action = "fix",
    files = { ["/etc/f"] = SSHD },
    rule = { path = "/etc/f", regexp = "^Port", line = "Port 2222", insertafter = "^UsePAM" }, want = OK,
    want_files = { ["/etc/f"] = "# Authentication:\n#PermitRootLogin yes\nPort 2222\nUsePAM yes\n" },
  },

  -- search_string
  {
    name = "fix replaces the last line holding search_string, a literal string",
    action = "fix",
    files = { ["/etc/f"] = "a.b(1\nab(2\nx a.b(3 y\n" },
    rule = { path = "/etc/f", search_string = "a.b(", line = "new" }, want = OK,
    want_files = { ["/etc/f"] = "a.b(1\nab(2\nnew\n" },
  },
  {
    name = "fix replaces the first line holding search_string with firstmatch",
    action = "fix",
    files = { ["/etc/f"] = "a.b(1\nab(2\nx a.b(3 y\n" },
    rule = { path = "/etc/f", search_string = "a.b(", line = "new", firstmatch = true }, want = OK,
    want_files = { ["/etc/f"] = "new\nab(2\nx a.b(3 y\n" },
  },
  {
    name = "search_string holding no line, the line inserted before",
    action = "fix",
    files = { ["/etc/f"] = INI },
    rule = { path = "/etc/f", search_string = "z=", line = "z=1", insertbefore = "^\\[b\\]" }, want = OK,
    want_files = { ["/etc/f"] = "[a]\nk=1\nz=1\n[b]\nk=2\n" },
  },

  -- insertafter, insertbefore
  {
    name = "fix inserts after the last line matching insertafter",
    action = "fix",
    files = { ["/etc/f"] = INI },
    rule = { path = "/etc/f", line = "new=1", insertafter = "^\\[" }, want = OK,
    want_files = { ["/etc/f"] = "[a]\nk=1\n[b]\nnew=1\nk=2\n" },
    want_out = "add line 'new=1' after line 3",
  },
  {
    name = "fix inserts after the first line matching insertafter with firstmatch",
    action = "fix",
    files = { ["/etc/f"] = INI },
    rule = { path = "/etc/f", line = "new=1", insertafter = "^\\[", firstmatch = true }, want = OK,
    want_files = { ["/etc/f"] = "[a]\nnew=1\nk=1\n[b]\nk=2\n" },
  },
  {
    name = "fix inserts after the last line of the file",
    action = "fix",
    files = { ["/etc/f"] = INI },
    rule = { path = "/etc/f", line = "new=1", insertafter = "^k=2" }, want = OK,
    want_files = { ["/etc/f"] = INI .. "new=1\n" },
  },
  {
    name = "fix inserts before the last line matching insertbefore",
    action = "fix",
    files = { ["/etc/f"] = INI },
    rule = { path = "/etc/f", line = "new=1", insertbefore = "^\\[" }, want = OK,
    want_files = { ["/etc/f"] = "[a]\nk=1\nnew=1\n[b]\nk=2\n" },
    want_out = "add line 'new=1' before line 3",
  },
  {
    name = "fix inserts before the first line matching insertbefore with firstmatch",
    action = "fix",
    files = { ["/etc/f"] = INI },
    rule = { path = "/etc/f", line = "new=1", insertbefore = "^\\[", firstmatch = true }, want = OK,
    want_files = { ["/etc/f"] = "new=1\n" .. INI },
  },
  {
    name = "insertafter matching no line: at the end",
    action = "fix",
    files = { ["/etc/f"] = INI },
    rule = { path = "/etc/f", line = "new=1", insertafter = "^\\[c\\]" }, want = OK,
    want_files = { ["/etc/f"] = INI .. "new=1\n" },
  },
  {
    name = "insertbefore matching no line: at the end",
    action = "fix",
    files = { ["/etc/f"] = INI },
    rule = { path = "/etc/f", line = "new=1", insertbefore = "^\\[c\\]" }, want = OK,
    want_files = { ["/etc/f"] = INI .. "new=1\n" },
  },
  {
    name = "insertbefore BOF",
    action = "fix",
    files = { ["/etc/f"] = INI },
    rule = { path = "/etc/f", line = "# managed", insertbefore = "BOF" }, want = OK,
    want_files = { ["/etc/f"] = "# managed\n" .. INI },
    want_out = "add line '# managed' at the beginning",
  },
  {
    name = "insertafter BOF",
    action = "fix",
    files = { ["/etc/f"] = INI },
    rule = { path = "/etc/f", line = "# managed", insertafter = "BOF" }, want = OK,
    want_files = { ["/etc/f"] = "# managed\n" .. INI },
  },
  {
    name = "insertafter EOF",
    action = "fix",
    files = { ["/etc/f"] = INI },
    rule = { path = "/etc/f", line = "[a]", regexp = "^\\[c\\]", insertafter = "EOF" }, want = OK,
    want_files = { ["/etc/f"] = INI },
  },
  {
    name = "insertbefore BOF, the line present further: on target",
    files = { ["/etc/f"] = INI .. "# managed\n" },
    rule = { path = "/etc/f", line = "# managed", insertbefore = "BOF" }, want = OK,
  },
  {
    name = "insertafter with firstmatch, the line present further: on target",
    files = { ["/etc/f"] = "[a]\nk=1\n[b]\nnew=1\n" },
    rule = { path = "/etc/f", line = "new=1", insertafter = "^\\[", firstmatch = true }, want = OK,
  },
  {
    name = "fix inserts after a section, then on target",
    action = "fix",
    files = { ["/etc/f"] = "[main]\ngpgcheck=1\n[extra]\n" },
    rules = {
      { path = "/etc/f", regexp = "^installonly_limit=", line = "installonly_limit=3", insertafter = "^\\[main\\]" },
      { path = "/etc/f", regexp = "^installonly_limit=", line = "installonly_limit=3", insertafter = "^\\[main\\]" },
    }, want = OK,
    want_files = { ["/etc/f"] = "[main]\ninstallonly_limit=3\ngpgcheck=1\n[extra]\n" },
  },

  -- backrefs
  {
    name = "fix with backrefs, \\1",
    action = "fix",
    files = { ["/etc/f"] = "PermitRootLogin  yes\n" },
    rule = { path = "/etc/f", regexp = "^(PermitRootLogin)\\s+\\w+$", line = "\\1 no", backrefs = true }, want = OK,
    want_files = { ["/etc/f"] = "PermitRootLogin no\n" },
    want_out = "replace line 1 'PermitRootLogin  yes' with 'PermitRootLogin no'",
  },
  {
    name = "backrefs on target",
    files = { ["/etc/f"] = "PermitRootLogin no\n" },
    rule = { path = "/etc/f", regexp = "^(PermitRootLogin)\\s+\\w+$", line = "\\1 no", backrefs = true }, want = OK,
    want_out = "/etc/f: line matching '^(PermitRootLogin)\\s+\\w+$', present, on target",
  },
  {
    name = "backrefs with a named group, a Go group, a two digit group and a $",
    action = "fix",
    files = { ["/etc/f"] = "GRUB_CMDLINE_LINUX=\"quiet\" # a b c d e f g h i j\n" },
    rule = {
      path = "/etc/f",
      regexp = "^(?P<key>GRUB_CMDLINE_LINUX)=\"([^\"]*)\" # (a) (b) (c) (d) (e) (f) (g) (h) (i) (j)$",
      line = "\\g<key>=\"${2} audit=1\" \\11\\10 $$1 \\\\ \\g<2>",
      backrefs = true,
    }, want = OK,
    want_files = { ["/etc/f"] = "GRUB_CMDLINE_LINUX=\"quiet audit=1\" ih $1 \\ quiet\n" },
  },
  {
    name = "backrefs expand the match of the line, the text around it kept out",
    action = "fix",
    files = { ["/etc/f"] = "x key=old y key=other\n" },
    rule = { path = "/etc/f", regexp = "key=(\\w+)", line = "key=\\1-new", backrefs = true }, want = OK,
    want_files = { ["/etc/f"] = "key=old-new\n" },
  },
  {
    name = "backrefs, regexp matching no line: on target, the file left unchanged",
    files = { ["/etc/f"] = "Port 22\n" },
    rule = { path = "/etc/f", regexp = "^(PermitRootLogin)\\s", line = "\\1 no", backrefs = true }, want = OK,
    want_out = "regexp '^(PermitRootLogin)\\s' matches no line, the file is left unchanged",
  },
  {
    name = "fix with backrefs, regexp matching no line, changes nothing",
    action = "fix",
    files = { ["/etc/f"] = "Port 22" },
    rule = { path = "/etc/f", regexp = "^(PermitRootLogin)\\s", line = "\\1 no", backrefs = true, insertafter = "^Port" }, want = OK,
    want_files = { ["/etc/f"] = "Port 22" },
  },
  {
    name = "fix with backrefs and create, regexp matching no line, creates no file",
    action = "fix",
    rule = { path = "/etc/new/f", regexp = "^(a)", line = "\\1", backrefs = true, create = true }, want = OK,
    want_files = { ["/etc/new/f"] = false },
  },
  {
    name = "without backrefs, \\1 is literal",
    action = "fix",
    files = { ["/etc/f"] = "a=1\n" },
    rule = { path = "/etc/f", regexp = "^(a)=", line = "\\1=$2" }, want = OK,
    want_files = { ["/etc/f"] = "\\1=$2\n" },
  },

  -- state absent
  {
    name = "fix removes every line matching regexp",
    action = "fix",
    files = { ["/etc/f"] = "a=1\nb=2\na=3\n" },
    rule = { path = "/etc/f", regexp = "^a=", state = "absent" }, want = OK,
    want_files = { ["/etc/f"] = "b=2\n" },
    want_out = { "/etc/f: remove line 1 'a=1'", "/etc/f: remove line 3 'a=3'" },
  },
  {
    name = "lines matching regexp present",
    files = { ["/etc/f"] = "a=1\nb=2\n" },
    rule = { path = "/etc/f", regexp = "^a=", line = "b=2", state = "absent" }, want = NOK,
    want_out = "not on target: remove line 1 'a=1'",
  },
  {
    name = "fix removes the lines holding search_string",
    action = "fix",
    files = { ["/etc/f"] = "a.b\naxb\nx a.b\n" },
    rule = { path = "/etc/f", search_string = "a.b", state = "absent" }, want = OK,
    want_files = { ["/etc/f"] = "axb\n" },
  },
  {
    name = "fix removes the lines equal to line",
    action = "fix",
    files = { ["/etc/f"] = "a\n a\na\r\nab\na" },
    rule = { path = "/etc/f", line = "a", state = "absent" }, want = OK,
    want_files = { ["/etc/f"] = " a\nab\n" },
  },
  {
    name = "fix removes the last line, the line before keeps its line break",
    action = "fix",
    files = { ["/etc/f"] = "a\nb" },
    rule = { path = "/etc/f", line = "b", state = "absent" }, want = OK,
    want_files = { ["/etc/f"] = "a\n" },
  },
  {
    name = "fix removes every line",
    action = "fix",
    files = { ["/etc/f"] = "a\na\n" },
    rule = { path = "/etc/f", line = "a", state = "absent" }, want = OK,
    want_files = { ["/etc/f"] = "" },
  },
  {
    name = "no line to remove",
    files = { ["/etc/f"] = "b\n" },
    rule = { path = "/etc/f", line = "a", state = "absent" }, want = OK,
    want_out = "/etc/f: lines equal to 'a', absent, on target",
  },
  {
    name = "state absent, a missing file is on target",
    rule = { path = "/etc/f", regexp = "^a", state = "absent" }, want = OK,
  },
  {
    name = "fix with state absent creates no file",
    action = "fix",
    rule = { path = "/etc/f", regexp = "^a", state = "absent", create = true }, want = OK,
    want_files = { ["/etc/f"] = false },
  },

  -- missing files, create, mode, owner, group
  {
    name = "a missing file",
    rule = { path = "/etc/f", line = "a" }, want = NOK,
    want_out = "/etc/f: the file does not exist, and create is not set",
  },
  {
    name = "fix of a missing file without create",
    action = "fix",
    rule = { path = "/etc/f", line = "a" }, want = NOK,
    want_files = { ["/etc/f"] = false },
  },
  {
    name = "a missing file with create",
    rule = { path = "/etc/f", line = "a", create = true }, want = NOK,
    want_out = { "not on target: create the file", "not on target: add line 'a' at the end" },
  },
  {
    name = "fix creates the file and its directory, its mode and owner set",
    action = "fix",
    rule = { path = "/etc/new/dir/f", line = "a", create = true, mode = "0640", owner = 10, group = "20" }, want = OK,
    want_files = {
      ["/etc/new/dir/f"] = { content = "a\n", mode = "0640", uid = 10, gid = 20 },
      ["/etc/new/dir"] = { type = "dir", mode = "0755" },
    },
  },
  {
    name = "fix creates the file, its owner and group by name",
    action = "fix",
    files = {
      ["/etc/passwd"] = "root:x:0:0::/root:/bin/sh\napp:x:1001:1001::/home/app:/bin/sh\n",
      ["/etc/group"] = "root:x:0:\nwheel:x:10:app\n",
    },
    rule = { path = "/etc/f", line = "a", create = true, owner = "app", group = "wheel", mode = 600 }, want = OK,
    want_files = { ["/etc/f"] = { content = "a\n", mode = "0600", uid = 1001, gid = 10 } },
  },
  {
    name = "an unknown owner",
    files = { ["/etc/passwd"] = "root:x:0:0::/root:/bin/sh\n", ["/etc/f"] = "a\n" },
    rule = { path = "/etc/f", line = "a", owner = "nobody" }, want = NOK,
    want_out = "the user nobody does not exist",
  },
  {
    name = "the mode and owner of an existing file",
    files = { ["/etc/f"] = { content = "a\n", mode = "0644", uid = 0, gid = 0 } },
    rule = { path = "/etc/f", line = "a", mode = "0600", owner = 0, group = 5 }, want = NOK,
    want_out = { "/etc/f: mode is 0644, target: 0600", "/etc/f: gid is 0, target: 5" },
  },
  {
    name = "fix sets the mode and group of an existing file on target",
    action = "fix",
    files = { ["/etc/f"] = { content = "a\n", mode = "0644", uid = 0, gid = 0 } },
    rule = { path = "/etc/f", line = "a", mode = "0600", group = 5 }, want = OK,
    want_files = { ["/etc/f"] = { content = "a\n", mode = "0600", uid = 0, gid = 5 } },
    want_out = "/etc/f: mode is 0644, target: 0600, fixed",
  },
  {
    name = "the mode and owner on target",
    files = { ["/etc/f"] = { content = "a\n", mode = "0600", uid = 3, gid = 5 } },
    rule = { path = "/etc/f", line = "a", mode = "600", owner = "3", group = 5 }, want = OK,
  },

  -- line breaks
  {
    name = "a last line without line break, on target, is left alone",
    action = "fix",
    files = { ["/etc/f"] = "a=1\nb=2" },
    rule = { path = "/etc/f", line = "b=2" }, want = OK,
    want_files = { ["/etc/f"] = "a=1\nb=2" },
  },
  {
    name = "fix adds a line after a last line without line break",
    action = "fix",
    files = { ["/etc/f"] = "a=1" },
    rule = { path = "/etc/f", line = "b=2" }, want = OK,
    want_files = { ["/etc/f"] = "a=1\nb=2\n" },
  },
  {
    name = "fix inserts after a last line without line break",
    action = "fix",
    files = { ["/etc/f"] = "x\na=1" },
    rule = { path = "/etc/f", line = "b=2", insertafter = "^a=" }, want = OK,
    want_files = { ["/etc/f"] = "x\na=1\nb=2\n" },
  },
  {
    name = "fix replaces a last line without line break",
    action = "fix",
    files = { ["/etc/f"] = "a=1" },
    rule = { path = "/etc/f", regexp = "^a=", line = "a=2" }, want = OK,
    want_files = { ["/etc/f"] = "a=2\n" },
  },
  {
    name = "a CRLF file: the lines compared without their line breaks",
    files = { ["/etc/f"] = "a=1\r\nb=2\r\n" },
    rule = { path = "/etc/f", regexp = "^b=2$", line = "b=2" }, want = OK,
  },
  {
    name = "fix of a CRLF file keeps its line breaks",
    action = "fix",
    files = { ["/etc/f"] = "a=1\r\nb=2\r\n" },
    rules = { { path = "/etc/f", regexp = "^a=", line = "a=9" }, { path = "/etc/f", line = "c=3", insertbefore = "^b=" } }, want = OK,
    want_files = { ["/etc/f"] = "a=9\r\nc=3\r\nb=2\r\n" },
  },
  {
    name = "fix adds a line to an empty file",
    action = "fix",
    files = { ["/etc/f"] = "" },
    rule = { path = "/etc/f", line = "a", insertafter = "^x", firstmatch = true }, want = OK,
    want_files = { ["/etc/f"] = "a\n" },
  },
  {
    name = "an empty line",
    action = "fix",
    files = { ["/etc/f"] = "a\n" },
    rule = { path = "/etc/f", line = "", insertbefore = "BOF" }, want = OK,
    want_files = { ["/etc/f"] = "\na\n" },
  },

  -- several rules, files
  {
    name = "several rules on a file, each on the file the previous one left",
    action = "fix",
    files = { ["/etc/f"] = SSHD },
    rules = {
      { path = "/etc/f", regexp = "^#?PermitRootLogin\\s", line = "PermitRootLogin no" },
      { path = "/etc/f", line = "PasswordAuthentication no", insertafter = "^PermitRootLogin" },
      { path = "/etc/f", regexp = "^Port\\s", state = "absent" },
    }, want = OK,
    want_files = { ["/etc/f"] = "# Authentication:\nPermitRootLogin no\nPasswordAuthentication no\nUsePAM yes\n" },
  },
  {
    name = "several rules on target after a fix",
    files = { ["/etc/f"] = "# Authentication:\nPermitRootLogin no\nPasswordAuthentication no\nUsePAM yes\n" },
    rules = {
      { path = "/etc/f", regexp = "^#?PermitRootLogin\\s", line = "PermitRootLogin no" },
      { path = "/etc/f", line = "PasswordAuthentication no", insertafter = "^PermitRootLogin" },
      { path = "/etc/f", regexp = "^Port\\s", state = "absent" },
    }, want = OK,
  },
  {
    name = "fix through a symbolic link changes the file it points to",
    action = "fix",
    files = { ["/etc/link"] = { type = "link", target = "real" }, ["/etc/real"] = "a\n" },
    rule = { path = "/etc/link", line = "b" }, want = OK,
    want_files = { ["/etc/link"] = { type = "link", target = "real" }, ["/etc/real"] = "a\nb\n" },
  },
  {
    name = "a directory",
    files = { ["/etc/d"] = { type = "dir" } },
    rule = { path = "/etc/d", line = "a" }, want = NOK,
    want_out = "/etc/d is a directory",
  },
  {
    name = "fix with backup copies the file once",
    action = "fix",
    env = { OSVC_SESSION_UUID = "s1", OSVC_PATH_VAR = "/var/lib/opensvc" },
    files = { ["/etc/f"] = { content = "a\n", mode = "0640" } },
    rules = { { path = "/etc/f", line = "b", backup = true }, { path = "/etc/f", line = "c", backup = true } }, want = OK,
    want_files = {
      ["/etc/f"] = { content = "a\nb\nc\n", mode = "0640" },
      ["/var/lib/opensvc/compliance_backup/s1/etc/f"] = { content = "a\n", mode = "0640" },
    },
  },
  {
    name = "fix with backup on target copies nothing",
    action = "fix",
    env = { OSVC_SESSION_UUID = "s1", OSVC_PATH_VAR = "/var/lib/opensvc" },
    files = { ["/etc/f"] = "a\n" },
    rule = { path = "/etc/f", line = "a", backup = true }, want = OK,
    want_files = { ["/var/lib/opensvc/compliance_backup/s1/etc/f"] = false },
  },
  {
    name = "the aliases dest, regex and value",
    action = "fix",
    files = { ["/etc/f"] = "a=1\n" },
    rule = { dest = "/etc/f", regex = "^a=", value = "a=2" }, want = OK,
    want_files = { ["/etc/f"] = "a=2\n" },
  },

  -- invalid rules
  { name = "no path", rule = { line = "a" }, want = NOK, want_out = "path is mandatory" },
  { name = "a relative path", rule = { path = "etc/f", line = "a" }, want = NOK, want_out = "path must be absolute" },
  { name = "a path and its alias", rule = { path = "/etc/f", dest = "/etc/g", line = "a" }, want = NOK, want_out = "path is given twice" },
  { name = "an unknown argument", rule = { path = "/etc/f", line = "a", lien = "b" }, want = NOK, want_out = "unknown argument lien" },
  {
    name = "an unsupported argument",
    rule = { path = "/etc/f", line = "a", validate = "/usr/sbin/sshd -t -f %s" }, want = NOK,
    want_out = "validate is not supported",
  },
  { name = "an invalid state", rule = { path = "/etc/f", line = "a", state = "enabled" }, want = NOK, want_out = "state must be present or absent" },
  { name = "no line with state present", rule = { path = "/etc/f", regexp = "a" }, want = NOK, want_out = "line is mandatory with state present" },
  {
    name = "nothing to remove with state absent",
    rule = { path = "/etc/f", state = "absent", insertafter = "x" }, want = NOK,
    want_out = "line, regexp or search_string is mandatory with state absent",
  },
  { name = "a line of two lines", rule = { path = "/etc/f", line = "a\nb" }, want = NOK, want_out = "line must be a single line" },
  {
    name = "regexp and search_string",
    rule = { path = "/etc/f", line = "a", regexp = "a", search_string = "a" }, want = NOK,
    want_out = "regexp and search_string are mutually exclusive",
  },
  {
    name = "insertafter and insertbefore",
    rule = { path = "/etc/f", line = "a", insertafter = "a", insertbefore = "b" }, want = NOK,
    want_out = "insertafter and insertbefore are mutually exclusive",
  },
  { name = "backrefs without regexp", rule = { path = "/etc/f", line = "a", backrefs = true }, want = NOK, want_out = "regexp is mandatory with backrefs" },
  {
    name = "backrefs and search_string",
    rule = { path = "/etc/f", line = "a", backrefs = true, search_string = "a" }, want = NOK,
    want_out = "backrefs and search_string are mutually exclusive",
  },
  { name = "an empty regexp", rule = { path = "/etc/f", regexp = "", state = "absent" }, want = NOK, want_out = "an empty regexp matches every line" },
  {
    name = "a regexp that does not compile",
    rule = { path = "/etc/f", line = "a", regexp = "a(" }, want = NOK,
    want_out = "regexp a(: error parsing regexp: missing closing )",
  },
  {
    name = "a lookahead is no RE2 syntax",
    rule = { path = "/etc/f", line = "a", regexp = "^a(?!b)" }, want = NOK,
    want_out = "invalid or unsupported Perl syntax",
  },
  {
    name = "an insertafter that does not compile",
    rule = { path = "/etc/f", line = "a", insertafter = "[a" }, want = NOK,
    want_out = "insertafter [a: error parsing regexp",
  },
  {
    name = "an insertbefore that does not compile",
    rule = { path = "/etc/f", line = "a", insertbefore = "*a" }, want = NOK,
    want_out = "insertbefore *a: error parsing regexp",
  },
  { name = "an invalid boolean", rule = { path = "/etc/f", line = "a", create = "maybe" }, want = NOK, want_out = "create must be a boolean" },
  { name = "an invalid mode", rule = { path = "/etc/f", line = "a", mode = "u+rw" }, want = NOK, want_out = "mode must be octal" },
  { name = "an invalid owner", rule = { path = "/etc/f", line = "a", owner = "a:b" }, want = NOK, want_out = "owner must be a name or an id" },
  {
    name = "one invalid rule and none runs",
    action = "fix",
    files = { ["/etc/f"] = "a\n" },
    rules = { { path = "/etc/f", line = "b" }, { path = "/etc/f", line = "c", regexp = "(" } }, want = NOK,
    want_files = { ["/etc/f"] = "a\n" },
  },
}

return obj
