-- fileinc: a line of a file, matching a regular expression, present once,
-- or the strings matching a regular expression replaced.
local text = require("text")
local fileutil = require("fileutil")

-- regexp: the regular expressions of Go, as the rules hold them (the re
-- module of the engine).
local regexp = re

local MAXSZ = 8 * 1024 * 1024

local obj = {
  class = "fileinc",
  prefix = "OSVC_COMP_FILEINC_",
  description = [[
* Verify or Change file content.
* The collector provides the format with wildcards.
* The module replace the wildcards with contextual values.
* The fmt must match the check pattern ['check' statement]
* The fmt is used to substitute any string matching the replace pattern ['replace' statement]

Wildcards:
%%ENV:VARNAME%%		Any environment variable value
%%HOSTNAME%%		Hostname
%%SHORT_HOSTNAME%%	Short hostname
]],
  example = { path = "/tmp/foo", check = ".*some pattern.*",
              fmt = "full added content with %%HOSTNAME%%@corp.com: some pattern into the file" },
  form = {
    desc = "A fileinc rule, fed to the 'fileinc' compliance object to verify a line matching the 'check' regular expression is present in the specified file. Alternatively, the 'replace' statement can be used to substitute any matching expression by string provided by 'fmt' or 'ref' content.",
    inputs = {
      { id = "path", label = "Path", type = "string", mandatory = true,
        help = "File path to search the matching line into." },
      { id = "check", label = "Check regexp", type = "string", mandatory = false,
        help = "A regular expression. Matching the regular expression is sufficient to grant compliance. It is required to use either 'check' or 'replace'." },
      { id = "replace", label = "Replace regexp", type = "string", mandatory = false,
        help = "A regular expression. Any pattern matched by the regular expression will be replaced. It is required to use either 'check' or 'replace'." },
      { id = "fmt", label = "Format", type = "string",
        help = "The line installed if the check pattern is not found in the file." },
      { id = "strict_fmt", label = "Strict Format", type = "boolean", default = true,
        help = "Consider a line matching the check regexp invalid if the line is not strictly the same as fmt." },
      { id = "ref", label = "URL to format", type = "string",
        help = "An URL pointing to a file containing the line installed if the check pattern is not found in the file." },
    },
  },
}

-- rule returns the rule its keys normalized, the strings defaulted to "".
local function normalize(rule)
  local r = fileutil.norm(rule)
  r.path = text.trim(r.path or "")
  r.check = r.check or ""
  r.replace = r.replace or ""
  r.fmt = r.fmt or ""
  r.ref = r.ref or ""
  r.strict_fmt = r.strict_fmt == true
  return r
end

function obj.validate(rule)
  if type(rule) ~= "table" then return "a rule is a dict" end
  local r = fileutil.norm(rule)
  for _, k in ipairs({ "path", "check", "replace", "fmt", "ref" }) do
    if r[k] ~= nil and type(r[k]) ~= "string" then return k .. " must be a string" end
  end
  if r.strict_fmt ~= nil and type(r.strict_fmt) ~= "boolean" then return "strict_fmt must be a boolean" end
  r = normalize(rule)
  if r.path == "" then return "path should be in the dict: " .. json.encode(rule) end
  if r.check == "" and r.replace == "" then return "check or replace should be in the dict: " .. json.encode(rule) end
  if r.check ~= "" and r.replace ~= "" then return "check and replace can't be both in the dict: " .. json.encode(rule) end
  if r.fmt ~= "" and r.ref ~= "" then return "fmt and ref can't be both in the same dict: " .. json.encode(rule) end
end

-- lines returns the lines of the file, as a scanner of lines reads them:
-- a carriage return ending a line dropped; nil after logging why not.
local function lines(rule, quiet)
  local st, err = fs.stat(rule.path)
  if err ~= nil then
    log.err("%s", err)
    return nil
  end
  if st == nil then
    if not quiet then log.err("the file %s does not exist", rule.path) end
    return nil
  end
  if st.size > MAXSZ then
    if not quiet then log.err("file %s is too large [%.2f Mb] to fit", rule.path, math.floor(st.size / (1024 * 1024))) end
    return nil
  end
  local content
  content, err = fs.read(rule.path)
  if content == nil then
    log.err("%s", err)
    return nil
  end
  local l = text.lines(content)
  for i, line in ipairs(l) do l[i] = line:gsub("\r$", "") end
  return l
end

-- line returns the line to install: the fmt, or the content of the ref
-- without its last line break.
local function line(rule)
  if rule.fmt ~= "" then return rule.fmt end
  if rule.ref == "" then return nil, "no fmt nor ref" end
  local b, err = fileutil.fetch(rule.ref)
  if b == nil then return nil, err end
  return (b:gsub("\r?\n$", ""))
end

-- prepare returns the regexp and the line of the rule, or nil after
-- logging why not.
local function prepare(rule, pattern)
  local add, err = line(rule)
  if add == nil then
    log.err("%s", err)
    return nil
  end
  local re
  re, err = regexp.compile(pattern)
  if re == nil then
    log.err("the regex in rule does not compile: %s", err)
    return nil
  end
  return re, add
end

local function check_check(rule, l)
  local re, add = prepare(rule, rule.check)
  if re == nil then return NOK end
  if not re:match(add) then
    fileutil.verr("rule error: '%s' does not match target content", rule.check)
    return NOK
  end
  local found, ok, ret = false, false, OK
  for _, s in ipairs(l) do
    if re:match(s) then
      if #add > 0 then
        if rule.strict_fmt and s ~= add then
          fileutil.verr("pattern '%s' found in %s but not strictly equal to target", rule.check, rule.path)
        else
          fileutil.vinfo("line '%s' found in '%s'", s, rule.path)
          ok = true
        end
      end
      if found then
        log.err("duplicate match of pattern '%s' in '%s'", rule.check, rule.path)
        ret = NOK
      end
      found = true
    end
  end
  if #add == 0 then
    if found then
      fileutil.verr("pattern '%s' found in %s", rule.check, rule.path)
    else
      fileutil.vinfo("pattern '%s' not found in %s", rule.check, rule.path)
      ret = NOK
    end
  elseif not ok then
    fileutil.verr("line '%s' not found in '%s'", add, rule.path)
    ret = NOK
  elseif not found then
    fileutil.verr("pattern '%s' not found in %s", rule.check, rule.path)
    ret = NOK
  end
  return ret
end

local function check_replace(rule, l)
  local re, add = prepare(rule, rule.replace)
  if re == nil then return NOK end
  local ret = OK
  for _, s in ipairs(l) do
    for _, m in ipairs(re:find_all(s)) do
      if s == add then
        fileutil.vinfo("%s : string '%s' found on target in line '%s'", rule.path, m, s)
      else
        fileutil.verr("%s : string '%s' should be replaced by '%s' in line '%s'", rule.path, m, add, s)
        ret = NOK
      end
    end
  end
  return ret
end

local function check(rule)
  local l = lines(rule)
  if l == nil then return NOK end
  if rule.check == "" then return check_replace(rule, l) end
  return check_check(rule, l)
end

function obj.check(rule)
  return check(normalize(rule))
end

function obj.fixable(rule)
  return NA
end

-- fix_check keeps the first line matching, rewritten to the fmt when
-- strict, removes the others, adds the fmt when none: the mode and owner
-- of the file kept.
local function fix_check(rule, l)
  local re, add = prepare(rule, rule.check)
  if re == nil then return NOK end
  if not re:match(add) then
    log.err("rule error: '%s' does not match target content", rule.check)
    return NOK
  end
  local out, match = {}, 0
  for i, s in ipairs(l) do
    if re:match(s) then
      match = match + 1
      if match == 1 then
        if rule.strict_fmt and s ~= add then
          log.info("rewrite %s:%d:'%s', new content: '%s'", rule.path, i, s, add)
          out[#out + 1] = add
        else
          out[#out + 1] = s
        end
      else
        log.info("remove duplicate line %s:%d:'%s'", rule.path, i, s)
      end
    else
      out[#out + 1] = s
    end
  end
  if match == 0 and #add > 0 then
    log.info("add line '%s' to %s", add, rule.path)
    out[#out + 1] = add
  end
  fs.write(rule.path, text.join(out))
  log.info("adding %s in file %s", add, rule.path)
  return OK
end

local function fix_replace(rule, l)
  local re, add = prepare(rule, rule.replace)
  if re == nil then return NOK end
  local out = {}
  for i, s in ipairs(l) do out[i] = re:replace_all(s, add) end
  fs.write(rule.path, text.join(out))
  log.info("replace the pattern %s with %s in file %s", rule.replace, add, rule.path)
  return OK
end

function obj.fix(rule)
  rule = normalize(rule)
  if check(rule) ~= NOK then return OK end
  local l = lines(rule, true)
  if l == nil then return NOK end
  if rule.check == "" then return fix_replace(rule, l) end
  return fix_check(rule, l)
end

local GOLDEN = "foo\nyoyyo\noui ok\nmany\nllala many\n"

obj.tests = {
  {
    name = "a path that does not exist",
    rule = { path = "/tmp/lalaalalal", check = "0", fmt = "0" }, want = NOK,
    want_out = "the file /tmp/lalaalalal does not exist",
  },
  {
    name = "check and fmt on target",
    files = { ["/tmp/golden"] = GOLDEN },
    rule = { path = "/tmp/golden", check = "fo+", fmt = "i am the fooooo", strict_fmt = false }, want = OK,
    want_out = "line 'foo' found in '/tmp/golden'",
  },
  {
    name = "a pattern matching many lines",
    files = { ["/tmp/golden"] = GOLDEN },
    rule = { path = "/tmp/golden", check = ".o+", fmt = "i am the fooooo" }, want = NOK,
    want_out = "duplicate match of pattern '.o+' in '/tmp/golden'",
  },
  {
    name = "a fmt not matching the check",
    files = { ["/tmp/golden"] = GOLDEN },
    rule = { path = "/tmp/golden", check = ".o+", fmt = "i am the f" }, want = NOK,
    want_out = "rule error: '.o+' does not match target content",
  },
  {
    name = "a pattern not in the file",
    files = { ["/tmp/golden"] = GOLDEN },
    rule = { path = "/tmp/golden", check = "iamnotinfile", fmt = "i am the iamnotinfile" }, want = NOK,
    want_out = "line 'i am the iamnotinfile' not found in '/tmp/golden'",
  },
  {
    name = "strict fmt on target",
    files = { ["/tmp/golden"] = GOLDEN },
    rule = { path = "/tmp/golden", check = "fo+", fmt = "foo", strict_fmt = true }, want = OK,
  },
  {
    name = "strict fmt not respected",
    files = { ["/tmp/golden"] = GOLDEN },
    rule = { path = "/tmp/golden", check = "fo+", fmt = "fo", strict_fmt = true }, want = NOK,
    want_out = "pattern 'fo+' found in /tmp/golden but not strictly equal to target",
  },
  {
    name = "the line of a ref",
    files = { ["/tmp/golden"] = GOLDEN },
    urls = { ["http://localhost:8080/"] = "fooo\n" },
    rule = { path = "/tmp/golden", check = "fo+", ref = "http://localhost:8080/" }, want = OK,
  },
  {
    name = "the line of a ref, strict",
    files = { ["/tmp/golden"] = GOLDEN },
    urls = { ["http://localhost:8080/"] = "fooo\n" },
    rule = { path = "/tmp/golden", check = "fo+", ref = "http://localhost:8080/", strict_fmt = true }, want = NOK,
  },
  {
    name = "replace on target",
    files = { ["/tmp/golden"] = GOLDEN },
    rule = { path = "/tmp/golden", replace = "fo+", fmt = "foo" }, want = OK,
  },
  {
    name = "replace off target",
    files = { ["/tmp/golden"] = GOLDEN },
    rule = { path = "/tmp/golden", replace = "fo+", fmt = "fooo" }, want = NOK,
    want_out = "/tmp/golden : string 'foo' should be replaced by 'fooo' in line 'foo'",
  },
  {
    name = "replace with no match",
    files = { ["/tmp/golden"] = GOLDEN },
    rule = { path = "/tmp/golden", replace = "foazaz+", fmt = "foo" }, want = OK,
  },
  {
    name = "fix adds the missing line, the mode and owner kept",
    action = "fix",
    files = { ["/tmp/golden"] = { content = GOLDEN, mode = "0600", uid = 5, gid = 6 } },
    rule = { path = "/tmp/golden", check = "^je suis", fmt = "je suis là" }, want = OK,
    want_files = { ["/tmp/golden"] = { content = GOLDEN .. "je suis là\n", mode = "0600", uid = 5, gid = 6 } },
    want_out = "add line 'je suis là' to /tmp/golden",
  },
  {
    name = "fix removes the duplicate lines",
    action = "fix",
    files = { ["/tmp/golden"] = GOLDEN },
    rule = { path = "/tmp/golden", check = "many", fmt = "je suis many" }, want = OK,
    want_files = { ["/tmp/golden"] = "foo\nyoyyo\noui ok\nmany\n" },
    want_out = "remove duplicate line /tmp/golden:5:'llala many'",
  },
  {
    name = "fix rewrites the line, strict",
    action = "fix",
    files = { ["/tmp/golden"] = GOLDEN },
    rule = { path = "/tmp/golden", check = "fo", fmt = "fo", strict_fmt = true }, want = OK,
    want_files = { ["/tmp/golden"] = "fo\nyoyyo\noui ok\nmany\nllala many\n" },
  },
  {
    name = "fix on target changes nothing",
    action = "fix",
    files = { ["/tmp/golden"] = { content = "foo", mode = "0600" } },
    rule = { path = "/tmp/golden", check = "fo", fmt = "foo" }, want = OK,
    want_files = { ["/tmp/golden"] = { content = "foo", mode = "0600" } },
  },
  {
    name = "fix replaces a pattern",
    action = "fix",
    files = { ["/tmp/golden"] = GOLDEN },
    rule = { path = "/tmp/golden", replace = "fo", fmt = "replacement" }, want = OK,
    want_files = { ["/tmp/golden"] = "replacemento\nyoyyo\noui ok\nmany\nllala many\n" },
  },
  {
    name = "fix replaces many matches of a line",
    action = "fix",
    files = { ["/tmp/golden"] = GOLDEN },
    rule = { path = "/tmp/golden", replace = "o", fmt = "replacement" }, want = OK,
    want_files = { ["/tmp/golden"] = "freplacementreplacement\nyreplacementyyreplacement\nreplacementui replacementk\nmany\nllala many\n" },
  },
  {
    name = "fix replaces with the groups of the match",
    action = "fix",
    files = { ["/etc/ssh/sshd_config"] = "# PermitRootLogin yes\r\nPermitRootLogin\tyes\nPort 22\n" },
    rule = { path = "/etc/ssh/sshd_config", replace = "^(?P<key>PermitRootLogin)\\s+(?i:YES)$", fmt = "${key} no$$" }, want = OK,
    want_files = { ["/etc/ssh/sshd_config"] = "# PermitRootLogin yes\nPermitRootLogin no$\nPort 22\n" },
  },
  {
    name = "classes, anchors and repetitions",
    files = { ["/etc/ssh/sshd_config"] = "#Port 2222\nPort 22\nX11Forwarding no\n" },
    rules = {
      { path = "/etc/ssh/sshd_config", check = "^\\s*Port\\s+\\d{2,5}$", fmt = "Port 22", strict_fmt = true },
      { path = "/etc/ssh/sshd_config", check = "^[[:upper:]]\\w+[^a-z ]?Forwarding\\b", fmt = "X11Forwarding no" },
      { path = "/etc/ssh/sshd_config", check = "(?i)^x11forwarding (no|yes)$", fmt = "X11Forwarding no" },
    },
    want = OK,
  },
  {
    name = "a regexp that does not compile",
    files = { ["/tmp/golden"] = GOLDEN },
    rule = { path = "/tmp/golden", check = "fo(", fmt = "foo" }, want = NOK,
    want_out = "the regex in rule does not compile: error parsing regexp: missing closing )",
  },
  {
    name = "fix of a missing file",
    action = "fix",
    rule = { path = "/tmp/lalaalalal", check = "0", fmt = "0" }, want = NOK,
    want_files = { ["/tmp/lalaalalal"] = false },
  },
  {
    name = "no check nor replace is refused",
    rule = { path = "/tmp/foo", fmt = "lala", ref = "thisisaref" }, want = NOK,
    want_out = "check or replace should be in the dict",
  },
  {
    name = "no path is refused",
    rule = { path = "  ", check = "regex", fmt = "lala" }, want = NOK,
    want_out = "path should be in the dict",
  },
  {
    name = "check and replace are refused",
    rule = { path = "/tmp/foo", check = "lala", replace = "regex", fmt = "lala" }, want = NOK,
    want_out = "check and replace can't be both in the dict",
  },
  {
    name = "fmt and ref are refused",
    rule = { path = "/tmp/foo", replace = "regex", fmt = "lala", ref = "thisisaref" }, want = NOK,
    want_out = "fmt and ref can't be both in the same dict",
  },
  {
    name = "a check changes nothing",
    files = { ["/tmp/golden"] = GOLDEN },
    rule = { path = "/tmp/golden", check = "many", fmt = "je suis many" }, want = NOK,
    want_files = { ["/tmp/golden"] = GOLDEN },
  },
  {
    name = "historical form: a check and a fmt, strict",
    env = { OSVC_COMP_FILEINC_1 = '{"path": "/tmp/golden", "check": "^yo", "fmt": "yoyo", "strict_fmt": true}' },
    files = { ["/tmp/golden"] = GOLDEN },
    want = NOK, want_out = "pattern '^yo' found in /tmp/golden but not strictly equal to target",
  },
  {
    name = "historical form: a check and a fmt, not strict",
    env = { OSVC_COMP_FILEINC_1 = '{"path": "/tmp/golden", "check": "^yo", "fmt": "yoyo", "strict_fmt": false}' },
    files = { ["/tmp/golden"] = GOLDEN },
    want = OK,
  },
  {
    name = "historical form: fix of a check and a fmt, strict",
    action = "fix",
    env = { OSVC_COMP_FILEINC_1 = '{"path": "/tmp/golden", "check": "^yo", "fmt": "yoyo", "strict_fmt": true}' },
    files = { ["/tmp/golden"] = GOLDEN },
    want = OK, want_files = { ["/tmp/golden"] = "foo\nyoyo\noui ok\nmany\nllala many\n" },
  },
  {
    name = "historical form: a check and a ref",
    env = { OSVC_COMP_FILEINC_1 = '{"path": "/tmp/golden", "check": "^oui", "ref": "http://localhost:8080/l", "strict_fmt": true}' },
    urls = { ["http://localhost:8080/l"] = "oui ok\n" },
    files = { ["/tmp/golden"] = GOLDEN },
    want = OK,
  },
  {
    name = "historical form: a replace and a fmt",
    action = "fix",
    env = { OSVC_COMP_FILEINC_1 = '{"path": "/tmp/golden", "replace": "many$", "fmt": "few", "strict_fmt": true}' },
    files = { ["/tmp/golden"] = GOLDEN },
    want = OK, want_files = { ["/tmp/golden"] = "foo\nyoyyo\noui ok\nfew\nllala few\n" },
  },
}

return obj
