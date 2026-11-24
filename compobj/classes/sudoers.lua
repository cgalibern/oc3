-- sudoers: a sudoers file, as the file class installs it, its content
-- verified by visudo first: a content visudo refuses is never installed.
local text = require("text")
local account = require("account")
local om = require("om")
local af = require("accounts_fix")

local obj = {
  class = "sudoers",
  prefix = "OSVC_COMP_SUDOERS_",
  description = [[
Same as files compliance object, but verifies the sudoers
declaration syntax using visudo in check mode.

The variable format is json-serialized:

{
  "path": "/some/path/to/file",
  "fmt": "root@corp.com		%%HOSTNAME%%@corp.com",
  "uid": 500,
  "gid": 500,
}

Wildcards:
%%ENV:VARNAME%%		Any environment variable value
%%HOSTNAME%%		Hostname
%%SHORT_HOSTNAME%%	Short hostname
]],
  example = { path = "/etc/sudoers.d/admins", fmt = "%admins ALL=(ALL) ALL", uid = 0, gid = 0, mode = 440 },
  form = {
    desc = "A sudoers file rule, fed to the 'sudoers' compliance object to install a sudoers file, its syntax verified by visudo, and set its ownership and permissions. The reference content can be specified or pointed through an URL.",
    inputs = {
      { id = "path", label = "Path", type = "string", mandatory = true,
        help = "File path to install the reference content to." },
      { id = "mode", label = "Permissions", type = "integer",
        help = "In octal form. Example: 440" },
      { id = "uid", label = "Owner", type = "string or integer",
        help = "Either a user ID or a user name" },
      { id = "gid", label = "Owner group", type = "string or integer",
        help = "Either a group ID or a group name" },
      { id = "ref", label = "Content URL pointer", type = "string",
        help = "Examples: http://server/path/to/reference_file https://server/path/to/reference_file safe://safe.uuid.<hex>.<ext>" },
      { id = "fmt", label = "Content", type = "text", css = "pre",
        help = "A reference content for the file. The text can embed substitution variables specified with %%ENV:VAR%%." },
    },
  },
}

function obj.validate(rule)
  if type(rule) ~= "table" then return "a rule is a dict" end
  if rule.path ~= nil and type(rule.path) ~= "string" then return "path must be a string" end
  if (rule.path or "") == "" then return "path should be in the dict: " .. tostring(json.encode(rule)) end
  for _, k in ipairs({ "fmt", "ref" }) do
    if rule[k] ~= nil and type(rule[k]) ~= "string" then return k .. " must be a string" end
  end
  if (rule.ref or "") == "" and rule.fmt == nil then
    return "ref or fmt should be in the dict: " .. tostring(json.encode(rule))
  end
  if rule.mode ~= nil and not af.is_int(rule.mode) then return "mode must be an integer" end
end

-- subst replaces the wildcards of a content, an %%ENV:VAR%% by the
-- variable OSVC_COMP_VAR unless VAR starts with OSVC_.
local function subst(s)
  s = s:gsub("%%%%HOSTNAME%%%%", function() return sys.hostname end)
  s = s:gsub("%%%%SHORT_HOSTNAME%%%%", function() return sys.short_hostname end)
  s = s:gsub("%%%%ENV:([A-Z_][A-Z0-9_]*)%%%%", function(name)
    if name:sub(1, 5) ~= "OSVC_" then name = "OSVC_COMP_" .. name end
    return sys.getenv(name) or ""
  end)
  return s
end

local function is_safe(rule)
  return (rule.ref or "") ~= "" and text.startswith(rule.ref, "safe")
end

-- raw returns the reference content of the rule, before substitution.
local function raw(rule)
  if (rule.ref or "") == "" then
    local s = rule.fmt
    if s:sub(-1) ~= "\n" then s = s .. "\n" end
    return s
  end
  if is_safe(rule) then return om.safe_get(rule.ref) end
  return http.get(rule.ref)
end

-- content returns the target content of the rule, cached for the run.
local cache = {}

local function content(rule)
  local key = (rule.ref or "") .. "\0" .. (rule.fmt or "")
  if cache[key] == nil then
    local b, err = raw(rule)
    if b == nil then return nil, err end
    cache[key] = { raw = b, target = subst(b) }
  end
  return cache[key].target, cache[key].raw
end

local function check_syntax(rule)
  local b, err = content(rule)
  if b == nil then
    log.err("%s", err)
    return NOK
  end
  -- the content goes to visudo on its stdin, never on a command line
  local r = cmd.read({ "visudo", "-s", "-c", "-" }, { stdin = b })
  if r.rc ~= 0 then
    log.err("%s", text.trim(r.stdout .. r.stderr))
    af.verr("wrong syntax for sudoers file %s", rule.path)
    return NOK
  end
  return OK
end

local function check_exists(rule)
  local st, err = fs.lstat(rule.path)
  if st == nil then
    if err ~= nil then
      af.verr("can't check if the file %s exist: %s", rule.path, err)
    else
      af.verr("the file %s does not exist", rule.path)
    end
    return NOK
  end
  return OK
end

-- diff returns the lines of a and b as a unified diff without context
-- limits, or a summary for large contents.
local function diff(path, a, b)
  local x, y = text.lines(a), text.lines(b)
  local out = { "--- " .. path, "+++ " .. path .. ".tgt" }
  if #x * #y > 250000 then
    out[#out + 1] = string.format("@@ %d lines differ from %d target lines @@", #x, #y)
    return table.concat(out, "\n")
  end
  local l = {}
  for i = #x + 1, 1, -1 do
    l[i] = {}
    for j = #y + 1, 1, -1 do
      if i > #x or j > #y then
        l[i][j] = 0
      elseif x[i] == y[j] then
        l[i][j] = l[i + 1][j + 1] + 1
      else
        l[i][j] = math.max(l[i + 1][j], l[i][j + 1])
      end
    end
  end
  local i, j = 1, 1
  while i <= #x or j <= #y do
    if i <= #x and j <= #y and x[i] == y[j] then
      out[#out + 1] = " " .. x[i]; i = i + 1; j = j + 1
    elseif i <= #x and (j > #y or l[i + 1][j] >= l[i][j + 1]) then
      out[#out + 1] = "-" .. x[i]; i = i + 1
    else
      out[#out + 1] = "+" .. y[j]; j = j + 1
    end
  end
  return table.concat(out, "\n")
end

local function check_content(rule)
  local target, b = content(rule)
  if target == nil then
    af.verr("file %s get target content: %s", rule.path, b)
    return NOK
  end
  local current, err = fs.read(rule.path)
  if current == nil then
    af.verr("file %s get current content: %s", rule.path, err)
    return NOK
  end
  if is_safe(rule) then
    -- the file of the safe as it is, as its md5 says
    if current ~= b then
      af.verr("file %s content md5 differs from its reference", rule.path)
      return NOK
    end
    af.vinfo("file %s md5 verified", rule.path)
    return OK
  end
  if current == target then
    af.vinfo("file %s content on target", rule.path)
    return OK
  end
  af.verr("%s", diff(rule.path, current, target))
  return NOK
end

-- id returns the uid or gid of an owner of the rule: a number, a number
-- written as a string, a name resolved, -1 for none.
local function id(v, kind)
  if type(v) == "number" then return math.floor(v) end
  if type(v) ~= "string" then return -1 end
  if v:match("^%d+$") then return tonumber(v) end
  local e, err
  if kind == "user" then e, err = account.user(v) else e, err = account.group(v) end
  if err ~= nil then return nil, err end
  if e == nil then return nil, string.format("the %s %s does not exist", kind, v) end
  if kind == "user" then return e.uid end
  return e.gid
end

local function owners(rule, logf)
  local uid, uerr = id(rule.uid, "user")
  local gid, gerr = id(rule.gid, "group")
  if uid == nil then logf("%s", uerr) end
  if gid == nil then logf("%s", gerr) end
  return uid, gid
end

local function check_ownership(rule)
  local uid, gid = owners(rule, af.verr)
  if uid == nil or gid == nil then return NOK end
  local st, err = fs.stat(rule.path)
  if st == nil then
    af.verr("file %s get current ownership: %s", rule.path, err or "no such file or directory")
    return NOK
  end
  local e = OK
  if uid >= 0 then
    if st.uid ~= uid then
      af.verr("file %s uid should be %d but is %d", rule.path, uid, st.uid)
      e = NOK
    else
      af.vinfo("file %s uid is %d", rule.path, uid)
    end
  end
  if gid >= 0 then
    if st.gid ~= gid then
      af.verr("file %s gid should be %d but is %d", rule.path, gid, st.gid)
      e = NOK
    else
      af.vinfo("file %s gid is %d", rule.path, gid)
    end
  end
  return e
end

local function want_dir(rule) return text.endswith(rule.path, "/") end

local function fmtmode(bits, dir)
  return (dir and "d" or "-") .. fs.octal(bits)
end

local function check_mode(rule)
  if rule.mode == nil then return NA end
  local target, err = fs.mode(rule.mode)
  if target == nil then
    af.verr("file %s parse target mode: %s", rule.path, err)
    return NOK
  end
  local st
  st, err = fs.stat(rule.path)
  if st == nil then
    af.verr("file %s get current mode: %s", rule.path, err or "no such file or directory")
    return NOK
  end
  local isdir = st.type == "dir"
  if st.mode == target and isdir == want_dir(rule) then
    af.vinfo("file %s mode is %s", rule.path, fmtmode(target, want_dir(rule)))
    return OK
  end
  af.verr("file %s mode should be %s but is be %s", rule.path, fmtmode(target, want_dir(rule)), fmtmode(st.mode, isdir))
  return NOK
end

local function merge(a, b)
  if a == NOK or b == NOK then return NOK end
  if a == OK or b == OK then return OK end
  return NA
end

local function check_rule(rule)
  if check_exists(rule) == NOK then return NOK end
  local e = OK
  e = merge(e, check_content(rule))
  e = merge(e, check_ownership(rule))
  e = merge(e, check_mode(rule))
  return e
end

function obj.check(rule)
  return merge(check_syntax(rule), check_rule(rule))
end

function obj.fixable(rule)
  return NA
end

local function dirname(p)
  return p:match("^(.*)/[^/]*$") or "."
end

-- backup copies the file to the backup dir of the session of the agent,
-- once a session.
local function backup(path)
  if not fs.exists(path) then return true end
  local session, var = sys.getenv("OSVC_SESSION_UUID") or "", sys.getenv("OSVC_PATH_VAR") or ""
  if session == "" or var == "" then return true end
  local b = var .. "/compliance_backup/" .. session .. "/" .. (path:gsub("^/+", ""))
  if fs.exists(b) then return true end
  local dir = dirname(b)
  if not fs.exists(dir) then
    local ok, err = pcall(fs.mkdir, dir, "0700")
    if not ok then return nil, string.format("create dir %s: %s", dir, err) end
  end
  local data, err = fs.read(path)
  local st = fs.stat(path)
  local ok = data ~= nil
  if ok then ok, err = pcall(fs.write, b, data, { mode = st and st.mode or 384 }) end
  if not ok then return nil, string.format("backup copy of %s => %s: %s", path, dir, err) end
  return true
end

local function fix_exists(rule)
  if want_dir(rule) then
    local ok = pcall(fs.mkdir, rule.path, "0755")
    if not ok then
      log.err("can't create the dir: %s", rule.path)
      return NOK
    end
    return OK
  end
  local dir = dirname(rule.path)
  if not fs.exists(dir) then
    local ok, err = pcall(fs.mkdir, dir, "0755")
    if not ok then
      log.err("%s", err)
      return NOK
    end
  end
  -- a file of root only, as the temporary file of the content installed
  local ok = pcall(fs.write, rule.path, "", { mode = "0600" })
  if not ok then
    log.err("can't create the file: %s", rule.path)
    return NOK
  end
  log.info("create the file %s", rule.path)
  return OK
end

local function fix_content(rule)
  local target, err = content(rule)
  if target == nil then
    log.err("file %s get target content: %s", rule.path, err)
    return NOK
  end
  local ok
  ok, err = backup(rule.path)
  if not ok then
    log.err("file %s backup: %s", rule.path, err)
    return NOK
  end
  ok, err = pcall(fs.write, rule.path, target)
  if not ok then
    log.err("file %s install temp: %s", rule.path, err)
    return NOK
  end
  log.info("file %s rewritten", rule.path)
  return OK
end

local function fix_ownership(rule)
  local uid, gid = owners(rule, log.err)
  if uid == nil or gid == nil then return NOK end
  local ok, err = pcall(fs.chown, rule.path, uid, gid)
  if not ok then
    log.err("file %s ownership set to %d:%d failed: %s", rule.path, uid, gid, err)
    return NOK
  end
  log.info("file %s ownership set to %d:%d", rule.path, uid, gid)
  return OK
end

local function fix_mode(rule)
  local target, err = fs.mode(rule.mode)
  if target == nil then
    log.err("file %s parse target mode: %s", rule.path, err)
    return NOK
  end
  local ok
  ok, err = pcall(fs.chmod, rule.path, target)
  if not ok then
    log.err("file %s mode set to %s failed: %s", rule.path, fs.octal(target), err)
    return NOK
  end
  log.info("file %s mode set to %s", rule.path, fs.octal(target))
  return OK
end

function obj.fix(rule)
  if check_syntax(rule) == NOK then
    -- a file visudo refuses would break sudo: it is not installed
    log.err("wrong syntax for sudoers file %s, can't fix it", rule.path)
    return NOK
  end
  if check_exists(rule) == NOK and fix_exists(rule) == NOK then return NOK end
  if check_content(rule) == NOK and fix_content(rule) == NOK then return NOK end
  if check_ownership(rule) == NOK and fix_ownership(rule) == NOK then return NOK end
  if check_mode(rule) == NOK and fix_mode(rule) == NOK then return NOK end
  return OK
end

local P = "/etc/sudoers.d/test"
local GOOD = "test ALL=NOPASSWD: ALL\n"
local VISUDO = "visudo -s -c -"
local OKV = { [VISUDO] = { stdout = "stdin: parsed OK\n" } }
local BADV = { [VISUDO] = { rc = 1, stderr = ">>> stdin: syntax error near line 1 <<<\n" } }

obj.tests = {
  {
    name = "a valid content on target", exec = OKV, files = { [P] = GOOD },
    rule = { path = P, fmt = "test ALL=NOPASSWD: ALL" }, want = OK,
    want_ran = VISUDO, want_out = "file /etc/sudoers.d/test content on target",
    want_stdin = { [VISUDO] = GOOD },
  },
  {
    name = "a content visudo refuses", exec = BADV, files = { [P] = "test ALL=NOPASALL\n" },
    rule = { path = P, fmt = "test ALL=NOPASALL" }, want = NOK,
    want_out = { "syntax error", "wrong syntax for sudoers file /etc/sudoers.d/test" },
  },
  {
    name = "a missing file", exec = OKV,
    rule = { path = P, fmt = "test ALL=NOPASSWD: ALL" }, want = NOK,
    want_out = "the file /etc/sudoers.d/test does not exist",
  },
  {
    name = "a content off target, as a diff", exec = OKV, files = { [P] = "# keep\nold ALL=ALL\n" },
    rule = { path = P, fmt = "# keep\ntest ALL=NOPASSWD: ALL\n" }, want = NOK,
    want_out = { "--- /etc/sudoers.d/test", " # keep\n-old ALL=ALL\n+test ALL=NOPASSWD: ALL" },
  },
  {
    name = "ownership and mode on target, owners by name", files = { [P] = { content = GOOD, mode = "0440" } },
    exec = {
      [VISUDO] = {},
      ["getent passwd root"] = { stdout = "root:x:0:0:root:/root:/bin/bash\n" },
      ["getent group root"] = { stdout = "root:x:0:\n" },
    },
    rule = { path = P, fmt = GOOD, uid = "root", gid = "root", mode = 440 }, want = OK,
  },
  {
    name = "a mode off target", exec = OKV, files = { [P] = GOOD },
    rule = { path = P, fmt = GOOD, uid = 0, gid = 0, mode = 440 }, want = NOK,
    want_out = "file /etc/sudoers.d/test mode should be -0440 but is be -0644",
  },
  {
    name = "an owner off target", exec = OKV, files = { [P] = { content = GOOD, uid = 5 } },
    rule = { path = P, fmt = GOOD, uid = 0 }, want = NOK,
    want_out = "file /etc/sudoers.d/test uid should be 0 but is 5",
  },
  {
    name = "an unknown owner", files = { [P] = GOOD },
    exec = { [VISUDO] = {}, ["getent passwd nobodyhere"] = { rc = 2 } },
    rule = { path = P, fmt = GOOD, uid = "nobodyhere" }, want = NOK,
    want_out = "the user nobodyhere does not exist",
  },
  {
    name = "a content of an url, the wildcards replaced", exec = OKV,
    files = { [P] = "Host_Alias H = node1\n" },
    urls = { ["https://repo.example.com/sudoers"] = "Host_Alias H = %%SHORT_HOSTNAME%%\n" },
    rule = { path = P, ref = "https://repo.example.com/sudoers" }, want = OK,
  },
  {
    name = "an url not found", exec = OKV, files = { [P] = GOOD },
    rule = { path = P, ref = "https://repo.example.com/missing" }, want = NOK,
    want_out = "404 Not Found",
  },
  {
    name = "a rule without path is refused", exec = OKV,
    rule = { fmt = GOOD }, want = NOK, want_out = "path should be in the dict",
  },
  {
    name = "a rule without content is refused", exec = OKV,
    rule = { path = P }, want = NOK, want_out = "ref or fmt should be in the dict",
  },
  {
    name = "a string mode is refused", exec = OKV,
    rule = { path = P, fmt = GOOD, mode = "0440" }, want = NOK, want_out = "mode must be an integer",
  },
  { name = "fixable", action = "fixable", exec = OKV, files = { [P] = GOOD }, rule = { path = P, fmt = GOOD }, want = NA },
  {
    name = "fix installs a missing file", action = "fix", exec = OKV, files = { ["/etc/sudoers.d"] = { type = "dir" } },
    rule = { path = P, fmt = "test ALL=NOPASSWD: ALL", mode = 440, uid = 0, gid = 0 }, want = OK,
    want_files = { [P] = { content = GOOD, mode = "0440", uid = 0, gid = 0 } },
    want_out = { "create the file /etc/sudoers.d/test", "file /etc/sudoers.d/test rewritten" },
  },
  {
    name = "fix refuses a content visudo refuses", action = "fix", exec = BADV,
    files = { ["/etc/sudoers.d"] = { type = "dir" } },
    rule = { path = P, fmt = "test ALL=NOPASALL" }, want = NOK,
    want_files = { [P] = false }, want_out = "wrong syntax for sudoers file /etc/sudoers.d/test, can't fix it",
  },
  {
    name = "fix rewrites the content, the owner and the mode, the old file backed up", action = "fix", exec = OKV,
    env = { OSVC_SESSION_UUID = "s1", OSVC_PATH_VAR = "/var/lib/opensvc" },
    files = { [P] = { content = "old ALL=ALL\n", mode = "0644", uid = 5, gid = 5 }, ["/var/lib/opensvc"] = { type = "dir" } },
    rule = { path = P, fmt = GOOD, mode = 440, uid = 0, gid = 0 }, want = OK,
    want_files = {
      [P] = { content = GOOD, mode = "0440", uid = 0, gid = 0 },
      ["/var/lib/opensvc/compliance_backup/s1/etc/sudoers.d/test"] = { content = "old ALL=ALL\n", mode = "0644" },
    },
    want_out = { "file /etc/sudoers.d/test ownership set to 0:0", "file /etc/sudoers.d/test mode set to 0440" },
  },
  {
    name = "fix on target changes nothing", action = "fix", exec = OKV,
    files = { [P] = { content = GOOD, mode = "0440" } },
    rule = { path = P, fmt = GOOD, mode = 440, uid = 0, gid = 0 }, want = OK,
    want_files = { [P] = { content = GOOD, mode = "0440" } },
  },
  {
    name = "historical form: a content, a mode, owners by name",
    action = "fix", exec = {
      [VISUDO] = { stdout = "stdin: parsed OK\n" },
      ["getent passwd root"] = { stdout = "root:x:0:0:root:/root:/bin/bash\n" },
      ["getent group root"] = { stdout = "root:x:0:\n" },
    },
    env = { OSVC_COMP_SUDOERS_1 = '{"path": "/etc/sudoers.d/test", "mode": 440, "uid": "root", "gid": "root", "fmt": "test ALL=NOPASSWD: ALL"}' },
    files = { [P] = { content = "old ALL=ALL\n", mode = "0644", uid = 5, gid = 5 } },
    want = OK, want_files = { [P] = { content = GOOD, mode = "0440", uid = 0, gid = 0 } },
  },
  {
    name = "historical form: a ref, numeric owners, on target",
    exec = OKV,
    env = { OSVC_COMP_SUDOERS_1 = '{"path": "/etc/sudoers.d/test", "mode": 440, "uid": 0, "gid": 0, "ref": "http://localhost:8080/s"}' },
    urls = { ["http://localhost:8080/s"] = GOOD },
    files = { [P] = { content = GOOD, mode = "0440", uid = 0, gid = 0 } },
    want = OK,
  },
  {
    name = "historical form: an owner id written as a string",
    exec = OKV,
    env = { OSVC_COMP_SUDOERS_1 = '{"path": "/etc/sudoers.d/test", "uid": "0", "gid": "5", "fmt": "test ALL=NOPASSWD: ALL"}' },
    files = { [P] = { content = GOOD, uid = 0, gid = 0 } },
    want = NOK, want_out = "file /etc/sudoers.d/test gid should be 5 but is 0", want_not_ran = "getent",
  },
}

return obj
