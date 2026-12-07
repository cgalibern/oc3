-- file: the content, ownership and mode of a file or a directory.
local text = require("text")
local fileutil = require("fileutil")

local obj = {
  class = "file",
  prefix = "OSVC_COMP_FILE_",
  description = [[
* Verify and install file content.
* Verify and set file or directory ownership and permission
* Directory mode is triggered if the path ends with /
* Only for the fmt field : if the newline character is not present at the end of the text, one is automatically added

Special wildcards::

  %%ENV:VARNAME%%   Any environment variable value
  %%HOSTNAME%%      Hostname
  %%SHORT_HOSTNAME%%    Short hostname
]],
  example = { path = "/some/path/to/file", fmt = "root@corp.com     %%HOSTNAME%%@corp.com", uid = 500, gid = 500 },
  form = {
    desc = "A file rule, fed to the 'files' compliance object to create a directory or a file and set its ownership and permissions. For files, a reference content can be specified or pointed through an URL.",
    inputs = {
      { id = "path", label = "Path", type = "string", mandatory = true,
        help = "File path to install the reference content to. A path ending with '/' is treated as a directory and as such, its content need not be specified." },
      { id = "mode", label = "Permissions", type = "integer",
        help = "In octal form. Example: 644" },
      { id = "uid", label = "Owner", type = "string or integer",
        help = "Either a user ID or a user name" },
      { id = "gid", label = "Owner group", type = "string or integer",
        help = "Either a group ID or a group name" },
      { id = "ref", label = "Content URL pointer", type = "string",
        help = "Examples: http://server/path/to/reference_file https://server/path/to/reference_file safe://<id>" },
      { id = "fmt", label = "Content", type = "text",
        help = "A reference content for the file. The text can embed substitution variables specified with %%ENV:VAR%%." },
    },
  },
}

function obj.validate(rule)
  if type(rule) ~= "table" then return "a rule is a dict" end
  local r = fileutil.norm(rule)
  if type(r.path) ~= "string" or r.path == "" then
    return "path should be in the dict: " .. json.encode(rule)
  end
  if r.ref ~= nil and type(r.ref) ~= "string" then return "ref must be a string" end
  if r.fmt ~= nil and type(r.fmt) ~= "string" then return "fmt must be a string" end
  -- a directory, a path ending with a /, has no content
  if (r.ref == nil or r.ref == "") and r.fmt == nil and not fileutil.isdirpath(r.path) then
    return "ref or fmt should be in the dict: " .. json.encode(rule)
  end
  return fileutil.valid_mode(r.mode)
end

-- content returns the target content of the file: the fmt, ended with a
-- line break, or the content of the ref, its wildcards replaced.
local function content(rule)
  if rule.ref == nil or rule.ref == "" then
    local s = rule.fmt
    if s:sub(-1) ~= "\n" then s = s .. "\n" end
    return fileutil.subst(s)
  end
  local b, err = fileutil.fetch(rule.ref)
  if b == nil then return nil, err end
  return fileutil.subst(b)
end

-- diff returns the lines changed between a and b, as a unified diff of
-- one hunk: the common head and tail left out.
local function diff(path, a, b)
  local la, lb = text.lines(a), text.lines(b)
  local head = 0
  while head < #la and head < #lb and la[head + 1] == lb[head + 1] do head = head + 1 end
  local tail = 0
  while tail < #la - head and tail < #lb - head and la[#la - tail] == lb[#lb - tail] do tail = tail + 1 end
  local x, y = {}, {}
  for i = head + 1, #la - tail do x[#x + 1] = la[i] end
  for i = head + 1, #lb - tail do y[#y + 1] = lb[i] end
  local out = { "--- " .. path, "+++ " .. path .. ".tgt",
                string.format("@@ -%d,%d +%d,%d @@", head + 1, #x, head + 1, #y) }
  if #x * #y > 250000 then
    for _, l in ipairs(x) do out[#out + 1] = "-" .. l end
    for _, l in ipairs(y) do out[#out + 1] = "+" .. l end
    return table.concat(out, "\n")
  end
  -- the longest common subsequence of the lines left
  local L = {}
  for i = #x + 1, 1, -1 do
    L[i] = {}
    for j = #y + 1, 1, -1 do
      if i > #x or j > #y then
        L[i][j] = 0
      elseif x[i] == y[j] then
        L[i][j] = L[i + 1][j + 1] + 1
      else
        L[i][j] = math.max(L[i + 1][j], L[i][j + 1])
      end
    end
  end
  local i, j = 1, 1
  while i <= #x or j <= #y do
    if i <= #x and j <= #y and x[i] == y[j] then
      out[#out + 1] = " " .. x[i]; i = i + 1; j = j + 1
    elseif j <= #y and (i > #x or L[i][j + 1] >= L[i + 1][j]) then
      out[#out + 1] = "+" .. y[j]; j = j + 1
    else
      out[#out + 1] = "-" .. x[i]; i = i + 1
    end
  end
  return table.concat(out, "\n")
end

local function has_content(rule)
  return (rule.ref ~= nil and rule.ref ~= "") or rule.fmt ~= nil
end

local function check_content(rule)
  if not has_content(rule) then return NA end
  local target, err = content(rule)
  if target == nil then
    fileutil.verr("file %s get target content: %s", rule.path, err)
    return NOK
  end
  local current
  current, err = fs.read(rule.path)
  if current == nil then
    fileutil.verr("file %s get current content: %s", rule.path, err)
    return NOK
  end
  if current == target then
    fileutil.vinfo("file %s content on target", rule.path)
    return OK
  end
  if fileutil.is_safe(rule.ref) then
    fileutil.verr("file %s content differs from its reference", rule.path)
  else
    fileutil.verr("%s", diff(rule.path, current, target))
  end
  return NOK
end

-- backup copies the file, once a session of the agent, to
-- $OSVC_PATH_VAR/compliance_backup/$OSVC_SESSION_UUID/<path>.
local function backup(path)
  local session, var = sys.getenv("OSVC_SESSION_UUID"), sys.getenv("OSVC_PATH_VAR")
  if session == nil or session == "" or var == nil or var == "" then return true end
  local st = fs.stat(path)
  if st == nil or st.type ~= "file" then return true end
  local dest = var .. "/compliance_backup/" .. session .. "/" .. path:gsub("^/+", "")
  if fs.exists(dest) then return true end
  local b, err = fs.read(path)
  if b == nil then return nil, err end
  local dir = dest:match("^(.*)/[^/]*$")
  local ok, e = pcall(fs.mkdir, dir, "0700")
  if not ok then return nil, string.format("create dir %s: %s", dir, tostring(e)) end
  ok, e = pcall(fs.write, dest, b, { mode = st.mode, uid = st.uid, gid = st.gid })
  if not ok then return nil, string.format("backup copy of %s => %s: %s", path, dir, tostring(e)) end
  return true
end

local function fix_content(rule)
  local target, err = content(rule)
  if target == nil then
    log.err("file %s get target content: %s", rule.path, err)
    return NOK
  end
  local st = fs.stat(rule.path)
  if st ~= nil and st.type == "dir" then
    log.err("file %s install temp: is a directory", rule.path)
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
    log.err("file %s install temp: %s", rule.path, tostring(err))
    return NOK
  end
  log.info("file %s rewritten", rule.path)
  return OK
end

function obj.check(rule)
  rule = fileutil.norm(rule)
  if fileutil.check_exists(rule.path) == NOK then return NOK end
  local ret = OK
  ret = fileutil.merge(ret, check_content(rule))
  ret = fileutil.merge(ret, fileutil.check_ownership(rule))
  ret = fileutil.merge(ret, fileutil.check_mode(rule))
  return ret
end

function obj.fixable(rule)
  return NA
end

function obj.fix(rule)
  rule = fileutil.norm(rule)
  if fileutil.check_exists(rule.path) == NOK and fileutil.fix_exists(rule.path) == NOK then
    return NOK
  end
  if check_content(rule) == NOK and fix_content(rule) == NOK then return NOK end
  if fileutil.check_ownership(rule) == NOK and fileutil.fix_ownership(rule) == NOK then return NOK end
  if fileutil.check_mode(rule) == NOK and fileutil.fix_mode(rule) == NOK then return NOK end
  return OK
end

local OMJSON = '[{"keyword":"collector.server","value":"https://coll.example.com"},{"keyword":"node.uuid","value":"u-1"}]'
local OMEXEC = {
  ["om node config get --format json"] = { stdout = OMJSON },
  ["om node config get --format json --eval"] = { stdout = OMJSON },
}

obj.tests = {
  {
    name = "an empty file",
    files = { ["/tmp/f"] = "" },
    rule = { path = "/tmp/f", fmt = "content\n" }, want = NOK,
    want_out = { "--- /tmp/f", "+content" },
  },
  {
    name = "fix an empty file",
    action = "fix",
    files = { ["/tmp/f"] = { content = "", mode = "0600" } },
    rule = { path = "/tmp/f", fmt = "content\n" }, want = OK,
    want_files = { ["/tmp/f"] = { content = "content\n", mode = "0600" } },
    want_out = "file /tmp/f rewritten",
  },
  {
    name = "the content on target",
    files = { ["/tmp/f"] = "content\n" },
    rule = { path = "/tmp/f", fmt = "content\n" }, want = OK,
  },
  {
    name = "a fmt with no last line break",
    files = { ["/tmp/f"] = "content\n" },
    rule = { path = "/tmp/f", fmt = "content" }, want = OK,
  },
  {
    name = "the wildcards of the fmt",
    action = "fix",
    env = { OSVC_COMP_DOMAIN = "corp.com" },
    files = { ["/tmp/f"] = "x\n" },
    rule = { path = "/tmp/f", fmt = "root@%%SHORT_HOSTNAME%%.%%ENV:DOMAIN%% %%HOSTNAME%%" }, want = OK,
    want_files = { ["/tmp/f"] = "root@node1.corp.com node1.example.com\n" },
  },
  {
    name = "the content of a ref",
    files = { ["/tmp/f"] = "a response\n" },
    urls = { ["http://localhost:8080/"] = "a response\n" },
    rule = { path = "/tmp/f", ref = "http://localhost:8080/" }, want = OK,
  },
  {
    name = "a ref not found",
    action = "fix",
    files = { ["/tmp/f"] = "old\n" },
    rule = { path = "/tmp/f", ref = "http://localhost:8080/x" }, want = NOK,
    want_files = { ["/tmp/f"] = "old\n" }, want_out = "get target content",
  },
  {
    name = "a safe ref on target",
    exec = OMEXEC,
    files = { ["/etc/f.conf"] = "safe content\n" },
    urls = { ["https://coll.example.com/api/safe/12/download"] = "safe content\n" },
    rule = { path = "/etc/f.conf", ref = "safe://12" }, want = OK,
  },
  {
    name = "a safe ref differs",
    exec = OMEXEC,
    files = { ["/etc/f.conf"] = "content" },
    urls = { ["https://coll.example.com/api/safe/12/download"] = "safe content\n" },
    rule = { path = "/etc/f.conf", ref = "safe://12" }, want = NOK,
    want_out = "content differs from its reference",
  },
  {
    name = "fix a safe ref, the file backed up once",
    action = "fix",
    exec = OMEXEC,
    env = { OSVC_SESSION_UUID = "s1", OSVC_PATH_VAR = "/var/lib/opensvc" },
    files = { ["/etc/f.conf"] = { content = "old\n", mode = "0640", uid = 0, gid = 5 } },
    urls = { ["https://coll.example.com/api/safe/12/download"] = "safe content\n" },
    rule = { path = "/etc/f.conf", ref = "safe://12" }, want = OK,
    want_files = {
      ["/etc/f.conf"] = { content = "safe content\n", mode = "0640", gid = 5 },
      ["/var/lib/opensvc/compliance_backup/s1/etc/f.conf"] = { content = "old\n", mode = "0640" },
    },
  },
  {
    name = "an invalid safe ref",
    files = { ["/etc/f.conf"] = "x\n" },
    rule = { path = "/etc/f.conf", ref = "safe://../../users" }, want = NOK,
    want_out = "invalid safe uri",
  },
  {
    name = "a bad mode",
    files = { ["/tmp/f"] = { content = "content\n", mode = "1666" } },
    rule = { path = "/tmp/f", fmt = "content\n", mode = 666 }, want = NOK,
    want_out = "file /tmp/f mode should be 0666 but is 1666",
  },
  {
    name = "fix a bad mode",
    action = "fix",
    files = { ["/tmp/f"] = { content = "content\n", mode = "1666" } },
    rule = { path = "/tmp/f", fmt = "content\n", mode = 666 }, want = OK,
    want_files = { ["/tmp/f"] = { content = "content\n", mode = "0666" } },
  },
  {
    name = "the mode on target",
    files = { ["/tmp/f"] = { content = "content\n", mode = "0666" } },
    rule = { path = "/tmp/f", fmt = "content\n", mode = 666 }, want = OK,
  },
  {
    name = "no field",
    rule = {}, want = NOK, want_out = "path should be in the dict",
  },
  {
    name = "no ref nor fmt",
    rule = { path = "/tmp/f" }, want = NOK, want_out = "ref or fmt should be in the dict",
  },
  {
    name = "a mode not an integer",
    rule = { path = "/tmp/f", fmt = "x", mode = "644" }, want = NOK, want_out = "mode must be an integer",
  },
  {
    name = "a wrong owner by name",
    files = { ["/tmp/f"] = { content = "x\n", uid = 1500, gid = 1500 } },
    exec = { ["getent passwd bob"] = { stdout = "bob:x:1600:1600::/home/bob:/bin/sh\n" } },
    rule = { path = "/tmp/f", fmt = "x", uid = "bob", gid = 1500 }, want = NOK,
    want_out = { "file /tmp/f uid should be 1600 but is 1500", "file /tmp/f gid is 1500" },
  },
  {
    name = "fix the owner and group",
    action = "fix",
    files = { ["/tmp/f"] = { content = "x\n", uid = 1500, gid = 1500 } },
    exec = { ["getent group users"] = { stdout = "users:x:100:\n" } },
    rule = { path = "/tmp/f", fmt = "x", uid = 1600, gid = "users" }, want = OK,
    want_files = { ["/tmp/f"] = { content = "x\n", uid = 1600, gid = 100 } },
    want_out = "file /tmp/f ownership set to 1600:100",
  },
  {
    name = "an unknown user",
    files = { ["/tmp/f"] = "x\n" },
    exec = { ["getent passwd nobody2"] = { rc = 2 } },
    rule = { path = "/tmp/f", fmt = "x", uid = "nobody2" }, want = NOK,
    want_out = "the user nobody2 does not exist",
  },
  {
    name = "a missing file",
    rule = { path = "/tmp/d/wrongpath", fmt = "x" }, want = NOK,
    want_out = "the file /tmp/d/wrongpath does not exist",
  },
  {
    name = "fix a missing file, its directory created",
    action = "fix",
    rule = { path = "/tmp/d/wrongpath", fmt = "x", mode = 640 }, want = OK,
    want_files = { ["/tmp/d"] = { type = "dir" }, ["/tmp/d/wrongpath"] = { content = "x\n", mode = "0640" } },
  },
  {
    name = "a directory on target",
    files = { ["/tmp/d"] = { type = "dir", mode = "0755" } },
    rule = { path = "/tmp/d/", mode = 755 }, want = OK,
  },
  {
    name = "a directory with a bad mode",
    files = { ["/tmp/d"] = { type = "dir", mode = "0755" } },
    rule = { path = "/tmp/d/", mode = 750 }, want = NOK,
    want_out = "file /tmp/d/ mode should be 0750 but is 0755",
  },
  {
    name = "fix a missing directory",
    action = "fix",
    files = { ["/tmp"] = { type = "dir" } },
    rule = { path = "/tmp/newdir/", mode = 750, uid = 10 }, want = OK,
    want_files = { ["/tmp/newdir"] = { type = "dir", mode = "0750", uid = 10 } },
  },
  {
    name = "fix a directory with a content fails",
    action = "fix",
    files = { ["/tmp/d"] = { type = "dir", mode = "0755" } },
    urls = { ["http://localhost/x"] = "content" },
    rule = { path = "/tmp/d/", ref = "http://localhost/x" }, want = NOK,
    want_files = { ["/tmp/d"] = { type = "dir" } }, want_out = "is a directory",
  },
  {
    name = "keys in any case",
    files = { ["/tmp/f"] = "content\n" },
    rule = { Path = "/tmp/f", Fmt = "content" }, want = OK,
  },
  {
    name = "historical form: a content, a mode, owners by name",
    action = "fix",
    env = { OSVC_COMP_FILE_1 = '{"path": "/etc/motd", "mode": 644, "uid": "root", "gid": "adm", "fmt": "Welcome on %%HOSTNAME%%"}' },
    exec = { ["getent passwd root"] = { stdout = "root:x:0:0:root:/root:/bin/sh\n" },
             ["getent group adm"] = { stdout = "adm:x:4:\n" } },
    files = { ["/etc/motd"] = { content = "old\n", mode = "0600", uid = 5, gid = 5 } },
    want = OK,
    want_files = { ["/etc/motd"] = { content = "Welcome on node1.example.com\n", mode = "0644", uid = 0, gid = 4 } },
  },
  {
    name = "historical form: on target after the fix",
    env = { OSVC_COMP_FILE_1 = '{"path": "/etc/motd", "mode": 644, "uid": "root", "gid": "adm", "fmt": "Welcome on %%HOSTNAME%%"}' },
    exec = { ["getent passwd root"] = { stdout = "root:x:0:0:root:/root:/bin/sh\n" },
             ["getent group adm"] = { stdout = "adm:x:4:\n" } },
    files = { ["/etc/motd"] = { content = "Welcome on node1.example.com\n", mode = "0644", uid = 0, gid = 4 } },
    want = OK,
  },
  {
    name = "historical form: a ref, numeric owners",
    env = { OSVC_COMP_FILE_1 = '{"path": "/etc/f.conf", "uid": 0, "gid": 4, "ref": "http://localhost:8080/f.conf"}' },
    urls = { ["http://localhost:8080/f.conf"] = "a=1\n" },
    files = { ["/etc/f.conf"] = { content = "a=1\n", uid = 0, gid = 4 } },
    want = OK,
  },
  {
    name = "historical form: a directory, its content not given",
    action = "fix",
    env = { OSVC_COMP_FILE_1 = '{"path": "/srv/data/", "mode": 750, "uid": 12, "gid": 13}' },
    files = { ["/srv"] = { type = "dir" } },
    want = OK, want_files = { ["/srv/data"] = { type = "dir", mode = "0750", uid = 12, gid = 13 } },
  },
  {
    name = "historical form: an empty number input is 0, taken as it is",
    env = { OSVC_COMP_FILE_1 = '{"path": "/tmp/f", "mode": 0, "uid": 0, "gid": 0, "fmt": "x"}' },
    files = { ["/tmp/f"] = { content = "x\n", mode = "0644", uid = 0, gid = 0 } },
    want = NOK, want_out = "file /tmp/f mode should be 0000 but is 0644",
  },
}

return obj
