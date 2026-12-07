-- fileprop: the existence, ownership and mode of a file or a directory.
local fileutil = require("fileutil")

local obj = {
  class = "fileprop",
  prefix = "OSVC_COMP_FILEPROP_",
  description = [[
* Verify file existence, mode and ownership.
* The collector provides the format with wildcards.
* The module replace the wildcards with contextual values.

In fix() the file is created empty with the right mode & ownership.

Special wildcards::

  %%ENV:VARNAME%%   Any environment variable value
  %%HOSTNAME%%      Hostname
  %%SHORT_HOSTNAME%%    Short hostname
]],
  example = { path = "/some/path/to/file", uid = 500, gid = 500 },
  form = {
    desc = "A fileprop rule, fed to the 'fileprop' compliance object to verify the target file ownership and permissions.",
    inputs = {
      { id = "path", label = "Path", type = "string", mandatory = true,
        help = "File path to check the ownership and permissions for." },
      { id = "mode", label = "Permissions", type = "integer",
        help = "In octal form. Example: 644" },
      { id = "uid", label = "Owner", type = "string or integer",
        help = "Either a user ID or a user name" },
      { id = "gid", label = "Owner group", type = "string or integer",
        help = "Either a group ID or a group name" },
    },
  },
}

function obj.validate(rule)
  if type(rule) ~= "table" then return "a rule is a dict" end
  local r = fileutil.norm(rule)
  if r.path ~= nil and type(r.path) ~= "string" then return "path must be a string" end
  return fileutil.valid_mode(r.mode)
end

function obj.check(rule)
  rule = fileutil.norm(rule)
  rule.path = rule.path or ""
  if fileutil.check_exists(rule.path) == NOK then return NOK end
  local ret = OK
  ret = fileutil.merge(ret, fileutil.check_ownership(rule))
  ret = fileutil.merge(ret, fileutil.check_mode(rule))
  return ret
end

function obj.fixable(rule)
  return NA
end

function obj.fix(rule)
  rule = fileutil.norm(rule)
  rule.path = rule.path or ""
  if fileutil.check_exists(rule.path) == NOK and fileutil.fix_exists(rule.path) == NOK then
    return NOK
  end
  if fileutil.check_ownership(rule) == NOK and fileutil.fix_ownership(rule) == NOK then return NOK end
  if fileutil.check_mode(rule) == NOK and fileutil.fix_mode(rule) == NOK then return NOK end
  return OK
end

obj.tests = {
  {
    name = "an empty file",
    files = { ["/tmp/f"] = "" },
    rule = { path = "/tmp/f" }, want = OK,
  },
  {
    name = "a bad mode",
    files = { ["/tmp/f"] = { content = "", mode = "1666" } },
    rule = { path = "/tmp/f", mode = 666 }, want = NOK,
    want_out = "file /tmp/f mode should be 0666 but is 1666",
  },
  {
    name = "fix a bad mode",
    action = "fix",
    files = { ["/tmp/f"] = { content = "data", mode = "1666" } },
    rule = { path = "/tmp/f", mode = 666 }, want = OK,
    want_files = { ["/tmp/f"] = { content = "data", mode = "0666" } },
    want_out = "file /tmp/f mode set to 0666",
  },
  {
    name = "the mode on target",
    files = { ["/tmp/f"] = { content = "", mode = "0666" } },
    rule = { path = "/tmp/f", mode = 666 }, want = OK,
  },
  {
    name = "an invalid mode",
    files = { ["/tmp/f"] = "" },
    rule = { path = "/tmp/f", mode = 999 }, want = NOK,
    want_out = "file /tmp/f parse target mode",
  },
  {
    name = "a mode not an integer is refused",
    rule = { path = "/tmp/f", mode = "rw" }, want = NOK,
    want_out = "mode must be an integer",
  },
  {
    name = "no field",
    rule = {}, want = NOK, want_out = "does not exist",
  },
  {
    name = "fix with no field",
    action = "fix",
    rule = {}, want = NOK, want_out = "can't create the file",
  },
  {
    name = "the owner and group on target",
    files = { ["/tmp/f"] = { content = "", uid = 1600, gid = 1600 } },
    rule = { path = "/tmp/f", uid = 1600, gid = 1600 }, want = OK,
  },
  {
    name = "a wrong uid",
    files = { ["/tmp/f"] = { content = "", uid = 1500, gid = 1600 } },
    rule = { path = "/tmp/f", uid = 1600 }, want = NOK,
    want_out = "file /tmp/f uid should be 1600 but is 1500",
  },
  {
    name = "fix a wrong owner by name",
    action = "fix",
    files = { ["/tmp/f"] = { content = "", uid = 1500, gid = 1500 } },
    exec = { ["getent passwd bob"] = { stdout = "bob:x:1600:1600::/home/bob:/bin/sh\n" },
             ["getent group staff"] = { stdout = "staff:x:50:\n" } },
    rule = { path = "/tmp/f", uid = "bob", gid = "staff" }, want = OK,
    want_files = { ["/tmp/f"] = { uid = 1600, gid = 50 } },
  },
  {
    name = "an unknown group",
    files = { ["/tmp/f"] = "" },
    exec = { ["getent group nogroup2"] = { rc = 2 } },
    rule = { path = "/tmp/f", gid = "nogroup2" }, want = NOK,
    want_out = "the group nogroup2 does not exist",
  },
  {
    name = "a missing file",
    rule = { path = "/tmp/wrongpath" }, want = NOK,
    want_out = "the file /tmp/wrongpath does not exist",
  },
  {
    name = "fix a missing file: created empty",
    action = "fix",
    rule = { path = "/tmp/wrongpath", mode = 600, uid = 12 }, want = OK,
    want_files = { ["/tmp/wrongpath"] = { content = "", mode = "0600", uid = 12 } },
  },
  {
    name = "a directory",
    files = { ["/tmp/d"] = { type = "dir", mode = "0666" } },
    rule = { path = "/tmp/d/", mode = 666 }, want = OK,
  },
  {
    name = "a directory with a bad mode",
    files = { ["/tmp/d"] = { type = "dir", mode = "1666" } },
    rule = { path = "/tmp/d/", mode = 666 }, want = NOK,
  },
  {
    name = "fix a missing directory",
    action = "fix",
    rule = { path = "/tmp/wrongDir/", mode = 750 }, want = OK,
    want_files = { ["/tmp/wrongDir"] = { type = "dir", mode = "0750" } },
  },
  {
    name = "a check changes nothing",
    rule = { path = "/tmp/wrongpath", mode = 600 }, want = NOK,
    want_files = { ["/tmp/wrongpath"] = false },
  },
  {
    name = "historical form: a mode, owners by name",
    action = "fix",
    env = { OSVC_COMP_FILEPROP_1 = '{"path": "/etc/f", "mode": 640, "uid": "root", "gid": "adm"}' },
    exec = { ["getent passwd root"] = { stdout = "root:x:0:0:root:/root:/bin/sh\n" },
             ["getent group adm"] = { stdout = "adm:x:4:\n" } },
    files = { ["/etc/f"] = { content = "x", mode = "0644", uid = 5, gid = 5 } },
    want = OK, want_files = { ["/etc/f"] = { content = "x", mode = "0640", uid = 0, gid = 4 } },
  },
  {
    name = "historical form: numeric owners, on target",
    env = { OSVC_COMP_FILEPROP_1 = '{"path": "/etc/f", "mode": 640, "uid": 0, "gid": 4}' },
    files = { ["/etc/f"] = { content = "x", mode = "0640", uid = 0, gid = 4 } },
    want = OK,
  },
  {
    name = "historical form: the path alone",
    env = { OSVC_COMP_FILEPROP_1 = '{"path": "/etc/f"}' },
    files = { ["/etc/f"] = { content = "x", mode = "0640", uid = 7, gid = 7 } },
    want = OK,
  },
  {
    name = "historical form: an owner id written as a string",
    env = { OSVC_COMP_FILEPROP_1 = '{"path": "/etc/f", "uid": "7", "gid": "8"}' },
    files = { ["/etc/f"] = { content = "x", uid = 7, gid = 7 } },
    want = NOK, want_out = "file /etc/f gid should be 8 but is 7", want_not_ran = "getent",
  },
}

return obj
