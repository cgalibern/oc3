-- symlink: a symbolic link and its target.
local fileutil = require("fileutil")

local obj = {
  class = "symlink",
  prefix = "OSVC_COMP_SYMLINK_",
  description = [[
* Verify symlink's existence.
* The collector provides the format with wildcards.
* The module replace the wildcards with contextual values.
* In the 'fix' the symlink is created (and intermediate dirs if required).
* There is no check or fix for target's existence.
* There is no check or fix for mode or ownership of either symlink or target.
]],
  example = { symlink = "/tmp/foo", target = "/tmp/bar" },
  form = {
    desc = "A symfile rule, fed to the 'symlink' compliance object to create a Unix symbolic link.",
    inputs = {
      { id = "symlink", label = "Symlink path", type = "string", mandatory = true,
        help = "The full path of the symbolic link to check or create." },
      { id = "target", label = "Target path", type = "string", mandatory = true,
        help = "The full path of the target file pointed by the symlink." },
    },
  },
}

function obj.validate(rule)
  if type(rule) ~= "table" then return "a rule is a dict" end
  local r = fileutil.norm(rule)
  if type(r.symlink) ~= "string" or r.symlink == "" then
    return "symlink should be in the dict: " .. json.encode(rule)
  end
  if type(r.target) ~= "string" or r.target == "" then
    return "target should be in the dict: " .. json.encode(rule)
  end
end

local function check(rule)
  local tgt = fs.readlink(rule.symlink)
  if tgt == nil then
    fileutil.verr("symlink %s does not exist", rule.symlink)
    return NOK
  end
  if tgt ~= rule.target then
    fileutil.verr("symlink %s does not point to %s", rule.symlink, rule.target)
    return NOK
  end
  fileutil.vinfo("symlink %s -> %s is ok", rule.symlink, rule.target)
  return OK
end

function obj.check(rule)
  return check(fileutil.norm(rule))
end

function obj.fixable(rule)
  return NA
end

-- fix creates the missing link, its directory too; a link to another
-- target is left as it is, as a file of the path.
function obj.fix(rule)
  rule = fileutil.norm(rule)
  if check(rule) == OK then return OK end
  local d = rule.symlink:match("^(.*)/[^/]*$")
  if d ~= nil and d ~= "" and fs.stat(d) == nil then
    if not pcall(fs.mkdir, d, "0511") then
      log.err("symlink: can not create dir %s to host the symlink %s", d, rule.symlink)
      return NOK
    end
  end
  if not pcall(fs.symlink, rule.target, rule.symlink) then
    log.err("Can't create symlink %s", rule.symlink)
    return NOK
  end
  log.info("create symlink %s", rule.symlink)
  return OK
end

obj.tests = {
  {
    name = "missing links",
    rules = { { symlink = "/t/testlink1", target = "target1" }, { symlink = "/t/testlink2", target = "target1" } },
    want = NOK, want_out = "symlink /t/testlink1 does not exist",
  },
  {
    name = "a link to another target",
    files = { ["/t/testlink1"] = { type = "link", target = "target1" },
              ["/t/testlink2"] = { type = "link", target = "WrongTarget" } },
    rules = { { symlink = "/t/testlink1", target = "target1" }, { symlink = "/t/testlink2", target = "target1" } },
    want = NOK, want_out = { "symlink /t/testlink1 -> target1 is ok", "symlink /t/testlink2 does not point to target1" },
  },
  {
    name = "fix leaves a link to another target",
    action = "fix",
    files = { ["/t/testlink1"] = { type = "link", target = "target1" },
              ["/t/testlink2"] = { type = "link", target = "WrongTarget" } },
    rules = { { symlink = "/t/testlink1", target = "target1" }, { symlink = "/t/testlink2", target = "target1" } },
    want = NOK, want_out = "Can't create symlink /t/testlink2",
    want_files = { ["/t/testlink2"] = { type = "link", target = "WrongTarget" } },
  },
  {
    name = "fix creates the missing link",
    action = "fix",
    files = { ["/t/testlink1"] = { type = "link", target = "target1" } },
    rules = { { symlink = "/t/testlink1", target = "target1" }, { symlink = "/t/testlink2", target = "target1" } },
    want = OK, want_out = "create symlink /t/testlink2",
    want_files = { ["/t/testlink2"] = { type = "link", target = "target1" } },
  },
  {
    name = "fix creates the directory of the link",
    action = "fix",
    rule = { symlink = "/a/b/link", target = "/etc/hosts" },
    want = OK,
    want_files = { ["/a/b"] = { type = "dir", mode = "0511" }, ["/a/b/link"] = { type = "link", target = "/etc/hosts" } },
  },
  {
    name = "keys in any case",
    files = { ["/t/l"] = { type = "link", target = "/x" } },
    rule = { Symlink = "/t/l", Target = "/x" }, want = OK,
  },
  {
    name = "a file is no link",
    files = { ["/t/l"] = "x" },
    rule = { symlink = "/t/l", target = "/x" }, want = NOK, want_out = "symlink /t/l does not exist",
  },
  {
    name = "no symlink is refused",
    rule = { target = "/x" }, want = NOK, want_out = "symlink should be in the dict",
  },
  {
    name = "no target is refused",
    rule = { symlink = "/t/l" }, want = NOK, want_out = "target should be in the dict",
  },
  {
    name = "a check changes nothing",
    rule = { symlink = "/t/l", target = "/x" }, want = NOK, want_files = { ["/t/l"] = false },
  },
  {
    name = "historical form: a link and its target",
    action = "fix",
    env = { OSVC_COMP_SYMLINK_1 = '{"symlink": "/t/l", "target": "/etc/f"}' },
    files = { ["/t"] = { type = "dir" } },
    want = OK, want_files = { ["/t/l"] = { type = "link", target = "/etc/f" } },
  },
  {
    name = "historical form: on target",
    env = { OSVC_COMP_SYMLINK_1 = '{"symlink": "/t/l", "target": "/etc/f"}' },
    files = { ["/t/l"] = { type = "link", target = "/etc/f" } },
    want = OK,
  },
}

return obj
