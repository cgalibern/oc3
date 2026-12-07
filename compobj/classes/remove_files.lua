-- remove_files: files that must not exist.
local fileutil = require("fileutil")

local obj = {
  class = "remove_files",
  prefix = "OSVC_COMP_REMOVEFILE_",
  description = [[
* Verify files and file trees are uninstalled
* A path holding a wildcard (*, ? or [...]) names the files it matches
]],
  example = { "/tmp/foo", "/bar/to/delete" },
  form = {
    desc = "A rule defining a set of files to remove, fed to the 'remove_files' compliance object.",
    format = "list",
    inputs = {
      { id = "path", label = "File path", type = "string", mandatory = true,
        help = "You must set paths in fully qualified form." },
    },
  },
}

-- paths returns the paths of a rule: a path, or a list of paths, as the
-- engine splits a variable holding a list in rules of a path.
local function paths(rule)
  if type(rule) == "string" then return { rule } end
  return rule
end

function obj.validate(rule)
  if type(rule) == "string" then return nil end
  if type(rule) ~= "table" then return "a rule is a path or a list of paths" end
  for _, p in pairs(rule) do
    if type(p) ~= "string" then return "a rule is a path or a list of paths" end
  end
end

-- expand returns the paths a path names: the files a pattern with a
-- wildcard matches, none when no file does, or nil after logging why not.
local function expand(path)
  if not path:find("[%*%?%[]") then return { path } end
  local l, err = fs.glob(path)
  if l == nil then
    log.err("invalid pattern %s: %s", path, tostring(err))
    return nil
  end
  table.sort(l)
  if #l == 0 then fileutil.vinfo("no file matches %s", path) end
  return l
end

local function check(path)
  local st, err = fs.stat(path)
  if err ~= nil then
    log.err("%s", err)
    return NOK
  end
  if st ~= nil then
    fileutil.verr("the file %s exist and should not exist", path)
    return NOK
  end
  fileutil.vinfo("the file %s does not exist and should not exist", path)
  return OK
end

function obj.check(rule)
  local ret = OK
  for _, pattern in ipairs(paths(rule)) do
    local l = expand(pattern)
    if l == nil then return NOK end
    for _, p in ipairs(l) do
      ret = fileutil.merge(ret, check(p))
    end
  end
  return ret
end

function obj.fixable(rule)
  return NA
end

function obj.fix(rule)
  local ret = OK
  for _, pattern in ipairs(paths(rule)) do
    local l = expand(pattern)
    if l == nil then return NOK end
    for _, p in ipairs(l) do
      if check(p) == NOK then
        local ok, err = pcall(fs.remove, p)
        if ok then
          log.info("remove the file %s", p)
        else
          log.err("%s", tostring(err))
          ret = NOK
        end
      end
    end
  end
  return ret
end

obj.tests = {
  {
    name = "a file that exists",
    files = { ["/tmp/lala"] = "x" },
    rule = "/tmp/lala", want = NOK, want_out = "the file /tmp/lala exist and should not exist",
  },
  {
    name = "a file that does not exist",
    rule = "/tmp/lili", want = OK, want_out = "the file /tmp/lili does not exist and should not exist",
  },
  {
    name = "fix removes the file",
    action = "fix",
    files = { ["/tmp/lala"] = "x", ["/tmp/keep"] = "y" },
    rules = { "/tmp/lala", "/tmp/lili" }, want = OK,
    want_files = { ["/tmp/lala"] = false, ["/tmp/keep"] = "y" }, want_out = "remove the file /tmp/lala",
  },
  {
    name = "a list of paths in one rule",
    files = { ["/tmp/a"] = "x" },
    rule = { "/tmp/a", "/tmp/b" }, want = NOK,
  },
  {
    name = "fix a list of paths in one rule",
    action = "fix",
    files = { ["/tmp/a"] = "x", ["/tmp/b"] = "y" },
    rule = { "/tmp/a", "/tmp/b" }, want = OK,
    want_files = { ["/tmp/a"] = false, ["/tmp/b"] = false },
  },
  {
    name = "a list of paths from the environment",
    env = { OSVC_COMP_REMOVEFILE_1 = '["/tmp/a", "/tmp/b"]' },
    files = { ["/tmp/b"] = "x" },
    want = NOK, want_out = "the file /tmp/b exist",
  },
  {
    name = "an empty directory is removed",
    action = "fix",
    files = { ["/tmp/d"] = { type = "dir" } },
    rule = "/tmp/d", want = OK, want_files = { ["/tmp/d"] = false },
  },
  {
    name = "a directory not empty is not",
    action = "fix",
    files = { ["/tmp/d/f"] = "x" },
    rule = "/tmp/d", want = NOK, want_out = "directory not empty",
    want_files = { ["/tmp/d/f"] = "x" },
  },
  {
    name = "a dangling link does not exist",
    files = { ["/tmp/l"] = { type = "link", target = "/nowhere" } },
    rule = "/tmp/l", want = OK,
  },
  {
    name = "a link to a file is removed, not the file",
    action = "fix",
    files = { ["/tmp/l"] = { type = "link", target = "/tmp/f" }, ["/tmp/f"] = "x" },
    rule = "/tmp/l", want = OK, want_files = { ["/tmp/l"] = false, ["/tmp/f"] = "x" },
  },
  {
    name = "a rule not a path is refused",
    rule = { path = 1 }, want = NOK, want_out = "a rule is a path or a list of paths",
  },
  {
    name = "a check changes nothing",
    files = { ["/tmp/lala"] = "x" },
    rule = "/tmp/lala", want = NOK, want_files = { ["/tmp/lala"] = "x" },
  },
  {
    name = "historical form: a list of paths",
    env = { OSVC_COMP_REMOVEFILE_1 = '["/tmp/a","/tmp/b"]' },
    files = { ["/tmp/c"] = "x" },
    want = OK, want_out = { "the file /tmp/a does not exist", "the file /tmp/b does not exist" },
  },
  {
    name = "historical form: a pattern names the files it matches",
    env = { OSVC_COMP_REMOVEFILE_1 = '["/tmp/d/*.log"]' },
    files = { ["/tmp/d/a.log"] = "x", ["/tmp/d/b.log"] = "y", ["/tmp/d/c.txt"] = "z" },
    want = NOK, want_out = { "the file /tmp/d/a.log exist", "the file /tmp/d/b.log exist" },
  },
  {
    name = "historical form: fix removes the files a pattern matches, not the others",
    action = "fix",
    env = { OSVC_COMP_REMOVEFILE_1 = '["/tmp/d/?.log", "/tmp/e/[ab]"]' },
    files = { ["/tmp/d/a.log"] = "x", ["/tmp/d/bb.log"] = "y", ["/tmp/e/a"] = "z", ["/tmp/e/c"] = "w" },
    want = OK,
    want_files = { ["/tmp/d/a.log"] = false, ["/tmp/d/bb.log"] = "y", ["/tmp/e/a"] = false, ["/tmp/e/c"] = "w" },
    want_out = { "remove the file /tmp/d/a.log", "remove the file /tmp/e/a" },
  },
  {
    name = "historical form: a pattern matching no file is on target",
    env = { OSVC_COMP_REMOVEFILE_1 = '["/tmp/d/*.log"]' },
    files = { ["/tmp/d/c.txt"] = "z" },
    want = OK, want_out = "no file matches /tmp/d/*.log",
  },
  {
    name = "historical form: fix on target changes nothing",
    action = "fix",
    env = { OSVC_COMP_REMOVEFILE_1 = '["/tmp/d/*.log"]' },
    files = { ["/tmp/d/c.txt"] = "z" },
    want = OK, want_files = { ["/tmp/d/c.txt"] = "z" },
  },
  {
    name = "an invalid pattern",
    rule = "/tmp/[a", want = NOK, want_out = "invalid pattern /tmp/[a",
  },
}

return obj
