-- alternatives: the target of an alternatives group, the generic name of a
-- command (java, editor, python3...) a link of /etc/alternatives points to
-- one of its alternatives of. Read and set through update-alternatives on
-- the Debian family and SUSE, alternatives on the Red Hat family.
local text = require("text")
local args = require("args")

local STATES = { selected = true, present = true, auto = true, absent = true }
local KNOWN = { name = true, path = true, link = true, priority = true, state = true }
local UNSUPPORTED = {
  slaves = "the slaves of an alternative are left to the package registering it",
  family = "not ported",
}

-- The directories of the state of the groups, a file a group.
local DPKG_ADMIN = "/var/lib/dpkg/alternatives"
local RPM_ADMIN = "/var/lib/alternatives"

local obj = {
  class = "alternatives",
  prefix = "OSVC_COMP_ALTERNATIVES_",
  description = [[
* Verify the target of an alternatives group, as java, editor or python3
* state selected (the default with a path): path is registered in the group, and selected in manual mode
* state present: path is registered in the group, the selection untouched
* state auto: the group is in auto mode, the alternative of the best priority selected; with a path, the path is registered too
* state absent: path is not registered in the group
* A path not registered is registered by the fix with link (the generic link, as /usr/bin/java; the link of the group by default) and priority, both mandatory for state present
* A priority or a link given and different from the registered ones registers the path again: its slaves are dropped then, as update-alternatives does
* Debian family and SUSE: update-alternatives --query; Red Hat family: alternatives --display, the link of the group read from /var/lib/alternatives/<name>
* The fix runs --install, --set, --auto or --remove
]],
  example = { name = "editor", path = "/usr/bin/vim.basic", state = "selected" },
  form = {
    desc = "A rule setting the target of an alternatives group.",
    inputs = {
      { id = "name", label = "Group", type = "string", mandatory = true,
        help = "The name of the alternatives group, as java, editor or python3." },
      { id = "path", label = "Path", type = "string",
        help = "The alternative, as /usr/bin/vim.basic. Mandatory unless state auto." },
      { id = "state", label = "State", type = "string", default = "selected",
        candidates = { "selected", "present", "auto", "absent" },
        help = "selected: path is selected in manual mode. present: path is registered, the selection untouched. auto: the group is in auto mode. absent: path is not registered." },
      { id = "link", label = "Link", type = "string",
        help = "The generic link of the group, as /usr/bin/editor, to register the path. The link of the group by default." },
      { id = "priority", label = "Priority", type = "integer",
        help = "The priority of the alternative, to register the path. Mandatory for state present." },
    },
  },
}

local function state(rule)
  if rule.state ~= nil then return rule.state end
  if rule.path ~= nil then return "selected" end
end

local function valid_path(s)
  return type(s) == "string" and s:sub(1, 1) == "/" and not s:find("[%s%c]") and not s:find("/%.%.?/") and
    not s:find("/%.%.?$")
end

-- priority returns the priority of the rule, an integer, nil when not set,
-- false when invalid.
local function priority(rule)
  local v = rule.priority
  if v == nil then return nil end
  if type(v) == "string" and v:find("^%-?%d+$") then v = tonumber(v) end
  if type(v) ~= "number" or v ~= math.floor(v) or v < -2147483648 or v > 2147483647 then return false end
  return v
end

-- What the rules want of each group, to refuse the rules contradicting.
local groups = {}

function obj.validate(rule)
  if type(rule) ~= "table" then return "a rule is a dict" end
  local err = args.check_keys(rule, KNOWN, UNSUPPORTED)
  if err then return err end
  if rule.name == nil then return "name is mandatory" end
  if not args.is_word(rule.name, "%w_.+@-") or rule.name:find("/") then return "invalid name " .. tostring(rule.name) end
  local st = state(rule)
  if st == nil then return "path or state is mandatory" end
  if not STATES[st] then return "state must be selected, present, auto or absent" end
  if rule.path ~= nil and not valid_path(rule.path) then return "path must be an absolute path, without spaces" end
  if rule.link ~= nil and not valid_path(rule.link) then return "link must be an absolute path, without spaces" end
  if priority(rule) == false then return "priority must be an integer" end
  if st ~= "auto" and rule.path == nil then return "path is mandatory for state " .. st end
  if st == "absent" and (rule.link ~= nil or rule.priority ~= nil) then
    return "link and priority are for a path to register, not for state absent"
  end
  if st == "present" and rule.priority == nil then return "priority is mandatory for state present" end
  if st == "auto" and rule.path == nil and (rule.link ~= nil or rule.priority ~= nil) then
    return "link and priority are for a path to register: path is mandatory with them"
  end
  -- the rules of a group must agree on its selection and its paths
  local g = groups[rule.name]
  if g == nil then
    g = { paths = {} }
    groups[rule.name] = g
  end
  if st == "selected" or st == "auto" then
    local sel = st == "auto" and "auto mode" or rule.path
    if g.selection ~= nil and g.selection ~= sel then
      return string.format("the group %s is set to %s by another rule", rule.name, g.selection)
    end
    g.selection = sel
  end
  if rule.path ~= nil then
    local present = st ~= "absent"
    if g.paths[rule.path] ~= nil and g.paths[rule.path] ~= present then
      return string.format("%s is set present and absent in the group %s", rule.path, rule.name)
    end
    g.paths[rule.path] = present
  end
end

local function output(r) return text.trim(r.stderr .. r.stdout) end

-- The tool, found once a run.
local tool

-- backend returns the tool: {kind = "query"|"display", argv0}, nil and why
-- when none is installed. The Red Hat family has update-alternatives too, a
-- link to alternatives, which knows no --query.
local function backend()
  if tool ~= nil then return tool end
  local ua = cmd.which("update-alternatives")
  local alt = cmd.which("alternatives")
  if ua ~= nil and (alt == nil or fs.exists(DPKG_ADMIN)) then
    tool = { kind = "query", argv0 = "update-alternatives" }
  elseif alt ~= nil then
    tool = { kind = "display", argv0 = "alternatives" }
  else
    return nil, "neither update-alternatives nor alternatives is installed"
  end
  return tool
end

-- parse_query returns the group of the output of update-alternatives
-- --query: {status, value, link, alts = {[path] = priority}}.
local function parse_query(out)
  local g = { alts = {} }
  local alt
  for _, line in ipairs(text.lines(out)) do
    local k, v = line:match("^(%w+):%s*(.-)%s*$")
    if k == "Alternative" then
      alt = v
      g.alts[alt] = false
    elseif k == "Priority" and alt ~= nil then
      g.alts[alt] = tonumber(v)
    elseif alt == nil then
      if k == "Status" then g.status = v
      elseif k == "Value" and v ~= "none" and v ~= "" then g.value = v
      elseif k == "Link" then g.link = v
      end
    end
  end
  return g
end

-- parse_display returns the group of the output of alternatives --display
-- (or of update-alternatives --display): the same table as parse_query.
local function parse_display(out)
  local g = { alts = {} }
  for _, line in ipairs(text.lines(out)) do
    local st = line:match("^%S+ %- status is (%a+)") or line:match("^%S+ %- (%a+) mode")
    if st ~= nil then g.status = st:lower() end
    local v = line:match("^%s+link currently points to (%S+)")
    if v ~= nil then g.value = v end
    local l = line:match("^%s+link %S+ is (/%S+)%s*$")
    if l ~= nil then g.link = l end
    local p, prio = line:match("^(/%S+) %- .-priority (%-?%d+)")
    if p ~= nil then g.alts[p] = tonumber(prio) end
  end
  return g
end

-- read_group returns the group, false when it does not exist, nil and why
-- when it can't tell.
local function read_group(name)
  local t, err = backend()
  if t == nil then return nil, err end
  if t.kind == "query" then
    local r = cmd.read({ t.argv0, "--query", name })
    if r.rc ~= 0 then
      if r.stderr:find("no alternatives for", 1, true) then return false end
      return nil, output(r)
    end
    return parse_query(r.stdout)
  end
  local admin = RPM_ADMIN .. "/" .. name
  if not fs.exists(admin) then return false end
  local r = cmd.read({ t.argv0, "--display", name })
  if r.rc ~= 0 then return nil, output(r) end
  local g = parse_display(r.stdout)
  if g.link == nil then
    -- the second line of the state of the group is its link
    local content = fs.read(admin)
    local lines = text.lines(content or "")
    if lines[2] ~= nil and lines[2]:sub(1, 1) == "/" then g.link = text.trim(lines[2]) end
  end
  return g
end

-- registration returns whether the path is registered as the rule wants,
-- and why not.
local function registration(rule, g)
  local cur = g and g.alts[rule.path]
  if cur == nil or not g then return false, "is not registered" end
  local want = priority(rule)
  if want ~= nil and cur ~= want then
    return false, string.format("is registered with the priority %s, target %d", tostring(cur), want)
  end
  if rule.link ~= nil and g.link ~= nil and g.link ~= rule.link then
    return false, string.format("is registered with the link %s, target %s", g.link, rule.link)
  end
  return true
end

-- status returns the problems of the rule: a list of {msg, action}, the
-- actions in the order of a fix: "install", "set", "auto", "remove". nil
-- and why when it can't tell.
local function status(rule)
  local g, err = read_group(rule.name)
  if g == nil then return nil, err end
  local st = state(rule)
  local label = string.format("alternatives %s", rule.name)
  local l = {}
  if st == "absent" then
    if g and g.alts[rule.path] ~= nil then
      l[#l + 1] = { msg = string.format("%s: %s is registered, target absent", label, rule.path), action = "remove" }
    end
    return l
  end
  if rule.path ~= nil then
    local ok, why = registration(rule, g)
    if not ok then
      l[#l + 1] = { msg = string.format("%s: %s %s", label, rule.path, why), action = "install" }
    end
  elseif not g then
    l[#l + 1] = { msg = label .. ": the group does not exist" }
    return l
  end
  if st == "selected" then
    local mode, value = g and g.status or "none", g and g.value or "none"
    if mode ~= "manual" or value ~= rule.path then
      l[#l + 1] = { msg = string.format("%s: %s is selected in %s mode, target %s in manual mode", label, value, mode, rule.path),
        action = "set" }
    end
  elseif st == "auto" then
    local mode = g and g.status or "none"
    if mode ~= "auto" then
      l[#l + 1] = { msg = string.format("%s: the group is in %s mode, target auto", label, mode), action = "auto" }
    end
  end
  return l, nil, g
end

local function describe(rule)
  local st = state(rule)
  if rule.path == nil then return string.format("alternatives %s: auto mode", rule.name) end
  return string.format("alternatives %s: %s %s", rule.name, rule.path, st)
end

function obj.check(rule)
  local l, err = status(rule)
  if l == nil then
    log.err("alternatives %s: %s", rule.name, err)
    return NOK
  end
  for _, p in ipairs(l) do log.err(p.msg) end
  if #l > 0 then return NOK end
  log.info("%s, on target", describe(rule))
  return OK
end

local function run(argv)
  local r = cmd.change(argv)
  if r.rc ~= 0 then
    log.err("%s: %s", table.concat(argv, " "), output(r))
    return false
  end
  log.info(table.concat(argv, " "))
  return true
end

function obj.fix(rule)
  local l, err, g = status(rule)
  if l == nil then
    log.err("alternatives %s: %s", rule.name, err)
    return NOK
  end
  local t = backend()
  for _, p in ipairs(l) do
    log.info(p.msg)
    local argv
    if p.action == "install" then
      local link = rule.link or (g and g.link) or nil
      local prio = priority(rule)
      if prio == nil and g then prio = g.alts[rule.path] end
      if link == nil or type(prio) ~= "number" then
        log.err("alternatives %s: %s can't be registered: link and priority are needed", rule.name, rule.path)
        return NOK
      end
      argv = { t.argv0, "--install", link, rule.name, rule.path, tostring(prio) }
    elseif p.action == "set" then
      argv = { t.argv0, "--set", rule.name, rule.path }
    elseif p.action == "auto" then
      argv = { t.argv0, "--auto", rule.name }
    elseif p.action == "remove" then
      argv = { t.argv0, "--remove", rule.name, rule.path }
    else
      log.err(p.msg)
      return NOK
    end
    if not run(argv) then return NOK end
  end
  return OK
end

-- Tests.

local Q_AUTO = [[
Name: editor
Link: /usr/bin/editor
Slaves:
 editor.1.gz /usr/share/man/man1/editor.1.gz
Status: auto
Best: /usr/bin/vim.basic
Value: /usr/bin/vim.basic

Alternative: /bin/nano
Priority: 40
Slaves:
 editor.1.gz /usr/share/man/man1/nano.1.gz

Alternative: /usr/bin/vim.basic
Priority: 50
Slaves:
 editor.1.gz /usr/share/man/man1/vim.1.gz
]]

local Q_MANUAL_NANO = Q_AUTO:gsub("Status: auto", "Status: manual"):gsub("Value: /usr/bin/vim.basic", "Value: /bin/nano")
local Q_MANUAL_VIM = Q_AUTO:gsub("Status: auto", "Status: manual")
local Q_NONE = Q_AUTO:gsub("Value: /usr/bin/vim.basic", "Value: none")
local Q_ED = Q_AUTO:gsub("\nAlternative: /usr/bin/vim.basic.*$", "\n"):gsub("Alternative: /bin/nano", "Alternative: /bin/ed")
  :gsub("Priority: 40", "Priority: -100")

local NO_GROUP = { rc = 2, stderr = "update-alternatives: error: no alternatives for editor\n" }

local DEB = { ["/var/lib/dpkg/alternatives/editor"] = "auto\n/usr/bin/editor\n" }

local D_AUTO = [[
java - status is auto.
 link currently points to /usr/lib/jvm/java-17-openjdk/bin/java
/usr/lib/jvm/java-11-openjdk/bin/java - family java-11-openjdk.x86_64 priority 1100
 slave jre: /usr/lib/jvm/java-11-openjdk
 slave java.1.gz: /usr/share/man/man1/java-java-11-openjdk.1.gz
/usr/lib/jvm/java-17-openjdk/bin/java - family java-17-openjdk.x86_64 priority 1700
 slave jre: /usr/lib/jvm/java-17-openjdk
 slave java.1.gz: /usr/share/man/man1/java-java-17-openjdk.1.gz
Current `best' version is /usr/lib/jvm/java-17-openjdk/bin/java.
]]
local D_MANUAL = D_AUTO:gsub("status is auto", "status is manual")
  :gsub("points to /usr/lib/jvm/java%-17%-openjdk/bin/java", "points to /usr/lib/jvm/java-11-openjdk/bin/java")
-- newer releases name the slaves followers, and print the link
local D_NEW = [[
python3 - status is manual.
 link currently points to /usr/bin/python3.11
 link python3 is /usr/bin/python3
 follower python3-man is /usr/share/man/man1/python3.1.gz
/usr/bin/python3.9 - priority 3900
 follower python3-man: /usr/share/man/man1/python3.9.1.gz
/usr/bin/python3.11 - priority 3110
 follower python3-man: /usr/share/man/man1/python3.11.1.gz
Current `best' version is /usr/bin/python3.9.
]]

local RPM_PATHS = { ["update-alternatives"] = "/usr/sbin/update-alternatives", alternatives = "/usr/sbin/alternatives" }
local RPM_JAVA = { ["/var/lib/alternatives/java"] = "auto\n/usr/bin/java\njre\n/usr/lib/jvm/jre\n\n" }
local J11 = "/usr/lib/jvm/java-11-openjdk/bin/java"
local J17 = "/usr/lib/jvm/java-17-openjdk/bin/java"
local J21 = "/usr/lib/jvm/java-21-openjdk/bin/java"

local function deb(t)
  t.files = t.files or DEB
  t.paths = t.paths or { ["update-alternatives"] = "/usr/bin/update-alternatives", alternatives = "" }
  return t
end

local function rpm(t)
  t.files = t.files or RPM_JAVA
  t.paths = RPM_PATHS
  return t
end

local function fix(t)
  t.action = "fix"
  return t
end

obj.tests = {
  -- Debian, check
  deb {
    name = "selected, on target",
    exec = { ["update-alternatives --query editor"] = { stdout = Q_MANUAL_VIM } },
    rule = { name = "editor", path = "/usr/bin/vim.basic", state = "selected" }, want = OK,
    want_out = "alternatives editor: /usr/bin/vim.basic selected, on target",
  },
  deb {
    name = "selected is the default state with a path",
    exec = { ["update-alternatives --query editor"] = { stdout = Q_AUTO } },
    rule = { name = "editor", path = "/usr/bin/vim.basic" }, want = NOK,
    want_out = "alternatives editor: /usr/bin/vim.basic is selected in auto mode, target /usr/bin/vim.basic in manual mode",
  },
  deb {
    name = "selected, another one selected",
    exec = { ["update-alternatives --query editor"] = { stdout = Q_MANUAL_NANO } },
    rule = { name = "editor", path = "/usr/bin/vim.basic", state = "selected" }, want = NOK,
    want_out = "/bin/nano is selected in manual mode",
  },
  deb {
    name = "selected, the link of the group missing",
    exec = { ["update-alternatives --query editor"] = { stdout = Q_NONE } },
    rule = { name = "editor", path = "/usr/bin/vim.basic" }, want = NOK,
    want_out = "none is selected in auto mode",
  },
  deb {
    name = "selected, not registered",
    exec = { ["update-alternatives --query editor"] = { stdout = Q_MANUAL_VIM } },
    rule = { name = "editor", path = "/usr/bin/emacs" }, want = NOK,
    want_out = { "/usr/bin/emacs is not registered", "/usr/bin/vim.basic is selected in manual mode, target /usr/bin/emacs" },
  },
  deb {
    name = "present, on target",
    exec = { ["update-alternatives --query editor"] = { stdout = Q_AUTO } },
    rule = { name = "editor", path = "/bin/nano", priority = 40, state = "present" }, want = OK,
  },
  deb {
    name = "present, the priority as a string",
    exec = { ["update-alternatives --query editor"] = { stdout = Q_AUTO } },
    rule = { name = "editor", path = "/bin/nano", priority = "40", link = "/usr/bin/editor", state = "present" }, want = OK,
  },
  deb {
    name = "present, another priority",
    exec = { ["update-alternatives --query editor"] = { stdout = Q_AUTO } },
    rule = { name = "editor", path = "/bin/nano", priority = 60, state = "present" }, want = NOK,
    want_out = "/bin/nano is registered with the priority 40, target 60",
  },
  deb {
    name = "present, another link",
    exec = { ["update-alternatives --query editor"] = { stdout = Q_AUTO } },
    rule = { name = "editor", path = "/bin/nano", priority = 40, link = "/usr/local/bin/editor", state = "present" }, want = NOK,
    want_out = "registered with the link /usr/bin/editor, target /usr/local/bin/editor",
  },
  deb {
    name = "present, a negative priority",
    exec = { ["update-alternatives --query editor"] = { stdout = Q_ED } },
    rule = { name = "editor", path = "/bin/ed", priority = -100, state = "present" }, want = OK,
  },
  deb {
    name = "present, the group does not exist",
    exec = { ["update-alternatives --query editor"] = NO_GROUP },
    rule = { name = "editor", path = "/bin/nano", priority = 40, link = "/usr/bin/editor", state = "present" }, want = NOK,
    want_out = "/bin/nano is not registered",
  },
  deb {
    name = "auto, on target",
    exec = { ["update-alternatives --query editor"] = { stdout = Q_AUTO } },
    rule = { name = "editor", state = "auto" }, want = OK,
    want_out = "alternatives editor: auto mode, on target",
  },
  deb {
    name = "auto, in manual mode",
    exec = { ["update-alternatives --query editor"] = { stdout = Q_MANUAL_NANO } },
    rule = { name = "editor", state = "auto" }, want = NOK,
    want_out = "the group is in manual mode, target auto",
  },
  deb {
    name = "auto, the group does not exist",
    exec = { ["update-alternatives --query editor"] = NO_GROUP },
    rule = { name = "editor", state = "auto" }, want = NOK,
    want_out = "the group does not exist",
  },
  deb {
    name = "auto with a path not registered",
    exec = { ["update-alternatives --query editor"] = { stdout = Q_AUTO } },
    rule = { name = "editor", state = "auto", path = "/usr/bin/emacs", priority = 10 }, want = NOK,
    want_out = "/usr/bin/emacs is not registered",
  },
  deb {
    name = "absent, on target",
    exec = { ["update-alternatives --query editor"] = { stdout = Q_AUTO } },
    rule = { name = "editor", path = "/usr/bin/emacs", state = "absent" }, want = OK,
  },
  deb {
    name = "absent, the group does not exist",
    exec = { ["update-alternatives --query editor"] = NO_GROUP },
    rule = { name = "editor", path = "/bin/nano", state = "absent" }, want = OK,
  },
  deb {
    name = "absent, registered",
    exec = { ["update-alternatives --query editor"] = { stdout = Q_AUTO } },
    rule = { name = "editor", path = "/bin/nano", state = "absent" }, want = NOK,
    want_out = "alternatives editor: /bin/nano is registered, target absent",
  },
  deb {
    name = "query fails",
    exec = { ["update-alternatives --query editor"] = { rc = 2, stderr = "update-alternatives: error: cannot stat file '/etc/alternatives/editor': Permission denied\n" } },
    rule = { name = "editor", path = "/bin/nano" }, want = NOK,
    want_out = "Permission denied",
  },
  {
    name = "no tool installed",
    paths = { ["update-alternatives"] = "", alternatives = "" },
    rule = { name = "editor", path = "/bin/nano" }, want = NOK,
    want_out = "neither update-alternatives nor alternatives is installed",
  },
  {
    name = "update-alternatives without the dpkg state and no alternatives: --query",
    paths = { ["update-alternatives"] = "/usr/sbin/update-alternatives", alternatives = "" },
    exec = { ["update-alternatives --query editor"] = { stdout = Q_MANUAL_VIM } },
    rule = { name = "editor", path = "/usr/bin/vim.basic" }, want = OK,
  },

  -- Red Hat, check
  rpm {
    name = "rpm: auto, on target",
    exec = { ["alternatives --display java"] = { stdout = D_AUTO } },
    rule = { name = "java", state = "auto" }, want = OK,
    want_not_ran = { "update-alternatives" },
  },
  rpm {
    name = "rpm: selected in manual mode, on target",
    exec = { ["alternatives --display java"] = { stdout = D_MANUAL } },
    rule = { name = "java", path = J11, priority = 1100, link = "/usr/bin/java" }, want = OK,
  },
  rpm {
    name = "rpm: selected, in auto mode",
    exec = { ["alternatives --display java"] = { stdout = D_AUTO } },
    rule = { name = "java", path = J11 }, want = NOK,
    want_out = J17 .. " is selected in auto mode, target " .. J11 .. " in manual mode",
  },
  rpm {
    name = "rpm: the link of the state file",
    exec = { ["alternatives --display java"] = { stdout = D_AUTO } },
    rule = { name = "java", path = J17, priority = 1700, link = "/usr/local/bin/java", state = "present" }, want = NOK,
    want_out = "registered with the link /usr/bin/java, target /usr/local/bin/java",
  },
  rpm {
    name = "rpm: the group does not exist",
    files = {},
    rule = { name = "java", path = J11, state = "absent" }, want = OK,
    want_not_ran = { "alternatives" },
  },
  rpm {
    name = "rpm: absent, registered",
    exec = { ["alternatives --display java"] = { stdout = D_AUTO } },
    rule = { name = "java", path = J11, state = "absent" }, want = NOK,
  },
  rpm {
    name = "rpm: newer releases, followers and the link printed",
    files = { ["/var/lib/alternatives/python3"] = "manual\n/usr/local/bin/python3\n" },
    exec = { ["alternatives --display python3"] = { stdout = D_NEW } },
    rule = { name = "python3", path = "/usr/bin/python3.11", link = "/usr/bin/python3", priority = 3110 }, want = OK,
  },
  rpm {
    name = "rpm: display fails",
    exec = { ["alternatives --display java"] = { rc = 2, stderr = "alternatives: failed to read link /usr/bin/java\n" } },
    rule = { name = "java", path = J11 }, want = NOK,
    want_out = "failed to read link",
  },

  -- invalid rules
  { name = "not a dict", rule = "editor", want = NOK, want_out = "a rule is a dict" },
  { name = "no name", rule = { path = "/bin/nano" }, want = NOK, want_out = "name is mandatory" },
  { name = "an option as a name", rule = { name = "--all", state = "auto" }, want = NOK, want_out = "invalid name" },
  { name = "a path as a name", rule = { name = "../x", state = "auto" }, want = NOK, want_out = "invalid name" },
  { name = "no path nor state", rule = { name = "editor" }, want = NOK, want_out = "path or state is mandatory" },
  { name = "an unknown state", rule = { name = "editor", path = "/bin/nano", state = "manual" }, want = NOK, want_out = "state must be" },
  { name = "a relative path", rule = { name = "editor", path = "nano" }, want = NOK, want_out = "path must be an absolute path" },
  { name = "a path with a space", rule = { name = "editor", path = "/bin/na no" }, want = NOK, want_out = "path must be an absolute path" },
  { name = "a path with dots", rule = { name = "editor", path = "/usr/../bin/nano" }, want = NOK, want_out = "path must be an absolute path" },
  { name = "a relative link", rule = { name = "editor", path = "/bin/nano", link = "editor" }, want = NOK, want_out = "link must be" },
  { name = "a decimal priority", rule = { name = "editor", path = "/bin/nano", priority = 1.5 }, want = NOK, want_out = "priority must be an integer" },
  { name = "a word as priority", rule = { name = "editor", path = "/bin/nano", priority = "high" }, want = NOK, want_out = "priority must be an integer" },
  { name = "selected without path", rule = { name = "editor", state = "selected" }, want = NOK, want_out = "path is mandatory for state selected" },
  { name = "absent without path", rule = { name = "editor", state = "absent" }, want = NOK, want_out = "path is mandatory for state absent" },
  { name = "absent with a priority", rule = { name = "editor", path = "/bin/nano", state = "absent", priority = 1 }, want = NOK, want_out = "not for state absent" },
  { name = "present without priority", rule = { name = "editor", path = "/bin/nano", state = "present" }, want = NOK, want_out = "priority is mandatory for state present" },
  { name = "auto with a link, no path", rule = { name = "editor", state = "auto", link = "/usr/bin/editor" }, want = NOK, want_out = "path is mandatory with them" },
  { name = "an unknown argument", rule = { name = "editor", path = "/bin/nano", mode = "manual" }, want = NOK, want_out = "unknown argument mode" },
  { name = "slaves", rule = { name = "editor", path = "/bin/nano", slaves = {} }, want = NOK, want_out = "slaves is not supported" },
  {
    name = "two selections of a group",
    rules = { { name = "editor", path = "/bin/nano" }, { name = "editor", path = "/usr/bin/vim.basic" } },
    want = NOK, want_out = "the group editor is set to /bin/nano by another rule",
  },
  {
    name = "selected and auto of a group",
    rules = { { name = "editor", path = "/bin/nano" }, { name = "editor", state = "auto" } },
    want = NOK, want_out = "set to /bin/nano by another rule",
  },
  {
    name = "a path present and absent",
    rules = { { name = "editor", path = "/bin/nano", priority = 40, state = "present" }, { name = "editor", path = "/bin/nano", state = "absent" } },
    want = NOK, want_out = "/bin/nano is set present and absent in the group editor",
  },
  deb {
    name = "a path present and selected agree",
    exec = { ["update-alternatives --query editor"] = { stdout = Q_MANUAL_VIM } },
    rules = { { name = "editor", path = "/bin/nano", priority = 40, state = "present" }, { name = "editor", path = "/usr/bin/vim.basic" } },
    want = OK,
  },

  -- fix
  fix(deb {
    name = "fix selects a registered path",
    exec = {
      ["update-alternatives --query editor"] = { { stdout = Q_AUTO }, { stdout = Q_MANUAL_NANO } },
      ["update-alternatives --set editor /bin/nano"] = { stdout = "update-alternatives: using /bin/nano to provide /usr/bin/editor (editor) in manual mode\n" },
    },
    rule = { name = "editor", path = "/bin/nano" }, want = OK,
    want_ran = { "update-alternatives --set editor /bin/nano" },
    want_not_ran = { "update-alternatives --install" },
  }),
  fix(deb {
    name = "fix registers then selects, the link of the group",
    exec = {
      ["update-alternatives --query editor"] = { stdout = Q_AUTO },
      ["update-alternatives --install /usr/bin/editor editor /usr/bin/emacs 10"] = {},
      ["update-alternatives --set editor /usr/bin/emacs"] = {},
    },
    rule = { name = "editor", path = "/usr/bin/emacs", priority = 10 }, want = OK,
    want_ran = { "update-alternatives --install /usr/bin/editor editor /usr/bin/emacs 10", "update-alternatives --set editor /usr/bin/emacs" },
  }),
  fix(deb {
    name = "fix creates a group",
    exec = {
      ["update-alternatives --query editor"] = NO_GROUP,
      ["update-alternatives --install /usr/bin/editor editor /bin/nano 40"] = {},
    },
    rule = { name = "editor", path = "/bin/nano", priority = 40, link = "/usr/bin/editor", state = "present" }, want = OK,
    want_ran = { "update-alternatives --install /usr/bin/editor editor /bin/nano 40" },
    want_not_ran = { "update-alternatives --set" },
  }),
  fix(deb {
    name = "fix can't register without a link",
    exec = { ["update-alternatives --query editor"] = NO_GROUP },
    rule = { name = "editor", path = "/bin/nano", priority = 40, state = "present" }, want = NOK,
    want_out = "/bin/nano can't be registered: link and priority are needed",
    want_not_ran = { "update-alternatives --install" },
  }),
  fix(deb {
    name = "fix can't register without a priority",
    exec = { ["update-alternatives --query editor"] = { stdout = Q_AUTO } },
    rule = { name = "editor", path = "/usr/bin/emacs" }, want = NOK,
    want_out = "can't be registered",
    want_not_ran = { "update-alternatives --install", "update-alternatives --set" },
  }),
  fix(deb {
    name = "fix registers a new link, the priority kept",
    exec = {
      ["update-alternatives --query editor"] = { stdout = Q_AUTO },
      ["update-alternatives --install /usr/local/bin/editor editor /bin/nano 40"] = {},
    },
    rule = { name = "editor", path = "/bin/nano", link = "/usr/local/bin/editor", state = "auto" }, want = OK,
    want_ran = { "update-alternatives --install /usr/local/bin/editor editor /bin/nano 40" },
    want_not_ran = { "update-alternatives --auto" },
  }),
  fix(deb {
    name = "fix changes a priority",
    exec = {
      ["update-alternatives --query editor"] = { stdout = Q_AUTO },
      ["update-alternatives --install /usr/bin/editor editor /bin/nano 60"] = {},
    },
    rule = { name = "editor", path = "/bin/nano", priority = 60, state = "present" }, want = OK,
    want_ran = { "update-alternatives --install /usr/bin/editor editor /bin/nano 60" },
  }),
  fix(deb {
    name = "fix sets the auto mode",
    exec = {
      ["update-alternatives --query editor"] = { stdout = Q_MANUAL_NANO },
      ["update-alternatives --auto editor"] = {},
    },
    rule = { name = "editor", state = "auto" }, want = OK,
    want_ran = { "update-alternatives --auto editor" },
  }),
  fix(deb {
    name = "fix can't set the auto mode of no group",
    exec = { ["update-alternatives --query editor"] = NO_GROUP },
    rule = { name = "editor", state = "auto" }, want = NOK,
    want_out = "the group does not exist",
    want_not_ran = { "update-alternatives --auto" },
  }),
  fix(deb {
    name = "fix unregisters a path",
    exec = {
      ["update-alternatives --query editor"] = { stdout = Q_AUTO },
      ["update-alternatives --remove editor /bin/nano"] = {},
    },
    rule = { name = "editor", path = "/bin/nano", state = "absent" }, want = OK,
    want_ran = { "update-alternatives --remove editor /bin/nano" },
  }),
  fix(deb {
    name = "fix on target changes nothing",
    exec = { ["update-alternatives --query editor"] = { stdout = Q_MANUAL_VIM } },
    rule = { name = "editor", path = "/usr/bin/vim.basic", priority = 50 }, want = OK,
    want_not_ran = { "update-alternatives --set", "update-alternatives --install" },
  }),
  fix(deb {
    name = "fix fails",
    exec = {
      ["update-alternatives --query editor"] = { stdout = Q_AUTO },
      ["update-alternatives --install /usr/bin/editor editor /usr/bin/emacs 10"] = { rc = 2, stderr = "update-alternatives: error: alternative path /usr/bin/emacs doesn't exist\n" },
    },
    rule = { name = "editor", path = "/usr/bin/emacs", priority = 10 }, want = NOK,
    want_out = "alternative path /usr/bin/emacs doesn't exist",
    want_not_ran = { "update-alternatives --set" },
  }),
  fix(rpm {
    name = "rpm: fix selects",
    exec = {
      ["alternatives --display java"] = { stdout = D_AUTO },
      ["alternatives --set java " .. J11] = {},
    },
    rule = { name = "java", path = J11 }, want = OK,
    want_ran = { "alternatives --set java " .. J11 },
    want_not_ran = { "update-alternatives" },
  }),
  fix(rpm {
    name = "rpm: fix registers with the link of the state file, then selects",
    exec = {
      ["alternatives --display java"] = { stdout = D_AUTO },
      ["alternatives --install /usr/bin/java java " .. J21 .. " 2100"] = {},
      ["alternatives --set java " .. J21] = {},
    },
    rule = { name = "java", path = J21, priority = 2100 }, want = OK,
    want_ran = { "alternatives --install /usr/bin/java java " .. J21 .. " 2100", "alternatives --set java " .. J21 },
  }),
  fix(rpm {
    name = "rpm: fix sets the auto mode",
    exec = {
      ["alternatives --display java"] = { stdout = D_MANUAL },
      ["alternatives --auto java"] = {},
    },
    rule = { name = "java", state = "auto" }, want = OK,
    want_ran = { "alternatives --auto java" },
  }),
  fix(rpm {
    name = "rpm: fix unregisters",
    exec = {
      ["alternatives --display java"] = { stdout = D_MANUAL },
      ["alternatives --remove java " .. J17] = {},
    },
    rule = { name = "java", path = J17, state = "absent" }, want = OK,
    want_ran = { "alternatives --remove java " .. J17 },
  }),
}

return obj
