-- keyval_with_fpath: the keys of a "key value" configuration file, as
-- sshd_config, ssh_config or ntp.conf, the path of the file in the rule.
local keyval = require("keyval")
local text = require("text")
local ops = require("ops")

local obj = {
  class = "keyval_with_fpath",
  prefix = "OSVC_COMP_KEYVAL_",
  description = [[
* Setup and verify keys in "key value" formatted configuration file.
* Example files: sshd_config, ssh_config, ntp.conf, ...
* A key one rule sets (=, IN, and >= or <=) has one value: set once, on target
* A key several = or IN rules set has as many lines, one at least on target
* A key holding a list, as the server lines of ntp.conf, needs a rule a value: a single rule leaves one line of the key
* The > and < operators are strict: a fix sets the target plus or minus one
* A separator other than blanks, as "=", splits a line at its first occurrence, the blanks around trimmed
]],
  example = {
    path = "/etc/ssh/sshd_config",
    keys = {
      { key = "PermitRootLogin", op = "=", value = "yes" },
      { key = "PermitRootLogin", op = "reset", value = "" },
    },
  },
  form = {
    desc = "A rule to set a list of parameters in simple keyword/value configuration file format. Current values can be checked as set or unset, or superior/inferior to their target value. A key one rule sets is expected once: a fix replaces the value of its first line and removes the others, as sshd reads the first one. A key several '=' or 'IN' rules set is a list: a fix appends the values not found. A key added goes before the first Match block (and Host block of an ssh_config), where it applies to all. The 'reset' operator keeps as many lines of a key as rules set it.",
    inputs = {
      { id = "path", label = "Path", type = "string", mandatory = true,
        help = "The path of the configuration file." },
      { id = "separator", label = "Separator", type = "string", default = " ",
        help = "The separator of a key and its value. Blanks by default, any number of spaces or tabs. Another separator, as '=', splits a line at its first occurrence, the blanks around trimmed, and a fix writes the key, the separator and the value." },
      { id = "keys", label = "Keys", type = "list of dict", mandatory = true,
        help = "The keys of the configuration file.",
        inputs = {
          { id = "key", label = "Key", type = "string", mandatory = true, display_mode_trim = 64 },
          { id = "op", label = "Comparison operator", type = "string", mandatory = true, default = "=",
            candidates = { "reset", "unset", "=", ">=", "<=", ">", "<", "IN" },
            help = "The comparison operator to use to check the parameter current value. The 'reset' operator can be used to avoid duplicate occurrence of the same keyword (insert a key reset after the last key set to mark any additional key found in the original file to be removed). The IN operator verifies the current value is one of the target list member. On fix, if the check is in error, it sets the first target list member. A \"IN\" operator value must be a JSON formatted list. The > and < operators are strict: a fix sets the target plus or minus one." },
          { id = "value", label = "Value", type = "string or integer", mandatory = true,
            help = "The configuration file parameter target value." },
        },
      },
    },
  },
}

local SET_OPS = { ["="] = true, [">="] = true, ["<="] = true, [">"] = true, ["<"] = true, IN = true }

-- The state of a run, built by validate from all the rules: for each path,
-- in their order, each key: whether it is set or unset, invalid when both,
-- the values the set rules give, how many of them are = or IN rules,
-- whether a rule resets it.
local paths, files = {}, {}

-- The separators of the paths, nil for blanks.
local seps = {}

-- parse returns the key and the value of a line of the file, nil for a
-- blank or a comment line, or a line without the separator.
local function parse(path, line)
  local sep = seps[path]
  if sep == nil then return keyval.parse(line) end
  local s = line:gsub("^%s+", "")
  if s == "" or s:sub(1, 1) == "#" then return nil end
  local i = s:find(sep, 1, true)
  if i == nil then return nil end
  return text.trim(s:sub(1, i - 1)), text.trim(s:sub(i + #sep))
end

-- values returns the values of the lines of the key, in their order.
local function values_of(path, content, key)
  local l = {}
  for _, line in ipairs(text.lines(content)) do
    local k, v = parse(path, line)
    if k == key and v ~= nil then l[#l + 1] = v end
  end
  return l
end

-- edit returns the content with each line of the key replaced by what
-- fn(n) returns, n counting the lines of the key from 1, the line removed
-- for nil.
local function edit(path, content, key, fn)
  local out, n = {}, 0
  for _, line in ipairs(text.lines(content)) do
    if parse(path, line) == key then
      n = n + 1
      line = fn(n)
    end
    if line ~= nil then out[#out + 1] = line end
  end
  return text.join(out)
end

-- kvline returns the line of a key and its value.
local function kvline(path, key, value)
  return key .. (seps[path] or " ") .. value
end

local function merge(a, b)
  if a == nil then return b end
  if b == nil then return a end
  if a == NOK or b == NOK then return NOK end
  if a == OK or b == OK then return OK end
  return NA
end

-- separator returns the separator of the rule, nil for blanks.
local function separator(rule)
  local s = rule.separator
  if type(s) ~= "string" or s == "" or s:find("^[ \t]+$") then return nil end
  return s
end

local function op(k)
  if k.op == nil or k.op == "" then return "=" end
  return k.op
end

local function scalar(v) return type(v) == "string" or type(v) == "number" end

local function entry(path, key)
  local f = files[path]
  if f == nil then
    f = { keys = {}, resets = {} }
    files[path] = f
    paths[#paths + 1] = path
  end
  local e = f.keys[key]
  if e == nil then
    e = { sets = {}, lists = 0 }
    f.keys[key] = e
  end
  return e, f
end

local function invalid_key(k)
  local o = op(k)
  if type(k.key) ~= "string" or k.key == "" then return "key should be in the dict" end
  if k.key:find("%s") then return "the key holds a blank: " .. string.format("%q", k.key) end
  if k.value == nil and SET_OPS[o] then return "value should be set in the dict" end
  if not (o == "reset" or o == "unset" or SET_OPS[o]) then return "op should be in: reset, unset, =, >=, <=, >, <, IN" end
  if o ~= "unset" then
    if o == "IN" then
      if type(k.value) ~= "table" then return "value should be a list" end
      if #k.value == 0 then return "list should not be empty" end
      for _, v in ipairs(k.value) do
        if not scalar(v) then return "the values in value should be string or int" end
        if type(v) == "string" and v:find("[\r\n]") then return "a value holds a line break" end
      end
    elseif not scalar(k.value) then
      return "value should be an int or a string"
    elseif type(k.value) == "string" and k.value:find("[\r\n]") then
      return "the value holds a line break"
    end
  end
  if ops.ORDER[o] and ops.integer(k.value) == nil then
    return "can't use >=, <=, > and < if the value is not an int"
  end
  return nil
end

function obj.validate(rule)
  if type(rule) ~= "table" then return "a rule is a dict" end
  if type(rule.path) ~= "string" or rule.path == "" then return "path should be in the dict" end
  if rule.separator ~= nil and (type(rule.separator) ~= "string" or rule.separator:find("[\r\n]")) then
    return "separator should be a string"
  end
  local sep = separator(rule)
  if seps[rule.path] ~= nil and seps[rule.path] ~= sep then
    return string.format("the rules of %s have different separators", rule.path)
  end
  seps[rule.path] = sep
  if rule.keys ~= nil and type(rule.keys) ~= "table" then return "keys should be a list of dict" end
  for _, k in ipairs(rule.keys or {}) do
    if type(k) ~= "table" then return "keys should be a list of dict" end
    local err = invalid_key(k)
    if err ~= nil then return err end
  end
  for _, k in ipairs(rule.keys or {}) do
    local e, f = entry(rule.path, k.key)
    local o, was = op(k), e.state
    if o == "reset" then
      if not e.reset then
        e.reset = true
        f.resets[#f.resets + 1] = k.key
      end
    elseif o == "unset" then
      if e.state == "set" then e.state = "invalid" elseif e.state ~= "invalid" then e.state = "unset" end
    else
      if e.state == "unset" then e.state = "invalid" elseif e.state ~= "invalid" then e.state = "set" end
      -- the value a reset writes: the first member of a list
      if o == "IN" then
        e.sets[#e.sets + 1] = k.value[1]
      elseif ops.ORDER[o] then
        e.sets[#e.sets + 1] = ops.bound(o, ops.integer(k.value))
      else
        e.sets[#e.sets + 1] = k.value
      end
      if o == "=" or o == "IN" then e.lists = e.lists + 1 end
    end
    if e.state == "invalid" and was ~= "invalid" then
      log.err("the key %s generate some conflicts (asking for a comparison operator and unset at the same time) the key is now blacklisted", k.key)
    end
  end
end

-- load returns the content of the file, nil when it does not exist or
-- can't be read.
local function load(path)
  if fs.stat(path) == nil then
    log.err("the file %s does not exist", path)
    return nil
  end
  local content, err = fs.read(path)
  if content == nil then
    log.err("%s", err)
    return nil
  end
  return content
end

local function int(v)
  if v < 0 then v = math.ceil(v) else v = math.floor(v) end
  return string.format("%d", v)
end

local function list(values)
  local l = {}
  for _, v in ipairs(values) do l[#l + 1] = keyval.format(v) end
  return "[" .. table.concat(l, " ") .. "]"
end

-- matches returns whether a value of the file is the target v.
local function matches(v, value)
  if type(v) == "number" then return keyval.number(value) == v end
  return v == value
end

local function on_target(k, values)
  local o = op(k)
  for _, value in ipairs(values) do
    if o == "=" and matches(k.value, value) then return true end
    if o == "IN" then
      for _, v in ipairs(k.value) do
        if matches(v, value) then return true end
      end
    end
    local n = keyval.number(value)
    if n ~= nil and ops.ORDER[o] and ops.compare(o, n, ops.integer(k.value)) then return true end
  end
  return false
end

-- single tells a key has one value: no rule resets it, and one = or IN
-- rule at most sets it, with >= and <= bounds maybe. Such a key is set
-- once, as sshd reads the first line of a key and other programs the last
-- one: a fix replaces the first line and removes the others. A key several
-- = or IN rules set is a list, as the HostKey of sshd: a fix appends.
local function single(e)
  return e ~= nil and not e.reset and e.lists <= 1
end

-- block returns whether a line opens a block its keys apply to alone: a
-- Match of sshd_config or ssh_config, a Host of ssh_config.
local function block(path, line)
  if seps[path] ~= nil then return false end
  local k = keyval.parse(line)
  if k == nil then return false end
  k = k:lower()
  if k == "match" then return true end
  return k == "host" and path:match("ssh_config[^/]*$") ~= nil
end

-- add returns the content with the line of a key added: before the first
-- block, where it applies to all, at the end of a file without one.
local function add(path, content, line)
  local out, done = {}, false
  local lines = text.lines(content)
  for _, l in ipairs(lines) do
    if not done and block(path, l) then
      out[#out + 1] = line
      done = true
    end
    out[#out + 1] = l
  end
  if not done then return keyval.append(content, line) end
  return text.join(out)
end

-- set_once returns the content with the key set once: its first line
-- holding value, the others removed, the line added if none.
local function set_once(path, content, key, value)
  local found = false
  local new = edit(path, content, key, function(n)
    if n > 1 then return nil end
    found = true
    if value == nil then return nil end
    return kvline(path, key, value)
  end)
  if found then return new, true end
  return add(path, content, kvline(path, key, value)), false
end

-- check_key returns whether the key of the file is on target, its state
-- logged when verbose. A key of one value (once) is on target set once.
local function check_key(path, content, k, verbose, once)
  local info, err = log.info, log.err
  if not verbose then
    info = function() end
    err = info
  end
  local values = values_of(path, content, k.key)
  local o = op(k)
  if o == "unset" then
    if #values > 0 then
      err("%s: %s is set and should not be set", path, k.key)
      return NOK
    end
    info("%s: %s is not set and should not be set", path, k.key)
    return OK
  end
  if #values < 1 then
    err("%s: %s is unset and should be set", path, k.key)
    return NOK
  end
  if once and #values > 1 then
    err("%s: %s is set %d times: %s, and should be set once", path, k.key, #values, list(values))
    return NOK
  end
  local target
  if o == "=" then
    target = "equal to " .. (type(k.value) == "number" and int(k.value) or k.value)
  elseif ops.ORDER[o] then
    target = ops.words(o) .. " " .. int(ops.integer(k.value))
  else
    target = "in " .. list(k.value)
  end
  local msg = string.format("%s: %s has the following values: %s and one of these values should be %s",
    path, k.key, list(values), target)
  if on_target(k, values) then
    info("%s", msg)
    return OK
  end
  err("%s", msg)
  return NOK
end

-- keys returns the keys of the rule a check or a fix handles: not the
-- resets, done after all the rules, nor the blacklisted ones.
local function keys(rule)
  local l = {}
  for _, k in ipairs(rule.keys or {}) do
    local e = files[rule.path].keys[k.key]
    if op(k) ~= "reset" and e.state ~= "invalid" then l[#l + 1] = k end
  end
  return l
end

local function once(rule, k)
  return op(k) ~= "unset" and single(files[rule.path].keys[k.key])
end

function obj.check(rule)
  local content = load(rule.path)
  if content == nil then return NOK end
  local ret = OK
  for _, k in ipairs(keys(rule)) do
    ret = merge(ret, check_key(rule.path, content, k, true, once(rule, k)))
  end
  return ret
end

function obj.fixable(rule)
  return NA
end

function obj.fix(rule)
  if load(rule.path) == nil then return NOK end
  for _, k in ipairs(keys(rule)) do
    local content = load(rule.path)
    if content == nil then return NOK end
    local one = once(rule, k)
    if check_key(rule.path, content, k, false, one) ~= OK then
      if op(k) == "unset" then
        fs.write(rule.path, (edit(rule.path, content, k.key, function() return nil end)))
        log.info("unset the key %s in file %s", k.key, rule.path)
      elseif one and #values_of(rule.path, content, k.key) > 1 and on_target(k, { values_of(rule.path, content, k.key)[1] }) then
        -- the first line, the one read, on target: the others go
        local values = values_of(rule.path, content, k.key)
        fs.write(rule.path, (set_once(rule.path, content, k.key, values[1])))
        log.info("removing the %d other lines of the key %s in file %s", #values - 1, k.key, rule.path)
      else
        local value = k.value
        if op(k) == "IN" then value = value[1] end
        if ops.ORDER[op(k)] then value = ops.bound(op(k), ops.integer(value)) end
        value = keyval.format(value)
        if one then
          local new, replaced = set_once(rule.path, content, k.key, value)
          fs.write(rule.path, new)
          if replaced then
            log.info("setting the key %s to %s in file %s", k.key, value, rule.path)
          else
            log.info("adding the key %s with value %s in file %s", k.key, value, rule.path)
          end
        else
          fs.write(rule.path, add(rule.path, content, kvline(rule.path, k.key, value)))
          log.info("adding the key %s with value %s in file %s", k.key, value, rule.path)
        end
      end
    end
  end
  return OK
end

-- reset checks, or fixes, that a key is set as many times as rules set
-- it: a fix writes the values of the rules on the lines of the key, in
-- their order, and removes the lines left.
local function reset(path, key, e, action)
  local content = fs.read(path)
  if content == nil then return NOK end
  local n = #values_of(path, content, key)
  if n == #e.sets then
    if action == "check" then log.info("%s: %s is set %d times, on target", path, key, n) end
    return OK
  end
  if action == "check" then
    log.err("%s: %s is set %d times, should be set %d times", path, key, n, #e.sets)
    return NOK
  end
  local new = edit(path, content, key, function(i)
    if i > #e.sets then return nil end
    return kvline(path, key, keyval.format(e.sets[i]))
  end)
  fs.write(path, new)
  log.info("reset all the old values of the key %s", key)
  return OK
end

-- finish checks or fixes the resets, after all the rules set their keys.
function obj.finish(action)
  if action ~= "check" and action ~= "fix" then return nil end
  local ret
  for _, path in ipairs(paths) do
    local f = files[path]
    for _, key in ipairs(f.resets) do
      local e = f.keys[key]
      if e.state ~= "invalid" then ret = merge(ret, reset(path, key, e, action)) end
    end
  end
  return ret
end

-- The fixtures of the tests.
local CONF = "/etc/ssh/sshd_config"
local HEAD = "# Expect .ssh/authorized_keys2 to be disregarded by default in future.\n" ..
  "#AuthorizedKeysFile\t.ssh/authorized_keys .ssh/authorized_keys2\n\n" ..
  "# To disable tunneled clear text passwords, change to no here!\n#PasswordAuthentication yes\n\n"
local GOLDEN = HEAD .. "UsePAM yes\nPort 22\n# Set this to 'yes' to enable PAM authentication\nUsePAM yes\nUsePAM no\n"
local NO_PAM = HEAD .. "Port 22\n# Set this to 'yes' to enable PAM authentication\n"

local function rule(keys) return { path = CONF, keys = keys } end

obj.tests = {
  {
    name = "historical form: the dict, a default blank separator, the keys of the embedded form",
    files = { [CONF] = "Port 22\nUsePAM yes\n" },
    env = { OSVC_COMP_KEYVAL_1 = '{"path": "/etc/ssh/sshd_config", "separator": " ", "keys": ' ..
      '[{"key": "Port", "op": "=", "value": 22}, {"key": "UsePAM", "op": "=", "value": "yes"}, ' ..
      '{"key": "PermitRootLogin", "op": "unset", "value": 0}]}' },
    want = OK,
  },
  {
    name = "historical form: > is strict",
    files = { [CONF] = "Port 22\n" },
    rules = {
      rule({ { key = "Port", op = ">", value = 21 } }),
    },
    want = OK, want_out = "should be greater than 21",
  },
  {
    name = "historical form: > equal is off target",
    files = { [CONF] = "Port 22\n" },
    rule = rule({ { key = "Port", op = ">", value = 22 } }), want = NOK,
    want_out = "should be greater than 22",
  },
  {
    name = "historical form: < is strict",
    files = { [CONF] = "MaxAuthTries 6\n" },
    rule = rule({ { key = "MaxAuthTries", op = "<", value = 6 } }), want = NOK,
    want_out = "should be less than 6",
  },
  {
    name = "historical form: fix of > and < sets the bound plus or minus one",
    action = "fix",
    files = { [CONF] = "Port 22\nMaxAuthTries 6\n" },
    rule = rule({ { key = "Port", op = ">", value = 1024 }, { key = "MaxAuthTries", op = "<", value = 4 } }),
    want = OK, want_files = { [CONF] = "Port 1025\nMaxAuthTries 3\n" },
  },
  {
    name = "historical form: fix of > on target changes nothing",
    action = "fix",
    files = { [CONF] = "Port 2222\n" },
    rule = rule({ { key = "Port", op = ">", value = 1024 } }),
    want = OK, want_files = { [CONF] = "Port 2222\n" },
  },
  {
    name = "historical form: a negative bound written as a string",
    files = { [CONF] = "Offset -3\n" },
    rule = rule({ { key = "Offset", op = "<", value = "-1" } }), want = OK,
  },
  {
    name = "historical form: a > reset writes the bound",
    action = "fix",
    files = { [CONF] = "Port 22\nPort 23\n" },
    rule = rule({ { key = "Port", op = ">", value = 1024 }, { key = "Port", op = "reset", value = 0 } }),
    want = OK, want_files = { [CONF] = "Port 1025\n" },
  },
  {
    name = "historical form: a = separator, on target",
    files = { ["/etc/default/x"] = "# c\nENABLED = yes\nCOUNT=3\n" },
    rule = { path = "/etc/default/x", separator = "=", keys = {
      { key = "ENABLED", op = "=", value = "yes" }, { key = "COUNT", op = ">", value = 2 } } },
    want = OK,
  },
  {
    name = "historical form: a = separator, off target",
    files = { ["/etc/default/x"] = "ENABLED=no\n" },
    rule = { path = "/etc/default/x", separator = "=", keys = { { key = "ENABLED", op = "=", value = "yes" } } },
    want = NOK, want_out = "ENABLED has the following values: [no]",
  },
  {
    name = "historical form: fix with a = separator sets, adds and unsets",
    action = "fix",
    files = { ["/etc/default/x"] = "# c\nENABLED = no\nOLD=1\nMatch=x\n" },
    rule = { path = "/etc/default/x", separator = "=", keys = {
      { key = "ENABLED", op = "=", value = "yes" }, { key = "COUNT", op = "=", value = 3 },
      { key = "OLD", op = "unset", value = "" } } },
    want = OK, want_files = { ["/etc/default/x"] = "# c\nENABLED=yes\nMatch=x\nCOUNT=3\n" },
  },
  {
    name = "historical form: fix with a = separator, then on target",
    action = "fix",
    files = { ["/etc/default/x"] = "ENABLED=yes\n" },
    rule = { path = "/etc/default/x", separator = "=", keys = { { key = "ENABLED", op = "=", value = "yes" } } },
    want = OK, want_files = { ["/etc/default/x"] = "ENABLED=yes\n" },
  },
  {
    name = "historical form: a = separator reset",
    action = "fix",
    files = { ["/etc/default/x"] = "A=1\nA=2\nA=3\n" },
    rule = { path = "/etc/default/x", separator = "=", keys = {
      { key = "A", op = "=", value = 1 }, { key = "A", op = "=", value = 2 }, { key = "A", op = "reset", value = 0 } } },
    want = OK, want_files = { ["/etc/default/x"] = "A=1\nA=2\n" },
  },
  {
    name = "a tab separator is blanks",
    files = { [CONF] = "Port\t22\n" },
    rule = { path = CONF, separator = "\t", keys = { { key = "Port", op = "=", value = 22 } } },
    want = OK,
  },
  {
    name = "two separators for a file are refused",
    files = { ["/etc/default/x"] = "A=1\n" },
    rules = {
      { path = "/etc/default/x", separator = "=", keys = { { key = "A", op = "=", value = 1 } } },
      { path = "/etc/default/x", separator = ":", keys = { { key = "B", op = "=", value = 1 } } },
    },
    want = NOK, want_out = "have different separators",
  },
  {
    name = "a value equal",
    files = { [CONF] = NO_PAM .. "UsePAM yes\n" },
    rule = rule({ { key = "UsePAM", op = "=", value = "yes" } }), want = OK,
    want_out = "/etc/ssh/sshd_config: UsePAM has the following values: [yes] and one of these values should be equal to yes",
  },
  {
    name = "a key of one value set three times",
    files = { [CONF] = GOLDEN },
    rule = rule({ { key = "UsePAM", op = "=", value = "yes" } }), want = NOK,
    want_out = "UsePAM is set 3 times: [yes yes no], and should be set once",
  },
  {
    name = "sshd reads the first line: a later line on target is not enough",
    files = { [CONF] = "PermitRootLogin yes\nPort 22\nPermitRootLogin no\n" },
    rule = rule({ { key = "PermitRootLogin", op = "=", value = "no" } }), want = NOK,
    want_out = "PermitRootLogin is set 2 times",
  },
  {
    name = "a list: several = rules, one line on target each",
    files = { [CONF] = GOLDEN },
    rule = rule({ { key = "UsePAM", op = "=", value = "yes" }, { key = "UsePAM", op = "=", value = "no" } }),
    want = OK,
    want_out = "UsePAM has the following values: [yes yes no] and one of these values should be equal to no",
  },
  {
    name = "a value not equal",
    files = { [CONF] = GOLDEN },
    rule = rule({ { key = "UsePAM", op = "=", value = "bipbop" } }), want = NOK,
  },
  {
    name = "the op defaults to =, an integer value",
    files = { [CONF] = GOLDEN },
    rule = rule({ { key = "Port", value = 22 } }), want = OK,
    want_out = "should be equal to 22",
  },
  {
    name = "greater or equal, on target",
    files = { [CONF] = GOLDEN },
    rule = rule({ { key = "Port", op = ">=", value = 21 }, { key = "Port", op = "<=", value = 23 } }), want = OK,
  },
  {
    name = "greater or equal, off target",
    files = { [CONF] = GOLDEN },
    rule = rule({ { key = "Port", op = ">=", value = 23 } }), want = NOK,
    want_out = "should be greater than or equal to 23",
  },
  {
    name = "less or equal, off target",
    files = { [CONF] = GOLDEN },
    rule = rule({ { key = "Port", op = "<=", value = 20 } }), want = NOK,
    want_out = "should be less than or equal to 20",
  },
  {
    name = "unset, on target and off target",
    files = { [CONF] = GOLDEN },
    rule = rule({ { key = "zooo", op = "unset" }, { key = "UsePAM", op = "unset" } }), want = NOK,
    want_out = { "zooo is not set and should not be set", "UsePAM is set and should not be set" },
  },
  {
    name = "a commented key is not set",
    files = { [CONF] = GOLDEN },
    rule = rule({ { key = "PasswordAuthentication", op = "unset" }, { key = "AuthorizedKeysFile", op = "unset" } }),
    want = OK,
  },
  {
    name = "IN, on target",
    files = { [CONF] = GOLDEN },
    rule = rule({ { key = "Port", op = "IN", value = { 64, "zozzo", 22, "lili" } } }), want = OK,
    want_out = "should be in [64 zozzo 22 lili]",
  },
  {
    name = "IN, off target",
    files = { [CONF] = GOLDEN },
    rule = rule({ { key = "Port", op = "IN", value = { 64, "zozzo", 28, "lili" } } }), want = NOK,
  },
  {
    name = "a key not set",
    files = { [CONF] = GOLDEN },
    rule = rule({ { key = "PermitRootLogin", op = "=", value = "no" } }), want = NOK,
    want_out = "PermitRootLogin is unset and should be set",
  },
  {
    name = "a key set by tabs or indented",
    files = { [CONF] = "Port\t22\n  UsePAM   yes  \n" },
    rule = rule({ { key = "Port", op = "=", value = 22 }, { key = "UsePAM", op = "=", value = "yes" } }), want = OK,
  },
  {
    name = "reset, as many values as rules",
    files = { [CONF] = GOLDEN },
    rule = rule({
      { key = "UsePAM", op = "=", value = "yes" }, { key = "UsePAM", op = "IN", value = { "yes", "no" } },
      { key = "UsePAM", op = "=", value = "no" }, { key = "UsePAM", op = "reset", value = "" },
    }),
    want = OK, want_out = "UsePAM is set 3 times, on target",
  },
  {
    name = "reset, more values than rules",
    files = { [CONF] = GOLDEN },
    rule = rule({ { key = "UsePAM", op = "=", value = "yes" }, { key = "UsePAM", op = "reset", value = "" } }),
    want = NOK, want_out = "UsePAM is set 3 times, should be set 1 times",
  },
  {
    name = "reset counts the rules of other rules of the file",
    files = { [CONF] = GOLDEN },
    rules = {
      rule({ { key = "UsePAM", op = "reset", value = "" } }),
      rule({ { key = "UsePAM", op = "=", value = "yes" }, { key = "UsePAM", op = "=", value = "no" } }),
      rule({ { key = "UsePAM", op = "=", value = "yes" } }),
    },
    want = OK,
  },
  {
    name = "the file does not exist",
    rule = rule({ { key = "UsePAM", op = "=", value = "yes" } }), want = NOK,
    want_out = "the file /etc/ssh/sshd_config does not exist",
  },
  {
    name = "a key set and unset is blacklisted",
    files = { [CONF] = GOLDEN },
    rule = rule({
      { key = "UsePAM", op = "=", value = "bipbop" }, { key = "UsePAM", op = "unset", value = "test2" },
      { key = "Port", op = "=", value = 22 },
    }),
    want = OK, want_out = "the key UsePAM generate some conflicts",
  },
  {
    name = "no path",
    rule = { keys = { { key = "UsePAM", op = "=", value = "yes" } } }, want = NOK,
    want_out = "path should be in the dict",
  },
  {
    name = "no key, and an invalid rule runs none",
    files = { [CONF] = GOLDEN },
    rules = { rule({ { key = "UsePAM", op = "=", value = "bipbop" } }), rule({ { op = "=", value = "test" } }) },
    want = NOK, want_out = "key should be in the dict",
  },
  {
    name = "no value",
    rule = rule({ { key = "test", op = "=" } }), want = NOK, want_out = "value should be set in the dict",
  },
  {
    name = "an unknown op",
    rule = rule({ { key = "test", op = ">>>>", value = "2" } }), want = NOK, want_out = "op should be in",
  },
  {
    name = "a boolean value",
    rule = rule({ { key = "test", op = "=", value = true } }), want = NOK,
    want_out = "value should be an int or a string",
  },
  {
    name = "a list value with =",
    rule = rule({ { key = "test", op = "=", value = { 2, 4 } } }), want = NOK,
    want_out = "value should be an int or a string",
  },
  {
    name = "a boolean in a list of IN",
    rule = rule({ { key = "test", op = "IN", value = { "2", 4, true } } }), want = NOK,
    want_out = "the values in value should be string or int",
  },
  {
    name = "an empty list of IN",
    rule = rule({ { key = "test", op = "IN", value = {} } }), want = NOK,
    want_out = "list should not be empty",
  },
  {
    name = "a string with <=",
    rule = rule({ { key = "test", op = "<=", value = "laal" } }), want = NOK,
    want_out = "can't use >=, <=, > and < if the value is not an int",
  },
  {
    name = "a value of two lines",
    rule = rule({ { key = "test", op = "=", value = "a\nb" } }), want = NOK,
    want_out = "the value holds a line break",
  },
  {
    name = "fixable is not applicable",
    action = "fixable",
    files = { [CONF] = GOLDEN },
    rule = rule({ { key = "UsePAM", op = "=", value = "no" } }), want = NA,
  },
  {
    name = "fix on target changes nothing",
    action = "fix",
    files = { [CONF] = GOLDEN },
    rule = rule({ { key = "UsePAM", op = "=", value = "no" }, { key = "Port", op = ">=", value = 20 },
                  { key = "Port", op = "<=", value = 30 }, { key = "UsePAM", op = "IN", value = { 40, "no" } },
                  { key = "zooo", op = "unset" } }),
    want = OK, want_files = { [CONF] = GOLDEN },
  },
  {
    name = "fix sets the keys off target in place, mode and owner kept",
    action = "fix",
    files = { [CONF] = { content = GOLDEN, mode = "0600", uid = 0, gid = 42 } },
    rule = rule({ { key = "UsePAM", op = "=", value = "roro" }, { key = "Port", op = ">=", value = 30 },
                  { key = "MaxSessions", op = "IN", value = { 40, "lolo" } } }),
    want = OK,
    want_out = { "setting the key UsePAM to roro in file /etc/ssh/sshd_config",
                 "adding the key MaxSessions with value 40 in file /etc/ssh/sshd_config" },
    want_files = { [CONF] = { content = HEAD .. "UsePAM roro\nPort 30\n# Set this to 'yes' to enable PAM authentication\nMaxSessions 40\n",
                              mode = "0600", gid = 42 } },
  },
  {
    name = "fix replaces the first line sshd reads",
    action = "fix",
    files = { [CONF] = "PermitRootLogin yes\nPort 22\nPermitRootLogin no\n" },
    rule = rule({ { key = "PermitRootLogin", op = "=", value = "no" } }),
    want = OK, want_out = "setting the key PermitRootLogin to no",
    want_files = { [CONF] = "PermitRootLogin no\nPort 22\n" },
  },
  {
    name = "fix of a key on target set twice keeps the first line",
    action = "fix",
    files = { [CONF] = "Port 2222\nUsePAM yes\nPort 22\n" },
    rule = rule({ { key = "Port", op = ">=", value = 1024 } }),
    want = OK, want_files = { [CONF] = "Port 2222\nUsePAM yes\n" },
  },
  {
    name = "fix of bounds: the value set is the bound missed",
    action = "fix",
    files = { [CONF] = "Port 30\n" },
    rule = rule({ { key = "Port", op = ">=", value = 21 }, { key = "Port", op = "<=", value = 23 } }),
    want = OK, want_files = { [CONF] = "Port 23\n" },
  },
  {
    name = "fix adds a key before the first Match block",
    action = "fix",
    files = { [CONF] = "Port 22\nMatch User backup\n  ForceCommand /bin/false\n" },
    rule = rule({ { key = "PermitRootLogin", op = "=", value = "no" } }),
    want = OK,
    want_files = { [CONF] = "Port 22\nPermitRootLogin no\nMatch User backup\n  ForceCommand /bin/false\n" },
  },
  {
    name = "fix adds the values of a list before the first Match block",
    action = "fix",
    files = { [CONF] = "HostKey /etc/ssh/a\nmatch Address 10.0.0.0/8\n  X11Forwarding yes\n" },
    rule = rule({ { key = "HostKey", op = "=", value = "/etc/ssh/a" }, { key = "HostKey", op = "=", value = "/etc/ssh/b" } }),
    want = OK,
    want_files = { [CONF] = "HostKey /etc/ssh/a\nHostKey /etc/ssh/b\nmatch Address 10.0.0.0/8\n  X11Forwarding yes\n" },
  },
  {
    name = "fix adds a key before the first Host block of an ssh_config",
    action = "fix",
    files = { ["/etc/ssh/ssh_config"] = "Host bastion\n  User admin\n" },
    rule = { path = "/etc/ssh/ssh_config", keys = { { key = "HashKnownHosts", op = "=", value = "yes" } } },
    want = OK, want_files = { ["/etc/ssh/ssh_config"] = "HashKnownHosts yes\nHost bastion\n  User admin\n" },
  },
  {
    name = "a Host line of another file is a key",
    action = "fix",
    files = { ["/etc/app.conf"] = "host db1\n" },
    rule = { path = "/etc/app.conf", keys = { { key = "port", op = "=", value = 5432 } } },
    want = OK, want_files = { ["/etc/app.conf"] = "host db1\nport 5432\n" },
  },
  {
    name = "fix sets a file with no last line break",
    action = "fix",
    files = { [CONF] = "UsePAM yes" },
    rule = rule({ { key = "Port", op = "<=", value = 20 } }),
    want = OK, want_files = { [CONF] = "UsePAM yes\nPort 20\n" },
  },
  {
    name = "fix unsets a key",
    action = "fix",
    files = { [CONF] = GOLDEN },
    rule = rule({ { key = "UsePAM", op = "unset" } }),
    want = OK, want_out = "unset the key UsePAM in file /etc/ssh/sshd_config",
    want_files = { [CONF] = NO_PAM },
  },
  {
    name = "fix resets a key no rule sets",
    action = "fix",
    files = { [CONF] = GOLDEN },
    rule = rule({ { key = "UsePAM", op = "reset", value = "" } }),
    want = OK, want_out = "reset all the old values of the key UsePAM",
    want_files = { [CONF] = NO_PAM },
  },
  {
    name = "fix sets the values then resets the others",
    action = "fix",
    files = { [CONF] = GOLDEN },
    rule = rule({ { key = "UsePAM", op = "=", value = "toto" }, { key = "UsePAM", op = ">=", value = 50 },
                  { key = "UsePAM", op = "reset", value = "" } }),
    want = OK,
    want_files = { [CONF] = HEAD .. "UsePAM toto\nPort 22\n# Set this to 'yes' to enable PAM authentication\nUsePAM 50\n" },
  },
  {
    name = "fix with an unset and a reset",
    action = "fix",
    files = { [CONF] = GOLDEN },
    rule = rule({ { key = "UsePAM", op = "unset" }, { key = "UsePAM", op = "reset", value = "" } }),
    want = OK, want_files = { [CONF] = NO_PAM },
  },
  {
    name = "fix with resets around the same value twice",
    action = "fix",
    files = { [CONF] = GOLDEN },
    rule = rule({ { key = "UsePAM", op = "reset", value = "" }, { key = "UsePAM", op = "=", value = 30 },
                  { key = "UsePAM", op = "=", value = 30 }, { key = "UsePAM", op = "reset", value = "" } }),
    want = OK,
    want_files = { [CONF] = HEAD .. "UsePAM 30\nPort 22\n# Set this to 'yes' to enable PAM authentication\nUsePAM 30\n" },
  },
  {
    name = "fix of two files",
    action = "fix",
    files = { [CONF] = "Port 22\n", ["/etc/ntp.conf"] = "server 0.pool.ntp.org\n" },
    rules = {
      rule({ { key = "Port", op = "=", value = 2222 }, { key = "Port", op = "reset", value = "" } }),
      { path = "/etc/ntp.conf", keys = { { key = "server", op = "=", value = "0.pool.ntp.org" },
                                         { key = "server", op = "=", value = "ntp.example.com" } } },
    },
    want = OK,
    want_files = { [CONF] = "Port 2222\n", ["/etc/ntp.conf"] = "server 0.pool.ntp.org\nserver ntp.example.com\n" },
  },
  {
    name = "one rule on a key: the other lines go, a list needs a rule a value",
    action = "fix",
    files = { ["/etc/ntp.conf"] = "server 0.pool.ntp.org\nserver 1.pool.ntp.org\n" },
    rule = { path = "/etc/ntp.conf", keys = { { key = "server", op = "=", value = "ntp.example.com" } } },
    want = OK, want_files = { ["/etc/ntp.conf"] = "server ntp.example.com\n" },
  },
  {
    name = "fix of a file that does not exist",
    action = "fix",
    rule = rule({ { key = "UsePAM", op = "=", value = "yes" } }), want = NOK,
    want_files = { [CONF] = false },
  },
}

return obj
