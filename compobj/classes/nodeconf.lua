-- nodeconf: a keyword of the configuration of the agent of the node, read
-- and changed through om node config.
local om = require("om")
local ops = require("ops")

local obj = {
  class = "nodeconf",
  prefix = "OSVC_COMP_NODECONF_",
  description = [[
* Verify opensvc agent configuration parameter
* The op defaults to =
* The > and < operators are strict: a fix sets an integer target plus or minus one
]],
  example = {
    { key = "node.repopkg", op = "=", value = "ftp://ftp.opensvc.com/opensvc" },
    { key = "node.repocomp", op = "=", value = "ftp://ftp.opensvc.com/compliance" },
  },
  form = {
    desc = "A rule to set a parameter in OpenSVC node.conf configuration file. Used by the 'nodeconf' compliance object.",
    inputs = {
      { id = "key", label = "Key", type = "string", mandatory = true,
        help = "The OpenSVC node.conf parameter to check." },
      { id = "op", label = "Comparison operator", type = "string", mandatory = true, default = "=",
        candidates = { "=", ">=", "<=", ">", "<", "unset" },
        help = "The comparison operator to use to check the parameter value. A fix of > or < sets an integer target plus or minus one, and can't choose a duration or a size." },
      { id = "value", label = "Value", type = "string or integer",
        help = "The OpenSVC node.conf parameter value to check." },
    },
  },
}

local OPS = { ["="] = true, [">="] = true, ["<="] = true, [">"] = true, ["<"] = true, unset = true }

-- norm returns the rule with its op, = by default.
local function norm(rule)
  if rule.op == nil or rule.op == "" then rule.op = "=" end
  return rule
end

-- the first rule of each key, and the keys of conflicting rules: a key
-- both unset and compared is checked and fixed by none of its rules.
local first = {}
local blacklisted = {}

-- value returns the value of the rule as a string, as the configuration
-- holds it: 5 for 5, not 5.0.
local function value(rule)
  local v = rule.value
  if v == nil then return nil end
  if type(v) == "number" and v % 1 == 0 then return string.format("%d", v) end
  return tostring(v)
end

local function aggregate(rule)
  if blacklisted[rule.key] then return end
  local prev = first[rule.key]
  if prev == nil then
    first[rule.key] = rule
    return
  end
  if (rule.op == "unset") ~= (prev.op == "unset") then
    log.err("conflict with the key %s: trying to unset and to compare a value at the same time the key is now blacklisted", rule.key)
    blacklisted[rule.key] = true
  end
end

function obj.validate(rule)
  if type(rule) ~= "table" then return "a rule is a dict" end
  if type(rule.key) ~= "string" or rule.key == "" then return "key is mandatory" end
  -- the key is an operand of om node config update --set key=value
  if rule.key:find("[=%s]") or rule.key:sub(1, 1) == "-" then return "invalid key " .. rule.key end
  rule = norm(rule)
  if not OPS[rule.op] then return "op must be in =, >=, <=, >, <, unset" end
  if rule.value == nil then
    if rule.op ~= "unset" then return "value is mandatory (except if operator is unset)" end
  elseif type(rule.value) ~= "string" and type(rule.value) ~= "number" and type(rule.value) ~= "boolean" then
    return "value must be a string, a number or a boolean"
  elseif type(rule.value) == "string" and rule.value:find("[\r\n]") then
    return "value must hold no line break"
  end
  aggregate(rule)
end

-- evaluate returns the exit code of the rule, and logs why when verbose.
local function evaluate(rule, verbose)
  local info = verbose and log.info or function() end
  local err = verbose and log.err or function() end
  local item, rerr = om.get("node", rule.key, true)
  if rerr ~= nil then
    log.err("read the node configuration: %s", rerr)
    return NOK
  end
  if item == nil then
    if rule.op == "unset" then
      info("the node key %s is unset and should be unset", rule.key)
      return OK
    end
    err("the node key %s is unset and should be set", rule.key)
    return NOK
  end
  if rule.op == "unset" then
    err("the node key %s is set and should be unset", rule.key)
    return NOK
  end
  if om.matches(item, rule.op, value(rule)) then
    info("the rule for the node key %s , operator %s, value %s is respected", rule.key, rule.op, value(rule))
    return OK
  end
  err("the rule for the node key %s , operator %s, value %s is not respected", rule.key, rule.op, value(rule))
  return NOK
end

function obj.check(rule)
  rule = norm(rule)
  if blacklisted[rule.key] then return NA end
  return evaluate(rule, true)
end

function obj.fixable(rule)
  return NA
end

function obj.fix(rule)
  rule = norm(rule)
  if blacklisted[rule.key] then return NA end
  if evaluate(rule, false) == OK then return OK end
  if rule.op == "unset" then
    local ok, err = om.update("node", nil, { rule.key })
    if not ok then
      log.err("error when trying to unset for the rule %s: %s", rule.key, err)
      return NOK
    end
    log.info("unset the node key %s", rule.key)
    return OK
  end
  local v = value(rule)
  if rule.op == ">" or rule.op == "<" then
    local n = ops.integer(rule.value)
    if n == nil then
      log.err("can't choose a value of the node key %s %s %s: use >= or <=", rule.key, rule.op, v)
      return NOK
    end
    v = string.format("%d", ops.bound(rule.op, n))
  end
  local ok, err = om.update("node", { rule.key .. "=" .. v }, nil)
  if not ok then
    log.err("error when trying to set the rule: %s", err)
    return NOK
  end
  log.info("set the node key %s to %s", rule.key, v)
  return OK
end

local GET = "om node config get --format json --eval"

-- items returns the json of om node config get of keywords given as
-- {keyword, value, evaluated, evaluated_text}.
local function items(l)
  local out = {}
  for _, kv in ipairs(l) do
    out[#out + 1] = string.format('{"keyword":%q,"value":%q,"evaluated":%s,"evaluated_text":%q}',
      kv[1], kv[2], kv[3], kv[4] or kv[2])
  end
  return "[" .. table.concat(out, ",") .. "]"
end

obj.tests = {
  {
    name = "historical form: a list of dict in one variable",
    exec = { [GET] = { stdout = items({ { "node.repopkg", "http://repo", '"http://repo"' } }) } },
    env = { OSVC_COMP_NODECONF_1 = '[{"key": "node.repopkg", "op": "=", "value": "http://repo"}]' },
    want = OK,
  },
  {
    name = "historical form: no op is =",
    exec = { [GET] = { stdout = items({ { "section.test", "5", "5" } }) } },
    rule = { key = "section.test", value = 5 }, want = OK,
    want_out = "operator =, value 5 is respected",
  },
  {
    name = "historical form: > is strict",
    exec = { [GET] = { stdout = items({ { "section.test", "5", "5" } }) } },
    rules = { { key = "section.test", op = ">", value = 4 }, { key = "section.test", op = ">", value = 5 } },
    want = NOK, want_out = { "operator >, value 4 is respected", "operator >, value 5 is not respected" },
  },
  {
    name = "historical form: < on a duration",
    exec = { [GET] = { stdout = items({ { "node.a_timeout", "2m", "120000000000" } }) } },
    rule = { key = "node.a_timeout", op = "<", value = "3m" }, want = OK,
  },
  {
    name = "historical form: fix of > sets the target plus one",
    action = "fix",
    exec = {
      [GET] = { stdout = items({ { "section.test", "5", "5" } }) },
      ["om node config update --set section.test=11"] = {},
    },
    rule = { key = "section.test", op = ">", value = 10 }, want = OK,
    want_ran = { "om node config update --set section.test=11" },
  },
  {
    name = "historical form: fix of < sets the target minus one",
    action = "fix",
    exec = {
      [GET] = { stdout = items({ { "section.test", "5", "5" } }) },
      ["om node config update --set section.test=-2"] = {},
    },
    rule = { key = "section.test", op = "<", value = "-1" }, want = OK,
    want_ran = { "om node config update --set section.test=-2" },
  },
  {
    name = "historical form: fix of < on a duration can't choose",
    action = "fix",
    exec = { [GET] = { stdout = items({ { "node.a_timeout", "5m", "300000000000" } }) } },
    rule = { key = "node.a_timeout", op = "<", value = "3m" }, want = NOK,
    want_out = "use >= or <=", want_not_ran = "om node config update",
  },
  {
    name = "= on a string, respected",
    exec = { [GET] = { stdout = items({ { "section.test", "0", '"0"' } }) } },
    rule = { key = "section.test", op = "=", value = "0" }, want = OK,
    want_out = "the rule for the node key section.test , operator =, value 0 is respected",
  },
  {
    name = "= on a string, not respected",
    exec = { [GET] = { stdout = items({ { "section.test", "0", '"0"' } }) } },
    rule = { key = "section.test", op = "=", value = "9" }, want = NOK,
    want_out = "value 9 is not respected",
  },
  {
    name = "= on a number, an integer value",
    exec = { [GET] = { stdout = items({ { "section.test", "0", "0" } }) } },
    rule = { key = "section.test", op = "=", value = 0 }, want = OK,
  },
  {
    name = "<= respected",
    exec = { [GET] = { stdout = items({ { "section.test", "-2", "-2" } }) } },
    rule = { key = "section.test", op = "<=", value = "0" }, want = OK,
  },
  {
    name = "<= not respected",
    exec = { [GET] = { stdout = items({ { "section.test", "7", "7" } }) } },
    rule = { key = "section.test", op = "<=", value = 0 }, want = NOK,
  },
  {
    name = ">= not respected",
    exec = { [GET] = { stdout = items({ { "section.test", "-4", "-4" } }) } },
    rule = { key = "section.test", op = ">=", value = 0 }, want = NOK,
  },
  {
    name = ">= respected, a string compared as a string",
    exec = { [GET] = { stdout = items({ { "section.test", "7", '"7"' } }) } },
    rule = { key = "section.test", op = ">=", value = "0" }, want = OK,
  },
  {
    name = "a duration compares to a duration",
    exec = { [GET] = { stdout = items({ { "node.maint_grace_period", "8", "8000000000", "8s" } }) } },
    rules = {
      { key = "node.maint_grace_period", op = "<=", value = 10 },
      { key = "node.maint_grace_period", op = "<=", value = "1m" },
    },
    want = OK,
  },
  {
    name = "a size compares to a size",
    exec = { [GET] = { stdout = items({ { "node.max_size", "2k", "2048" } }) } },
    rules = {
      { key = "node.max_size", op = "=", value = "2k" },
      { key = "node.max_size", op = "<=", value = "1m" },
    },
    want = OK,
  },
  {
    name = "durations and sizes, in their units",
    exec = { [GET] = { stdout = items({
      { "node.a_timeout", "2m", "120000000000" },
      { "node.b_size", "3g", "3221225472" },
    }) } },
    rules = {
      { key = "node.a_timeout", op = ">=", value = "1m30s" },
      { key = "node.a_timeout", op = "<=", value = "0.5h" },
      { key = "node.a_timeout", op = "=", value = 120 },
      { key = "node.b_size", op = ">=", value = "3GB" },
      { key = "node.b_size", op = "=", value = "3Gi" },
      { key = "node.b_size", op = "<=", value = "3072M" },
    },
    want = OK,
  },
  {
    name = "a duration compared to no duration",
    exec = { [GET] = { stdout = items({ { "node.a_timeout", "2m", "120000000000" } }) } },
    rule = { key = "node.a_timeout", op = ">=", value = "soon" }, want = NOK,
  },
  {
    name = "a boolean compares to yes",
    exec = { [GET] = { stdout = items({ { "node.allow_vip", "true", "true" } }) } },
    rule = { key = "node.allow_vip", op = "=", value = "yes" }, want = OK,
  },
  {
    name = "a list compares to its words, in order",
    exec = { [GET] = { stdout = items({ { "node.dns", "a b", '["a","b"]' } }) } },
    rules = {
      { key = "node.dns", op = "=", value = "a b" },
      { key = "node.dns", op = "=", value = "b a" },
    },
    want = NOK, want_out = { "value a b is respected", "value b a is not respected" },
  },
  {
    name = "not evaluated: the raw value",
    exec = { [GET] = { stdout = '[{"keyword":"node.x","value":"raw","error":"no such keyword"}]' } },
    rule = { key = "node.x", op = "=", value = "raw" }, want = OK,
  },
  {
    name = "a default keyword, without section",
    exec = { [GET] = { stdout = items({ { "nodename", "n1", '"n1"' } }) } },
    rule = { key = "DEFAULT.nodename", op = "=", value = "n1" }, want = OK,
  },
  {
    name = "set and should be unset",
    exec = { [GET] = { stdout = items({ { "section.test", "-64", "-64" } }) } },
    rule = { key = "section.test", op = "unset" }, want = NOK,
    want_out = "the node key section.test is set and should be unset",
  },
  {
    name = "unset and should be unset",
    exec = { [GET] = { stdout = "[]" } },
    rule = { key = "section.test", op = "unset" }, want = OK,
  },
  {
    name = "unset and should be set",
    exec = { [GET] = { stdout = '{"items":[]}' } },
    rule = { key = "section.test", op = "=", value = "1" }, want = NOK,
    want_out = "the node key section.test is unset and should be set",
  },
  {
    name = "om fails",
    exec = { [GET] = { rc = 1, stderr = "boom" } },
    rule = { key = "section.test", op = "=", value = "1" }, want = NOK,
    want_out = "read the node configuration",
  },
  {
    name = "OSVC_OM names the command",
    env = { OSVC_OM = "/opt/opensvc/bin/om" },
    exec = { ["/opt/opensvc/bin/om node config get --format json --eval"] = { stdout = items({ { "a.b", "1", "1" } }) } },
    rule = { key = "a.b", op = "=", value = 1 }, want = OK,
  },
  {
    name = "invalid rules run none",
    rules = {
      { key = "section.test", op = "=", value = 5 },
      { key = "section.test", op = ">>", value = 5 },
      { op = "=", value = 5 },
      { key = "section.test", op = "=" },
    },
    want = NOK, want_out = { "op must be in", "key is mandatory", "value is mandatory" },
    want_not_ran = "om",
  },
  {
    name = "a key unset and compared is blacklisted",
    exec = { [GET] = { stdout = items({ { "section.test", "5", "5" } }) } },
    rules = {
      { key = "section.test", op = "=", value = 5 },
      { key = "section.test", op = "unset" },
      { key = "section.test2", op = "unset" },
    },
    want = OK, want_out = "conflict with the key section.test",
  },
  {
    name = "fixable",
    action = "fixable",
    rule = { key = "section.test", op = "=", value = 5 }, want = NA,
  },
  {
    name = "fix sets the value",
    action = "fix",
    exec = {
      [GET] = { stdout = items({ { "section.test", "0", "0" } }) },
      ["om node config update --set section.test=9"] = {},
    },
    rule = { key = "section.test", op = "=", value = 9 }, want = OK,
    want_ran = { GET, "om node config update --set section.test=9" },
  },
  {
    name = "fix unsets the key",
    action = "fix",
    exec = {
      [GET] = { stdout = items({ { "section.test", "-64", "-64" } }) },
      ["om node config update --unset section.test"] = {},
    },
    rule = { key = "section.test", op = "unset" }, want = OK,
    want_ran = { "om node config update --unset section.test" },
  },
  {
    name = "fix of a respected rule changes nothing",
    action = "fix",
    exec = { [GET] = { stdout = items({ { "section.test", "4", "4" } }) } },
    rule = { key = "section.test", op = ">=", value = 0 }, want = OK,
    want_not_ran = "om node config update",
  },
  {
    name = "fix fails",
    action = "fix",
    exec = {
      [GET] = { stdout = "[]" },
      ["om node config update --set section.test=1"] = { rc = 1, stderr = "denied" },
    },
    rule = { key = "section.test", op = "=", value = 1 }, want = NOK,
    want_out = "error when trying to set the rule",
  },
}

return obj
