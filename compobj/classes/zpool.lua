-- zpool: the properties of the zpools, checked and set by the zpool
-- command.
local zprop = require("zprop")

local m = zprop.new("zpool")

local function choice(prop, candidates)
  return { id = "value_" .. prop, key = "value", label = "Value", type = "string", mandatory = true,
    help = "The zpool property target value.", condition = "#prop == " .. prop,
    strict_candidates = candidates ~= nil or nil, candidates = candidates }
end

local function integer(prop)
  return { id = "value_" .. prop, key = "value", label = "Value", type = "integer", mandatory = true,
    help = "The zpool property target value.", condition = "#prop == " .. prop }
end

local ON_OFF = { "on", "off" }

local obj = {
  class = "zpool",
  prefix = "OSVC_COMP_ZPOOL_",
  description = [[
* Check the properties values against their target and operator
* The collector provides the format with wildcards.
* The module replace the wildcards with contextual values.
* In the 'fix' the zpool property is set.
]],
  example = {
    { name = "rpool", prop = "failmode", op = "=", value = "continue" },
    { name = "rpool", prop = "dedupditto", op = "<=", value = 1 },
    { name = "rpool", prop = "dedupditto", op = ">=", value = 1 },
  },
  form = {
    desc = "A rule to set a list of zpool properties.",
    inputs = {
      { id = "name", label = "Pool Name", type = "string", mandatory = true,
        help = "The zpool name whose property to check." },
      { id = "prop", label = "Property", type = "string", mandatory = true,
        help = "The zpool property to check.",
        candidates = { "readonly", "autoexpand", "autoreplace", "bootfs", "cachefile", "dedupditto",
          "delegation", "failmode", "listshares", "listsnapshots", "version" } },
      { id = "op_s", key = "op", label = "Comparison operator", type = "info", default = "=", read_only = true,
        help = "The comparison operator to use to check the property current value.",
        condition = "#prop IN readonly,autoexpand,autoreplace,bootfs,cachefile,delegation,failmode,listshares,listsnapshots" },
      { id = "op_n", key = "op", label = "Comparison operator", type = "string", mandatory = true, default = "=",
        strict_candidates = true, candidates = { "=", ">=", "<=", ">", "<" },
        help = "The comparison operator to use to check the property current value.",
        condition = "#prop IN version,dedupditto" },
      choice("readonly", ON_OFF),
      choice("autoexpand", ON_OFF),
      choice("autoreplace", ON_OFF),
      choice("delegation", ON_OFF),
      choice("listshares", ON_OFF),
      choice("listsnapshots", ON_OFF),
      choice("failmode", { "continue", "wait", "panic" }),
      choice("bootfs"),
      choice("cachefile"),
      integer("dedupditto"),
      integer("version"),
    },
  },
  validate = m.validate,
  check = m.check,
  fixable = m.fixable,
  fix = m.fix,
}

local GET_FAILMODE = "zpool get failmode tank -Ho value"
local GET_VERSION = "zpool get version tank -Ho value"

obj.tests = {
  {
    name = "historical form: a list of dict in one variable",
    exec = { [GET_FAILMODE] = { stdout = "continue\n" }, [GET_VERSION] = { stdout = "5000\n" } },
    env = { OSVC_COMP_ZPOOL_1 = '[{"name": "tank", "prop": "failmode", "op": "=", "value": "continue"}, ' ..
      '{"name": "tank", "prop": "version", "op": ">", "value": 28}]' },
    want = OK,
  },
  {
    name = "historical form: no op is =",
    exec = { [GET_FAILMODE] = { stdout = "continue\n" } },
    rule = { name = "tank", prop = "failmode", value = "continue" },
    want = OK,
  },
  {
    name = "historical form: < equal is off target",
    exec = { [GET_VERSION] = { stdout = "28\n" } },
    rule = { name = "tank", prop = "version", op = "<", value = 28 },
    want = NOK, want_out = "current value 28 is not < 28",
  },
  {
    name = "historical form: fix of > sets the target plus one",
    action = "fix",
    exec = { [GET_VERSION] = { stdout = "28\n" }, ["zpool set version=29 tank"] = {} },
    rule = { name = "tank", prop = "version", op = ">", value = 28 },
    want = OK, want_ran = { "zpool set version=29 tank" },
  },
  {
    name = "a string value on target",
    exec = { [GET_FAILMODE] = { stdout = "continue\n" } },
    rule = { name = "tank", prop = "failmode", op = "=", value = "continue" },
    want = OK, want_out = "property failmode current value continue is = continue, on target",
  },
  {
    name = "a string value off target",
    exec = { [GET_FAILMODE] = { stdout = "wait\n" } },
    rule = { name = "tank", prop = "failmode", op = "=", value = "continue" },
    want = NOK, want_out = "property failmode current value wait is not = continue",
  },
  {
    name = "an integer value, at least",
    exec = { [GET_VERSION] = { stdout = "5000\n" } },
    rule = { name = "tank", prop = "version", op = ">=", value = 28 },
    want = OK,
  },
  {
    name = "an integer value, at most, off target",
    exec = { [GET_VERSION] = { stdout = "5000\n" } },
    rule = { name = "tank", prop = "version", op = "<=", value = 28 },
    want = NOK, want_out = "is not <= 28",
  },
  {
    name = "a value not set, the target -",
    exec = { [GET_VERSION] = { stdout = "-\n" } },
    rule = { name = "tank", prop = "version", op = "=", value = "-" },
    want = OK,
  },
  {
    name = "a value not set",
    exec = { [GET_VERSION] = { stdout = "-\n" } },
    rule = { name = "tank", prop = "version", op = ">=", value = 28 },
    want = NOK, want_out = "(the value is not set)",
  },
  {
    name = "a pool that does not exist",
    exec = { [GET_FAILMODE] = { rc = 1, stderr = "cannot open 'tank': no such pool\n" } },
    rule = { name = "tank", prop = "failmode", op = "=", value = "continue" },
    want = NOK, want_out = "no such pool",
  },
  {
    name = "zpool not found",
    paths = { zpool = "" },
    rule = { name = "tank", prop = "failmode", op = "=", value = "continue" },
    want = NOK, want_out = "zpool not found",
  },
  {
    name = "an invalid rule runs none",
    exec = { [GET_FAILMODE] = { stdout = "continue\n" } },
    rules = {
      { name = "tank", prop = "failmode", op = "=", value = "continue" },
      { name = "tank", prop = "failmode", op = "<=", value = "continue" },
      { name = "tank", prop = "readonly", op = "=", value = true },
    },
    want = NOK, want_not_ran = "zpool",
    want_out = { "op should be = if value is a string", "value should be a string or an int" },
  },
  {
    name = "fix sets the property",
    action = "fix",
    exec = { [GET_FAILMODE] = { stdout = "wait\n" }, ["zpool set failmode=continue tank"] = {} },
    rule = { name = "tank", prop = "failmode", op = "=", value = "continue" },
    want = OK, want_ran = { GET_FAILMODE, "zpool set failmode=continue tank" },
    want_out = "set the property failmode of the zpool tank to continue",
  },
  {
    name = "fix on target sets nothing",
    action = "fix",
    exec = { [GET_VERSION] = { stdout = "5000\n" } },
    rule = { name = "tank", prop = "version", op = ">=", value = 28 },
    want = OK, want_not_ran = "zpool set",
  },
  {
    name = "fix fails",
    action = "fix",
    exec = {
      [GET_VERSION] = { stdout = "27\n" },
      ["zpool set version=28 tank"] = { rc = 1, stderr = "cannot set property for 'tank': invalid argument\n" },
    },
    rule = { name = "tank", prop = "version", op = ">=", value = 28 },
    want = NOK, want_out = "invalid argument",
  },
}

return obj
