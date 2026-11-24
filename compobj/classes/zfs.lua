-- zfs: the properties of the zfs datasets, checked and set by the zfs
-- command.
local zprop = require("zprop")

local m = zprop.new("zfs")

local function on_off(id, condition)
  return { id = id, key = "value", label = "Value", type = "string", mandatory = true,
    help = "The zfs dataset property target value.", condition = condition,
    strict_candidates = true, candidates = { "on", "off" } }
end

local function choice(prop, condition, candidates)
  return { id = "value_" .. prop, key = "value", label = "Value", type = "string", mandatory = true,
    help = "The zfs dataset property target value.", condition = condition,
    strict_candidates = true, candidates = candidates }
end

local obj = {
  class = "zfs",
  prefix = "OSVC_COMP_ZFS_",
  description = [[
* Check the properties values against their target and operator
* The collector provides the format with wildcards.
* The module replace the wildcards with contextual values.
* In the 'fix' the zfs dataset property is set.
]],
  example = {
    { name = "rpool/swap", prop = "aclmode", op = "=", value = "discard" },
    { name = "rpool/swap", prop = "copies", op = "<=", value = 1 },
    { name = "rpool/swap", prop = "copies", op = ">=", value = 1 },
  },
  form = {
    desc = "A rule to set a list of zfs properties.",
    inputs = {
      { id = "name", label = "Dataset Name", type = "string", mandatory = true,
        help = "The zfs dataset name whose property to check." },
      { id = "prop", label = "Property", type = "string", mandatory = true,
        help = "The zfs dataset property to check.",
        candidates = { "aclinherit", "aclmode", "atime", "canmount", "checksum", "compression", "copies",
          "dedup", "devices", "exec", "keychangedate", "keysource", "logbias", "mountpoint", "nbmand",
          "primarycache", "quota", "readonly", "recordsize", "refquota", "refreservation", "rekeydate",
          "reservation", "rstchown", "secondarycache", "setuid", "share.*", "snapdir", "sync", "vscan",
          "xattr", "zoned" } },
      { id = "op_s", key = "op", label = "Comparison operator", type = "info", default = "=", read_only = true,
        help = "The comparison operator to use to check the property current value.",
        condition = "#prop != copies" },
      { id = "op_n", key = "op", label = "Comparison operator", type = "string", mandatory = true, default = "=",
        strict_candidates = true, candidates = { "=", ">=", "<=", ">", "<" },
        help = "The comparison operator to use to check the property current value.",
        condition = "#prop == copies" },
      on_off("value_on_off", "#prop IN sharenfs,sharesmb"),
      on_off("value_on_off_strict", "#prop IN canmount,atime,readonly,exec,devices,setuid,vscan,xattr,jailed,utf8only"),
      { id = "value_n", key = "value", label = "Value", type = "integer", mandatory = true,
        help = "The zfs dataset property target value.", condition = "#prop IN copies,recordsize,volsize" },
      { id = "value_s", key = "value", label = "Value", type = "string", mandatory = true,
        help = "The zfs dataset property target value.",
        condition = "#prop NOT IN normalization,casesensitivity,sync,volmode,logbias,snapdir,dedup,primarycache,secondarycache,redundant_metadata,checksum,compression,aclinherit,aclmode,copies,recordsize,volsize,canmount,atime,readonly,exec,devices,setuid,vscan,xattr,jailed,utf8only,sharenfs,sharesmb" },
      choice("aclinherit", "#prop == aclinherit", { "discard", "noallow", "restricted", "passthrough", "passthrough-x" }),
      choice("aclmode", "#prop == aclmode", { "discard", "groupmask", "passthrough", "restricted" }),
      choice("checksum", "#prop == checksum", { "on", "off", "fletcher2", "fletcher4", "sha256", "noparity" }),
      choice("compression", "#prop == compression", { "on", "off", "lzjb", "gzip", "gzip-1", "gzip-2", "gzip-3",
        "gzip-4", "gzip-5", "gzip-6", "gzip-7", "gzip-8", "gzip-9", "zle", "lz4" }),
      choice("dedup", "#prop == dedup", { "on", "off", "verify", "sha256", "sha256,verify" }),
      choice("primarycache", "#prop IN primarycache,secondarycache", { "all", "none", "metadata" }),
      choice("redundant_metadata", "#prop == redundant_metadata", { "all", "most" }),
      choice("logbias", "#prop == logbias", { "latency", "throughput" }),
      choice("snapdir", "#prop == snapdir", { "hidden", "visible" }),
      choice("sync", "#prop == sync", { "standard", "always", "disabled" }),
      choice("volmode", "#prop == volmode", { "default", "geom", "dev", "none" }),
      choice("casesensitivity", "#prop == casesensitivity", { "sensitive", "insensitive", "mixed" }),
      choice("normalization", "#prop == normalization", { "none", "formC", "formD", "formKC", "formKD" }),
    },
  },
  validate = m.validate,
  check = m.check,
  fixable = m.fixable,
  fix = m.fix,
}

local GET_COMP = "zfs get compression rpool/data -Ho value"
local GET_COPIES = "zfs get copies rpool/data -Ho value"

obj.tests = {
  {
    name = "historical form: a list of dict in one variable",
    exec = { [GET_COMP] = { stdout = "lz4\n" }, [GET_COPIES] = { stdout = "2\n" } },
    env = { OSVC_COMP_ZFS_1 = '[{"name": "rpool/data", "prop": "compression", "op": "=", "value": "lz4"}, ' ..
      '{"name": "rpool/data", "prop": "copies", "op": ">", "value": 1}]' },
    want = OK,
  },
  {
    name = "historical form: no op is =",
    exec = { [GET_COMP] = { stdout = "lz4\n" } },
    rule = { name = "rpool/data", prop = "compression", value = "lz4" },
    want = OK, want_out = "is = lz4, on target",
  },
  {
    name = "historical form: > equal is off target",
    exec = { [GET_COPIES] = { stdout = "2\n" } },
    rule = { name = "rpool/data", prop = "copies", op = ">", value = 2 },
    want = NOK, want_out = "current value 2 is not > 2",
  },
  {
    name = "historical form: < is strict, a bound as a string",
    exec = { [GET_COPIES] = { stdout = "2\n" } },
    rule = { name = "rpool/data", prop = "copies", op = "<", value = "3" },
    want = OK,
  },
  {
    name = "historical form: a recordsize of 128k is 131072, the command prints 128K",
    exec = { ["zfs get recordsize rpool/data -Ho value"] = { stdout = "128K\n" } },
    env = { OSVC_COMP_ZFS_1 = '[{"name": "rpool/data", "prop": "recordsize", "op": "=", "value": 131072}]' },
    want = OK,
  },
  {
    name = "historical form: a recordsize off target",
    exec = { ["zfs get recordsize rpool/data -Ho value"] = { stdout = "1M\n" } },
    rule = { name = "rpool/data", prop = "recordsize", op = "=", value = 131072 },
    want = NOK, want_out = "current value 1M is not = 131072",
  },
  {
    name = "historical form: fix of > sets the target plus one",
    action = "fix",
    exec = { [GET_COPIES] = { stdout = "1\n" }, ["zfs set copies=2 rpool/data"] = {} },
    rule = { name = "rpool/data", prop = "copies", op = ">", value = 1 },
    want = OK, want_ran = { "zfs set copies=2 rpool/data" },
  },
  {
    name = "historical form: fix of < sets the target minus one",
    action = "fix",
    exec = { [GET_COPIES] = { stdout = "3\n" }, ["zfs set copies=2 rpool/data"] = {} },
    rule = { name = "rpool/data", prop = "copies", op = "<", value = 3 },
    want = OK, want_ran = { "zfs set copies=2 rpool/data" },
  },
  {
    name = "historical form: fix of > on target sets nothing",
    action = "fix",
    exec = { [GET_COPIES] = { stdout = "3\n" } },
    rule = { name = "rpool/data", prop = "copies", op = ">", value = 2 },
    want = OK, want_not_ran = "zfs set",
  },
  {
    name = "a string value on target",
    exec = { [GET_COMP] = { stdout = "lz4\n" } },
    rule = { name = "rpool/data", prop = "compression", op = "=", value = "lz4" },
    want = OK, want_out = "property compression current value lz4 is = lz4, on target",
  },
  {
    name = "a string value off target",
    exec = { [GET_COMP] = { stdout = "off\n" } },
    rule = { name = "rpool/data", prop = "compression", op = "=", value = "lz4" },
    want = NOK, want_out = "property compression current value off is not = lz4",
  },
  {
    name = "an integer value, equal",
    exec = { [GET_COPIES] = { stdout = "2\n" } },
    rule = { name = "rpool/data", prop = "copies", op = "=", value = 2 },
    want = OK,
  },
  {
    name = "at least, off target",
    exec = { [GET_COPIES] = { stdout = "1\n" } },
    rule = { name = "rpool/data", prop = "copies", op = ">=", value = 2 },
    want = NOK, want_out = "is not >= 2",
  },
  {
    name = "at most, off target",
    exec = { [GET_COPIES] = { stdout = "89\n" } },
    rule = { name = "rpool/data", prop = "copies", op = "<=", value = 2 },
    want = NOK,
  },
  {
    name = "at most, on target",
    exec = { [GET_COPIES] = { stdout = "1\n" } },
    rule = { name = "rpool/data", prop = "copies", op = "<=", value = 2 },
    want = OK,
  },
  {
    name = "a value not set",
    exec = { ["zfs get quota rpool/data -Ho value"] = { stdout = "-\n" } },
    rule = { name = "rpool/data", prop = "quota", op = "=", value = "10G" },
    want = NOK, want_out = "(the value is not set)",
  },
  {
    name = "an integer target and a value that is no number",
    exec = { [GET_COPIES] = { stdout = "none\n" } },
    rule = { name = "rpool/data", prop = "copies", op = ">=", value = 1 },
    want = NOK, want_out = "error when trying to convert",
  },
  {
    name = "a dataset that does not exist",
    exec = { [GET_COMP] = { rc = 1, stderr = "cannot open 'rpool/data': dataset does not exist\n" } },
    rule = { name = "rpool/data", prop = "compression", op = "=", value = "lz4" },
    want = NOK, want_out = "dataset does not exist",
  },
  {
    name = "zfs not found",
    paths = { zfs = "" },
    rule = { name = "rpool/data", prop = "compression", op = "=", value = "lz4" },
    want = NOK, want_out = "zfs not found", want_not_ran = "zfs",
  },
  {
    name = "invalid rules run none",
    exec = { [GET_COMP] = { stdout = "lz4\n" } },
    rules = {
      { name = "rpool/data", prop = "compression", op = "=", value = "lz4" },
      { name = "rpool/data", prop = "compression", op = ">=", value = "lz4" },
      { name = "rpool/data", prop = "copies", op = ">>", value = 1 },
      { prop = "copies", op = "=", value = 1 },
      { name = "rpool/data", op = "=", value = 1 },
      { name = "rpool/data", prop = "copies", op = "=" },
      { name = "rpool/data", prop = "copies", op = "=", value = { "a", "b" } },
    },
    want = NOK, want_not_ran = "zfs",
    want_out = { "op should be = if value is a string", "op should equal to =, >=, <=, > or <", "name should be in dict",
      "prop should be in dict", "value should be in dict", "value should be a string or an int" },
  },
  {
    name = "fixable is not applicable",
    action = "fixable",
    exec = { [GET_COMP] = { stdout = "off\n" } },
    rule = { name = "rpool/data", prop = "compression", op = "=", value = "lz4" },
    want = NA,
  },
  {
    name = "fix sets the property",
    action = "fix",
    exec = { [GET_COMP] = { stdout = "off\n" }, ["zfs set compression=lz4 rpool/data"] = {} },
    rule = { name = "rpool/data", prop = "compression", op = "=", value = "lz4" },
    want = OK, want_ran = { GET_COMP, "zfs set compression=lz4 rpool/data" },
    want_out = "set the property compression of the zfs rpool/data to lz4",
  },
  {
    name = "fix sets an integer property",
    action = "fix",
    exec = { [GET_COPIES] = { stdout = "1\n" }, ["zfs set copies=2 rpool/data"] = {} },
    rule = { name = "rpool/data", prop = "copies", op = ">=", value = 2 },
    want = OK, want_ran = { "zfs set copies=2 rpool/data" },
  },
  {
    name = "fix on target sets nothing",
    action = "fix",
    exec = { [GET_COMP] = { stdout = "lz4\n" } },
    rule = { name = "rpool/data", prop = "compression", op = "=", value = "lz4" },
    want = OK, want_not_ran = "zfs set",
  },
  {
    name = "fix fails",
    action = "fix",
    exec = {
      [GET_COMP] = { stdout = "off\n" },
      ["zfs set compression=lz4 rpool/data"] = { rc = 1, stderr = "cannot set property: permission denied\n" },
    },
    rule = { name = "rpool/data", prop = "compression", op = "=", value = "lz4" },
    want = NOK, want_out = "permission denied",
  },
}

return obj
