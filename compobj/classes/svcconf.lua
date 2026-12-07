-- svcconf: keywords of the configuration of a service, read and changed
-- through om <path> config, on the resources a rule selects.
local om = require("om")
local ops = require("ops")

local obj = {
  class = "svcconf",
  prefix = "OSVC_COMP_SVCCONF_",
  description = [[
* Setup and verify parameters in a opensvc service configuration.
* The service is named by OSVC_COMP_SERVICES_SVCNAME.
* A key is <section>.<keyword>: the section is a resource name
  (container#1), a resource type (container, all the resources of the
  type), DEFAULT or env.
* A key <type>(<filter>).<keyword> selects the resources of the type
  matching the filter: <keyword><op><value> expressions joined by && and
  ||, as container(type=docker&&run_command=/bin/sh).newvar.
* The > and < operators are strict: a fix sets an integer target plus or
  minus one.
]],
  example = {
    { value = "fd5373b3d938", key = "container#1.run_image", op = "=" },
    { value = "/bin/sh", key = "container#1.run_command", op = "=" },
    { value = "/opt/%%ENV:SERVICES_SVCNAME%%", key = "DEFAULT.docker_data_dir", op = "=" },
    { value = "no", key = "container(type=docker).disable", op = "=" },
    { value = 123, key = "container(type=docker&&run_command=/bin/sh).newvar", op = "=" },
  },
  form = {
    desc = "A rule to set a parameter in OpenSVC <service>.conf configuration file. Used by the 'svcconf' compliance object.",
    inputs = {
      { id = "key", label = "Key", type = "string", mandatory = true,
        help = "The OpenSVC <service>.conf parameter to check." },
      { id = "op", label = "Comparison operator", type = "string", mandatory = true, default = "=",
        candidates = { "=", ">=", "<=", ">", "<", "unset" },
        help = "The comparison operator to use to check the parameter value. A fix of > or < sets an integer target plus or minus one, and can't choose a duration or a size." },
      { id = "value", label = "Value", type = "string or integer", mandatory = true,
        help = "The OpenSVC <service>.conf parameter value to check." },
    },
  },
}

local OPS = { ["="] = true, [">="] = true, ["<="] = true, [">"] = true, ["<"] = true, unset = true }

local function op(rule) return rule.op or "=" end

-- value returns the value of the rule as a string, as the configuration
-- holds it: 5 for 5, not 5.0.
local function value(rule)
  local v = rule.value
  if v == nil then return "nil" end
  if type(v) == "number" and v % 1 == 0 then return string.format("%d", v) end
  return tostring(v)
end

-- key_parts splits the key of a rule in its section, filter and keyword:
-- container(type=docker).disable, container#1.run_image.
local function key_parts(key)
  local section, filter, variable = key:match("^(.*)%((.*)%)%.(.*)$")
  if section ~= nil then return section, filter, variable end
  section, variable = key:match("^(.*)%.(.*)$")
  if section ~= nil then return section, "", variable end
  return "", "", ""
end

function obj.validate(rule)
  if type(rule) ~= "table" then return "a rule is a dict" end
  if type(rule.key) ~= "string" or rule.key == "" then return "key is mandatory" end
  if rule.key:find("%s") or rule.key:sub(1, 1) == "-" then return "invalid key " .. rule.key end
  -- the keyword is an operand of om config update --set keyword=value
  local _, _, variable = key_parts(rule.key)
  if variable:find("=") then return "invalid key " .. rule.key end
  if not OPS[op(rule)] then return "op must be in =, >=, <=, >, <, unset" end
  if rule.value == nil then
    if op(rule) ~= "unset" then return "value is mandatory" end
  elseif type(rule.value) ~= "string" and type(rule.value) ~= "number" and type(rule.value) ~= "boolean" then
    return "value must be a string, a number or a boolean"
  elseif type(rule.value) == "string" and rule.value:find("[\r\n]") then
    return "value must hold no line break"
  end
end

-- service returns the path of the service and its resource names, the
-- sections of its configuration and env, read once a run.
local svc, resources
local function service()
  if resources ~= nil then return svc, resources end
  svc = sys.getenv("OSVC_COMP_SERVICES_SVCNAME")
  if svc == nil then
    return nil, nil, "the environment variable SERVICES_SVCNAME is not set in the os"
  end
  local sections, err = om.sections(svc)
  if sections == nil then
    return nil, nil, string.format("read the configuration of %s: %s", svc, err)
  end
  local has_env = false
  for _, s in ipairs(sections) do has_env = has_env or s == "env" end
  if not has_env then sections[#sections + 1] = "env" end
  resources = sections
  return svc, resources
end

local function resource_matches(resource, section)
  return resource == section or resource:sub(1, #section + 1) == section .. "#"
end

local function get(resource, keyword, eval)
  local item, err = om.get(svc, resource .. "." .. keyword, eval)
  if err ~= nil then log.err("read the configuration of %s: %s", svc, err) end
  return item, err
end

-- filter_matches tells whether the resource satisfies the filter: keyword
-- comparisons joined by && and ||, || binding less.
local function filter_matches(resource, filter)
  if filter == "" then return true end
  local how, i, j
  i, j = filter:find("&&", 1, true)
  if i ~= nil then how = "and" end
  local oi, oj = filter:find("||", 1, true)
  if oi ~= nil then how, i, j = "or", oi, oj end
  if how ~= nil then
    local left = filter:sub(1, i - 1)
    local right = filter:sub(i):gsub("^&*", ""):gsub("^|*", "")
    if how == "and" then
      return filter_matches(resource, left) and filter_matches(resource, right)
    end
    return filter_matches(resource, left) or filter_matches(resource, right)
  end
  local keyword, kop, want = om.parse_keyop(filter)
  if keyword == nil then
    log.err("filter %s: not a keyword comparison", filter)
    return false
  end
  local item, err = get(resource, keyword, true)
  if err ~= nil then return false end
  return om.matches(item, kop, want)
end

local function display(resource, current, want, o, respected)
  if o == "=" then
    if respected then
      log.info("the resource %s of the svc %s is supposed to be equal to %s and is equal to %s", resource, svc, want, current)
    elseif current == "" then
      log.err("the resource %s of the svc %s is supposed to be equal to %s but is unset", resource, svc, want)
    else
      log.err("the resource %s of the svc %s is supposed to be equal to %s but is equal to %s", resource, svc, want, current)
    end
  elseif ops.ORDER[o] then
    local how = ops.words(o)
    if respected then
      log.info("the resource %s of the svc %s is equal to %s and should be %s %s", resource, svc, current, how, want)
    elseif current == "" then
      log.err("the resource %s of the svc %s is unset and should be %s %s", resource, svc, how, want)
    else
      log.err("the resource %s of the svc %s is equal to %s and should be %s %s", resource, svc, current, how, want)
    end
  elseif respected then
    log.info("the resource %s of the svc %s is unset and should be unset", resource, svc)
  else
    log.err("the resource %s of the svc %s is equal to %s and should be unset", resource, svc, current)
  end
end

-- section_ok tells whether the resource respects the rule: true for a
-- resource the rule does not select.
local function section_ok(resource, rule, verbose)
  local section, filter, variable = key_parts(rule.key)
  if not resource_matches(resource, section) or not filter_matches(resource, filter) then
    return true
  end
  local item, err = get(resource, variable, true)
  local respected = err == nil and om.matches(item, op(rule), value(rule))
  if verbose then
    local current = ""
    local raw = om.get(svc, resource .. "." .. variable, false)
    if raw ~= nil then current = tostring(raw.value or "") end
    display(resource, current, value(rule), op(rule), respected)
  end
  return respected
end

function obj.check(rule)
  local _, _, err = service()
  if err ~= nil then
    log.err(err)
    return NA
  end
  local ret = OK
  for _, resource in ipairs(resources) do
    if not section_ok(resource, rule, true) then ret = NOK end
  end
  return ret
end

function obj.fixable(rule)
  return NA
end

function obj.fix(rule)
  local _, _, err = service()
  if err ~= nil then
    log.err(err)
    return NA
  end
  local ret, changed = OK, false
  local _, _, variable = key_parts(rule.key)
  local v = value(rule)
  if op(rule) == ">" or op(rule) == "<" then
    local n = ops.integer(rule.value)
    if n == nil then
      log.err("can't choose a value of the key %s %s %s: use >= or <=", rule.key, op(rule), v)
      return NOK
    end
    v = string.format("%d", ops.bound(op(rule), n))
  end
  for _, resource in ipairs(resources) do
    if not section_ok(resource, rule, false) then
      changed = true
      local kw = resource .. "." .. variable
      if op(rule) == "unset" then
        local ok, uerr = om.update(svc, nil, { kw })
        if not ok then
          log.err("unset %s: %s", kw, uerr)
          return NOK
        end
      else
        local ok, serr = om.update(svc, { kw .. "=" .. v }, nil)
        if not ok then
          log.err("set %s: %s", kw, serr)
          ret = NOK
        end
      end
    end
  end
  if changed then
    if op(rule) == "unset" then
      log.info("unset the key %s in the configuration of the service %s", rule.key, svc)
    else
      log.info("set the key %s to %s in the configuration of the service %s", rule.key, v, svc)
    end
  end
  return ret
end

-- The configuration of the tests, as om config get answers it: the raw
-- keywords, and evaluated, stop_timeout a duration.
local SVC = "test/svc/svc1"
local GET = "om " .. SVC .. " config get --format json"
local EVAL = GET .. " --eval"
local UPDATE = "om " .. SVC .. " config update"
local KWS = {
  { "app#0.start", "test" }, { "app#1.start", "test" },
  { "container#0.type", "vbox" }, { "container#0.name", "v" }, { "container#0.stop_timeout", "8" },
  { "container#0.same", "a" },
  { "container#1.type", "docker" }, { "container#1.name", "d" }, { "container#1.stop_timeout", "8" },
  { "container#1.same", "a" },
}

local function config(kws, eval)
  local out = {}
  for _, kv in ipairs(kws) do
    local k, v = kv[1], kv[2]
    if not eval then
      out[#out + 1] = string.format('{"keyword":%q,"value":%q}', k, v)
    elseif k:find("_timeout$") then
      out[#out + 1] = string.format('{"keyword":%q,"value":%q,"evaluated":%s,"evaluated_text":%q}', k, v, v .. "000000000", v .. "s")
    else
      out[#out + 1] = string.format('{"keyword":%q,"value":%q,"evaluated":%q,"evaluated_text":%q}', k, v, v, v)
    end
  end
  return { stdout = "[" .. table.concat(out, ",") .. "]" }
end

local ENV = { OSVC_COMP_SERVICES_SVCNAME = SVC }
local EXEC = { [GET] = config(KWS, false), [EVAL] = config(KWS, true) }

local function case(name, rule, want, extra)
  local t = { name = name, env = ENV, exec = EXEC, rule = rule, want = want }
  for k, v in pairs(extra or {}) do t[k] = v end
  return t
end

local function with(exec)
  local t = {}
  for k, v in pairs(EXEC) do t[k] = v end
  for k, v in pairs(exec) do t[k] = v end
  return t
end

obj.tests = {
  {
    name = "historical form: a list of dict in one variable",
    env = { OSVC_COMP_SERVICES_SVCNAME = SVC,
      OSVC_COMP_SVCCONF_1 = '[{"key": "app.start", "op": "=", "value": "test"}, ' ..
        '{"key": "container#0.stop_timeout", "op": "<=", "value": 10}]' },
    exec = EXEC, want = OK,
  },
  case("historical form: > is strict, on a duration", { key = "container#0.stop_timeout", op = ">", value = 7 }, OK,
    { want_out = "is equal to 8 and should be greater than 7" }),
  case("historical form: > equal is not respected", { key = "container#0.stop_timeout", op = ">", value = 8 }, NOK,
    { want_out = "is equal to 8 and should be greater than 8" }),
  case("historical form: < is strict", { key = "container.stop_timeout", op = "<", value = "8" }, NOK,
    { want_out = "should be less than 8" }),
  case("historical form: fix of > sets the target plus one", { key = "container.stop_timeout", op = ">", value = 8 }, OK, {
    action = "fix",
    exec = with({ [UPDATE .. " --set container#0.stop_timeout=9"] = {}, [UPDATE .. " --set container#1.stop_timeout=9"] = {} }),
    want_ran = { UPDATE .. " --set container#0.stop_timeout=9", UPDATE .. " --set container#1.stop_timeout=9" },
  }),
  case("historical form: fix of < on a duration string can't choose", { key = "container#0.stop_timeout", op = "<", value = "5s" }, NOK, {
    action = "fix", want_out = "use >= or <=", want_not_ran = "om " .. SVC .. " config update",
  }),
  case("historical form: fix of < respected changes nothing", { key = "container#0.stop_timeout", op = "<", value = 10 }, OK, {
    action = "fix", want_not_ran = "om " .. SVC .. " config update",
  }),
  case("a respected rule, no filter", { key = "app.start", op = "=", value = "test" }, OK,
    { want_out = { "the resource app#0 of the svc test/svc/svc1 is supposed to be equal to test and is equal to test",
                   "the resource app#1 of the svc" } }),
  case("a rule not respected, no filter", { key = "app.start", op = "=", value = "false" }, NOK,
    { want_out = "is supposed to be equal to false but is equal to test" }),
  case("the op defaults to =", { key = "app.start", value = "test" }, OK),
  case("a resource name", { key = "container#0.type", op = "=", value = "vbox" }, OK),
  case("a filter", { key = "container(name=v).type", op = "=", value = "vbox" }, OK),
  case("a filter, not respected", { key = "container(name=d).type", op = "=", value = "vbox" }, NOK),
  case("a filter selecting nothing", { key = "container(name=lalaal).type", op = "=", value = "vboxlala" }, OK),
  case("a filter with &&, not respected", { key = "container(name=v&&stop_timeout=8).type", op = "=", value = "vboxlala" }, NOK),
  case("a filter with &&, a duration compared", { key = "container(name=v&&stop_timeout=8).type", op = "=", value = "vbox" }, OK),
  case("a filter with ||", { key = "container(name=v||name=d).same", op = "=", value = "a" }, OK),
  case("a filter with ||, not respected", { key = "container(name=v||name=d).same", op = "=", value = "alal" }, NOK),
  case("|| then &&, the left part true", { key = "container(same=a||name=vbox&&stop_timeout=8).same", op = "=", value = "a" }, OK),
  case("|| then &&, the right part true", { key = "container(same=vv||name=v&&stop_timeout=8).name", op = "=", value = "v" }, OK),
  case("|| then &&, not respected", { key = "container(same=vv||name=v&&stop_timeout=8).name", op = "=", value = "vboxlala" }, NOK,
    { want_out = "the resource container#0 of the svc test/svc/svc1 is supposed to be equal to vboxlala but is equal to v" }),
  case("a filter with !=", { key = "container(type!=docker).name", op = "=", value = "v" }, OK),
  case("a filter with no comparison selects nothing", { key = "container(foo).name", op = "=", value = "x" }, OK,
    { want_out = "filter foo: not a keyword comparison" }),
  case("a key with no keyword selects nothing", { key = "container#1", op = "=", value = "vboxlala" }, OK),
  case("<= on a duration", { key = "container#0.stop_timeout", op = "<=", value = 10 }, OK,
    { want_out = "the resource container#0 of the svc test/svc/svc1 is equal to 8 and should be less than or equal to 10" }),
  case(">= on a duration, not respected", { key = "container.stop_timeout", op = ">=", value = "1m" }, NOK,
    { want_out = "is equal to 8 and should be greater than or equal to 1m" }),
  case("unset, respected", { key = "app#0.idontexist", op = "unset" }, OK,
    { want_out = "the resource app#0 of the svc test/svc/svc1 is unset and should be unset" }),
  case("unset, not respected", { key = "app#0.start", op = "unset" }, NOK,
    { want_out = "is equal to test and should be unset" }),
  case("unset and should be set", { key = "env.foo", op = "=", value = "bar" }, NOK,
    { want_out = "the resource env of the svc test/svc/svc1 is supposed to be equal to bar but is unset" }),
  {
    name = "no service: not applicable",
    exec = EXEC, rule = { key = "app.start", op = "=", value = "test" }, want = NA,
    want_out = "SERVICES_SVCNAME is not set", want_not_ran = "om",
  },
  {
    name = "om fails",
    env = ENV, exec = { [GET] = { rc = 1, stderr = "object not found" } },
    rule = { key = "app.start", op = "=", value = "test" }, want = NA,
    want_out = "read the configuration of test/svc/svc1",
  },
  {
    name = "invalid rules run none",
    env = ENV, exec = EXEC,
    rules = {
      { key = "app.start", op = "=", value = "test" },
      { key = "app.start", op = ">>", value = 5 },
      { op = "=", value = 5 },
      { key = "app.start", op = "=" },
      { key = "app.start=x", value = 5 },
    },
    want = NOK, want_out = { "op must be in", "key is mandatory", "value is mandatory", "invalid key app.start=x" },
    want_not_ran = "om",
  },
  case("fixable", { key = "app.start", op = "=", value = "x" }, NA, { action = "fixable" }),
  case("fix sets the keyword of the resources of the type", { key = "app.start", op = "=", value = "false" }, OK, {
    action = "fix",
    exec = with({ [UPDATE .. " --set app#0.start=false"] = {}, [UPDATE .. " --set app#1.start=false"] = {} }),
    want_ran = { UPDATE .. " --set app#0.start=false", UPDATE .. " --set app#1.start=false" },
    want_out = "set the key app.start to false in the configuration of the service test/svc/svc1",
  }),
  case("fix sets the keyword of the resources the filter selects", { key = "container(name=d).type", op = "=", value = "vbox" }, OK, {
    action = "fix",
    exec = with({ [UPDATE .. " --set container#1.type=vbox"] = {} }),
    want_ran = { UPDATE .. " --set container#1.type=vbox" },
    want_not_ran = UPDATE .. " --set container#0.type=vbox",
  }),
  case("fix sets a number", { key = "container#0.newvar", op = "=", value = 123 }, OK, {
    action = "fix",
    exec = with({ [UPDATE .. " --set container#0.newvar=123"] = {} }),
    want_ran = { UPDATE .. " --set container#0.newvar=123" },
  }),
  case("fix unsets", { key = "app#0.start", op = "unset" }, OK, {
    action = "fix",
    exec = with({ [UPDATE .. " --unset app#0.start"] = {} }),
    want_ran = { UPDATE .. " --unset app#0.start" },
    want_out = "unset the key app#0.start in the configuration of the service test/svc/svc1",
  }),
  case("fix of a respected rule changes nothing", { key = "container(name=v).type", op = "=", value = "vbox" }, OK, {
    action = "fix", want_not_ran = UPDATE,
  }),
  case("fix fails", { key = "app#1.start", op = "=", value = "x" }, NOK, {
    action = "fix",
    exec = with({ [UPDATE .. " --set app#1.start=x"] = { rc = 1, stderr = "denied" } }),
    want_out = "set app#1.start:",
  }),
}

return obj
