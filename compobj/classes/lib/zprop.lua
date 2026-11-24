-- zprop: the properties of the zfs datasets and of the zpools, shared by
-- the zfs and zpool classes: a rule {name=, prop=, op=, value=} checked
-- against "<bin> get <prop> <name> -Ho value", fixed by
-- "<bin> set <prop>=<value> <name>". The op defaults to =; > and < are
-- strict, a fix sets the target plus or minus one. A size the command
-- prints, as 128K, compares to an integer target in bytes.
local text = require("text")
local ops = require("ops")

local zprop = {}

-- fmtvalue returns the value of a rule as the zfs commands print it.
local function fmtvalue(v)
  if type(v) == "number" then
    if v % 1 == 0 then return string.format("%d", v) end
    return tostring(v)
  end
  return v
end

local UNITS = { K = 1, M = 2, G = 3, T = 4, P = 5, E = 6 }

-- number returns the number of a value the command prints: an integer, a
-- size with a binary unit as 128K, nil for another value.
local function number(s)
  local n = tonumber(s)
  if n ~= nil then return n end
  local d, u = s:match("^(%d+%.?%d*)([KMGTPE])$")
  if d == nil then return nil end
  return tonumber(d) * 1024 ^ UNITS[u]
end

-- norm returns the rule with its op, = by default, and the integer of a
-- bound given as a string.
local function norm(rule)
  if rule.op == nil or rule.op == "" then rule.op = "=" end
  if ops.ORDER[rule.op] and ops.integer(rule.value) ~= nil then rule.value = ops.integer(rule.value) end
  return rule
end

-- new returns the validate, check, fixable and fix functions of a class
-- of the command bin, "zfs" or "zpool".
function zprop.new(bin)
  local m = {}

  function m.validate(rule)
    if type(rule) ~= "table" then return "a rule is a dict" end
    if type(rule.name) ~= "string" or rule.name == "" then return "name should be in dict" end
    if type(rule.prop) ~= "string" or rule.prop == "" then return "prop should be in dict" end
    rule = norm(rule)
    if rule.op ~= "=" and not ops.ORDER[rule.op] then
      return "op should equal to =, >=, <=, > or <"
    end
    if rule.value == nil then return "value should be in dict" end
    if type(rule.value) ~= "string" and type(rule.value) ~= "number" then
      return "value should be a string or an int"
    end
    if type(rule.value) == "string" and rule.op ~= "=" then
      return "op should be = if value is a string"
    end
    -- the name and the property are operands of the command
    if rule.name:sub(1, 1) == "-" or rule.prop:sub(1, 1) == "-" or rule.prop:find("[=%s]") then
      return "invalid name or prop"
    end
  end

  local function has_bin()
    if cmd.which(bin) == nil then
      log.err("%s not found", bin)
      return false
    end
    return true
  end

  -- get returns the current value of the property, or nil and the error.
  local function get(rule)
    local r = cmd.read({ bin, "get", rule.prop, rule.name, "-Ho", "value" })
    if r.rc ~= 0 then
      return nil, string.format("%s get %s %s: exit status %d: %s", bin, rule.prop, rule.name, r.rc,
        text.trim(r.stdout .. r.stderr))
    end
    return (r.stdout:gsub("^\n+", ""):gsub("\n+$", ""))
  end

  -- check_operator compares the current value to the target, the
  -- messages of the verdict logged when verbose.
  local function check_operator(rule, verbose)
    local info = verbose and log.info or function() end
    local err = verbose and log.err or function() end
    local current, gerr = get(rule)
    if current == nil then
      log.err("%s", gerr)
      return NOK
    end
    local target = fmtvalue(rule.value)
    if current == "-" and not (rule.op == "=" and target == "-") then
      err("property %s current value is not %s %s (the value is not set)", rule.prop, rule.op, target)
      return NOK
    end
    local ok
    if type(rule.value) == "number" then
      local n = number(current)
      if n == nil then
        log.err("error when trying to convert in float64 %s", current)
        return NOK
      end
      ok = ops.compare(rule.op, n, rule.value)
    else
      ok = current == target
    end
    if ok then
      info("property %s current value %s is %s %s, on target", rule.prop, current, rule.op, target)
      return OK
    end
    err("property %s current value %s is not %s %s", rule.prop, current, rule.op, target)
    return NOK
  end

  function m.check(rule)
    rule = norm(rule)
    if not has_bin() then return NOK end
    return check_operator(rule, true)
  end

  function m.fixable(rule)
    return NA
  end

  function m.fix(rule)
    rule = norm(rule)
    if not has_bin() then return NOK end
    if check_operator(rule, false) == OK then return OK end
    local value = rule.value
    if type(value) == "number" then value = ops.bound(rule.op, value) end
    value = fmtvalue(value)
    local r = cmd.change({ bin, "set", rule.prop .. "=" .. value, rule.name })
    if r.rc ~= 0 then
      log.err("exit status %d: %s", r.rc, text.trim(r.stdout .. r.stderr))
      return NOK
    end
    log.info("set the property %s of the %s %s to %s", rule.prop, bin, rule.name, value)
    return OK
  end

  return m
end

return zprop
