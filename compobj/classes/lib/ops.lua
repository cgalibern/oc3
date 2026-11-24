-- ops: the comparison operators of the rules setting a value: =, >=, <=,
-- and the strict > and < of the historical forms. A fix of a strict bound
-- sets the nearest integer on target: 11 for "> 10", 9 for "< 10".
local ops = {}

ops.ORDER = { [">="] = true, ["<="] = true, [">"] = true, ["<"] = true }

-- integer returns the integer a value writes, a number or a string as
-- "-1" or " 10 ", nil for a value that is not one.
function ops.integer(v)
  if type(v) == "number" then
    if v % 1 ~= 0 then return nil end
    return v
  end
  if type(v) ~= "string" then return nil end
  local s = v:match("^%s*([+-]?%d+)%s*$")
  if s == nil then return nil end
  return tonumber(s)
end

-- compare returns whether n is on target of the operator: n op target.
function ops.compare(op, n, target)
  if op == ">=" then return n >= target end
  if op == "<=" then return n <= target end
  if op == ">" then return n > target end
  if op == "<" then return n < target end
  return n == target
end

-- bound returns the value a fix sets for the operator and the target: the
-- target, plus or minus one for a strict bound.
function ops.bound(op, target)
  if op == ">" then return target + 1 end
  if op == "<" then return target - 1 end
  return target
end

-- words returns the target of the operator in words, for the logs.
function ops.words(op)
  if op == ">=" then return "greater than or equal to" end
  if op == "<=" then return "less than or equal to" end
  if op == ">" then return "greater than" end
  if op == "<" then return "less than" end
  return "equal to"
end

return ops
