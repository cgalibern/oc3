-- args: helpers of the classes whose rules are named arguments, their
-- booleans written in any of the usual ways.
local args = {}

local TRUE = { ["true"] = true, yes = true, on = true, ["1"] = true, y = true }
local FALSE = { ["false"] = true, no = true, off = true, ["0"] = true, n = true }

-- bool returns the boolean of a value, as YAML reads it: true, "yes",
-- "on", 1... nil for a value that is no boolean.
function args.bool(v)
  if type(v) == "boolean" then return v end
  if type(v) == "number" then
    if v == 1 then return true end
    if v == 0 then return false end
    return nil
  end
  if type(v) ~= "string" then return nil end
  local s = v:lower()
  if TRUE[s] then return true end
  if FALSE[s] then return false end
  return nil
end

-- check_bools returns why one of the keys of the rule holds no boolean,
-- nil when all the keys set hold one.
function args.check_bools(rule, keys)
  for _, k in ipairs(keys) do
    if rule[k] ~= nil and args.bool(rule[k]) == nil then
      return k .. " must be a boolean"
    end
  end
end

-- check_keys returns why the rule has a key the class does not know: a
-- typo, or an argument the class does not support (the unsupported table,
-- with the reason).
function args.check_keys(rule, known, unsupported)
  local keys = {}
  for k in pairs(rule) do keys[#keys + 1] = tostring(k) end
  table.sort(keys)
  for _, k in ipairs(keys) do
    if unsupported and unsupported[k] then
      return string.format("%s is not supported: %s", k, unsupported[k])
    end
    if not known[k] then return "unknown argument " .. k end
  end
end

-- is_word returns whether s is a non-empty string of the characters of the
-- pattern class cls, not starting with a '-': an operand of a command.
function args.is_word(s, cls)
  return type(s) == "string" and s ~= "" and s:sub(1, 1) ~= "-" and s:find("^[" .. cls .. "]+$") ~= nil
end

return args
