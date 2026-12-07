-- keyval: the files of "keyword value" lines, as sshd_config, ssh_config or
-- ntp.conf. A line holds a keyword, blanks and the value; a line starting
-- with # is a comment. The keywords are case sensitive.
local text = require("text")

local keyval = {}

-- parse returns the keyword and the value of a line, nil for a blank or a
-- comment line. The value is nil for a keyword alone on its line, "" for a
-- keyword followed by blanks only.
function keyval.parse(line)
  local s = line:gsub("^%s+", "")
  if s == "" or s:sub(1, 1) == "#" then return nil end
  local key, sep, rest = s:match("^(%S+)(%s*)(.*)$")
  if sep == "" then return key, nil end
  return key, text.trim(rest)
end

-- fields returns the keyword of a line and the fields of its value, nil for
-- a blank or a comment line.
function keyval.fields(line)
  local key, value = keyval.parse(line)
  if key == nil then return nil end
  return key, text.split(value or "")
end

-- values returns the values of the lines of the keyword, in their order.
function keyval.values(content, key)
  local l = {}
  for _, line in ipairs(text.lines(content)) do
    local k, v = keyval.parse(line)
    if k == key and v ~= nil then l[#l + 1] = v end
  end
  return l
end

-- first returns the fields of the value of the first line of the keyword,
-- the lines with no field skipped when nonempty, nil when no line sets it.
function keyval.first(content, key, nonempty)
  for _, line in ipairs(text.lines(content)) do
    local k, f = keyval.fields(line)
    if k == key and (not nonempty or #f > 0) then return f end
  end
  return nil
end

-- edit returns the content with each line of the keyword replaced by what
-- fn(fields, line, n) returns, n counting the lines of the keyword from 1,
-- the line removed for nil, and the number of lines changed or removed.
function keyval.edit(content, key, fn)
  local out, n, changed = {}, 0, 0
  for _, line in ipairs(text.lines(content)) do
    local k, f = keyval.fields(line)
    if k == key then
      n = n + 1
      local new = fn(f, line, n)
      if new ~= line then changed = changed + 1 end
      line = new
    end
    if line ~= nil then out[#out + 1] = line end
  end
  return text.join(out), changed
end

-- append returns the content with the line added at its end.
function keyval.append(content, line)
  if content ~= "" and content:sub(-1) ~= "\n" then content = content .. "\n" end
  return content .. line .. "\n"
end

-- number returns the number a value writes, nil for a value that is not
-- one.
function keyval.number(s)
  if type(s) == "number" then return s end
  if type(s) ~= "string" or not s:match("^[+-]?%d*%.?%d*[eE]?[+-]?%d*$") or not s:match("%d") then
    return nil
  end
  return tonumber(s)
end

-- format returns a value as a configuration file writes it: an integer
-- with no decimal.
function keyval.format(v)
  if type(v) == "number" then
    if v % 1 == 0 and v > -1e15 and v < 1e15 then return string.format("%d", v) end
    return tostring(v)
  end
  return tostring(v)
end

return keyval
