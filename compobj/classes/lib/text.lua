-- text: helpers on strings shared by the classes.
local text = {}

-- trim returns s without its leading and trailing spaces.
function text.trim(s)
  return (tostring(s):gsub("^%s+", ""):gsub("%s+$", ""))
end

-- split returns the parts of s separated by the plain string sep, empty
-- parts kept; by spaces, empty parts dropped, without sep.
function text.split(s, sep)
  local l = {}
  if sep == nil then
    for w in tostring(s):gmatch("%S+") do l[#l + 1] = w end
    return l
  end
  local start = 1
  while true do
    local i, j = string.find(s, sep, start, true)
    if i == nil then
      l[#l + 1] = s:sub(start)
      return l
    end
    l[#l + 1] = s:sub(start, i - 1)
    start = j + 1
  end
end

-- lines returns the lines of s, without their line breaks: a last line
-- break adds no empty line.
function text.lines(s)
  local l = {}
  if s == nil or s == "" then return l end
  if s:sub(-1) ~= "\n" then s = s .. "\n" end
  for line in s:gmatch("([^\n]*)\n") do l[#l + 1] = line end
  return l
end

-- join returns the lines joined, with a last line break unless empty.
function text.join(lines)
  if #lines == 0 then return "" end
  return table.concat(lines, "\n") .. "\n"
end

function text.startswith(s, prefix) return s:sub(1, #prefix) == prefix end

function text.endswith(s, suffix) return suffix == "" or s:sub(-#suffix) == suffix end

-- escape returns s with the magic characters of the Lua patterns escaped.
function text.escape(s)
  return (s:gsub("[%^%$%(%)%%%.%[%]%*%+%-%?]", "%%%0"))
end

-- contains returns whether the list holds v.
function text.contains(list, v)
  for _, x in ipairs(list or {}) do
    if x == v then return true end
  end
  return false
end

return text
