-- om: the configuration of the agent, read and changed through its
-- command, as a script of a site would: the arguments and the json of om
-- are the contract, so a class runs with any version of the agent.
--
-- OSVC_OM, which the agent exports to the compliance modules, names the
-- command; om in the PATH otherwise.
local text = require("text")

local om = {}

local cache = {}

function om.command()
  return sys.getenv("OSVC_OM") or "om"
end

-- run runs om with the arguments, a change when change, and returns its
-- stdout, or nil and the error.
function om.run(args, change)
  local argv = { om.command() }
  for _, a in ipairs(args) do argv[#argv + 1] = a end
  local r
  if change then r = cmd.change(argv) else r = cmd.read(argv) end
  if r.rc ~= 0 then
    return nil, string.format("%s: exit %d: %s", table.concat(argv, " "), r.rc, text.trim(r.stderr))
  end
  return r.stdout
end

-- items returns the keywords set in the configuration of target, "node" or
-- the path of an object, evaluated when eval: a list of {keyword, value,
-- evaluated, evaluated_text, error}.
function om.items(target, eval)
  local key = target .. (eval and ":eval" or "")
  if cache[key] ~= nil then return cache[key] end
  local args = { target, "config", "get", "--format", "json" }
  if eval then args[#args + 1] = "--eval" end
  local out, err = om.run(args)
  if out == nil then return nil, err end
  local data, jerr = json.decode(out)
  if data == nil then return nil, "om config get: " .. tostring(jerr) end
  if data.items ~= nil then data = data.items end
  cache[key] = data
  return data
end

-- normalize returns a keyword as section.option, DEFAULT for no section,
-- in lower case: "nodename", "DEFAULT.nodename" and "default.NodeName"
-- are the same keyword.
function om.normalize(keyword)
  local s = tostring(keyword):lower()
  if not s:find("%.") then return "DEFAULT." .. s end
  if s:sub(1, 8) == "default." then return "DEFAULT." .. s:sub(9) end
  return s
end

-- section returns the section of a keyword, as the agent parses it:
-- DEFAULT for no section, env, data and labels for their keywords whatever
-- their dots, the part before the last dot otherwise (a resource index
-- may hold dots, an option none), the scope (@node) ignored.
function om.section(keyword)
  local s = tostring(keyword)
  local first = s:match("^([^%.]*)%.")
  if first == nil then return "DEFAULT" end
  if first == "env" or first == "data" or first == "labels" then return first end
  local prefix = s:match("^([^@]*)") or s
  return prefix:match("^(.*)%.") or prefix
end

-- sections returns the sections of the configuration of target, in their
-- order.
function om.sections(target)
  local items, err = om.items(target, false)
  if items == nil then return nil, err end
  local l, seen = {}, {}
  for _, item in ipairs(items) do
    local section = om.section(item.keyword)
    if section ~= "" and not seen[section] then
      seen[section] = true
      l[#l + 1] = section
    end
  end
  return l
end

-- get returns the item of the keyword of target, nil when it is not set.
function om.get(target, keyword, eval)
  local items, err = om.items(target, eval)
  if items == nil then return nil, err end
  local want = om.normalize(keyword)
  for _, item in ipairs(items) do
    if om.normalize(item.keyword) == want then return item end
  end
  return nil
end

-- update sets and unsets keywords of target: set is a list of
-- "keyword=value", unset a list of keywords.
function om.update(target, set, unset)
  if #(set or {}) == 0 and #(unset or {}) == 0 then return true end
  local args = { target, "config", "update" }
  for _, s in ipairs(set or {}) do args[#args + 1] = "--set"; args[#args + 1] = s end
  for _, s in ipairs(unset or {}) do args[#args + 1] = "--unset"; args[#args + 1] = s end
  cache = {}
  local out, err = om.run(args, true)
  if out == nil then return nil, err end
  return true
end

-- The operators of a keyword expression, in the order they are looked
-- for: the first in the expression wins, the longest first at the same
-- place.
local keyops = { "+=", "-=", "|=", "^=", "!=", ">=", "<=", ">", "<", "=" }

-- parse_keyop splits a keyword expression, as container#0.type=docker or
-- stop_timeout<=10, in its keyword, operator and value; nil when it is
-- none.
function om.parse_keyop(s)
  local best, op
  for _, candidate in ipairs(keyops) do
    local i = s:find(candidate, 1, true)
    if i ~= nil and (best == nil or i < best) then best, op = i, candidate end
  end
  if best == nil or best <= 1 then return nil end
  return text.trim(s:sub(1, best - 1)), op, text.trim(s:sub(best + #op))
end

local duration_units = {
  ns = 1, us = 1e3, ["µs"] = 1e3, ["μs"] = 1e3, ms = 1e6, s = 1e9, m = 60e9, h = 3600e9,
  d = 86400e9, w = 7 * 86400e9, y = 365 * 86400e9,
}

-- duration returns the nanoseconds of a duration as the agent reads it:
-- 10 (seconds), 1m30s, 1.5h, 2d; nil for no duration.
function om.duration(s)
  s = tostring(s)
  if s == "" then return nil end
  if s:match("^[-+]?%d+$") then s = s .. "s" end
  local neg = false
  local c = s:sub(1, 1)
  if c == "-" or c == "+" then neg, s = c == "-", s:sub(2) end
  if s == "0" then return 0 end
  if s == "" then return nil end
  local d = 0
  while s ~= "" do
    local num, unit, rest = s:match("^([%d]*%.?[%d]*)([^%d%.]+)(.*)$")
    if num == nil or num == "" or num == "." or duration_units[unit] == nil then return nil end
    if num:sub(1, 1) == "." then num = "0" .. num end
    d = d + tonumber((num:gsub("%.$", ""))) * duration_units[unit]
    s = rest
  end
  if neg then d = -d end
  return d
end

local size_units = { k = 1, m = 2, g = 3, t = 4, p = 5, e = 6 }

-- size returns the bytes of a size as the agent reads it: 1024, 2k, 5g,
-- 2Gi (powers of 1024), 3GB (powers of 1000); nil for no size.
function om.size(s)
  s = tostring(s)
  if s == "" or s:find("%%") then return nil end
  local last = s:sub(-1):lower()
  if last:match("^[kmgtpezy]$") then s = s:sub(1, -2) .. last:upper() .. "iB" end
  local num, rest = s:match("^(%d+[%.,%d]*) ?(.*)$")
  if num == nil or num:find("[%.,][%.,]") or not num:sub(-1):match("%d") then return nil end
  local prefix, i, b = rest:match("^([kKmMgGtTpPeE]?)([iI]?)([bB]?)$")
  if prefix == nil then return nil end
  local base = 1024
  if i == "" and b ~= "" then base = 1000 end
  local dotted = num:gsub(",", ".")
  local n = tonumber(dotted)
  if n == nil then return nil end
  if prefix ~= "" then n = n * base ^ size_units[prefix:lower()] end
  return math.floor(n)
end

-- number converts want as the evaluated number was, of evaluated_text: a
-- duration when its text reads as one, a size when its text reads as one,
-- a plain number otherwise; nil when want does not convert.
function om.number(want, evaluated_text)
  if evaluated_text ~= nil and tonumber(evaluated_text) == nil then
    if om.duration(evaluated_text) ~= nil then return om.duration(want) end
    if om.size(evaluated_text) ~= nil then return om.size(want) end
  end
  return tonumber(want)
end

local function compare(v, w, op)
  if op == "=" then return v == w end
  if op == "!=" then return v ~= w end
  if op == ">" then return v > w end
  if op == "<" then return v < w end
  if op == ">=" then return v >= w end
  if op == "<=" then return v <= w end
  return false
end

local booleans = {
  ["1"] = true, t = true, ["true"] = true, yes = true, y = true, on = true,
  ["0"] = false, f = false, ["false"] = false, no = false, n = false, off = false,
}

local function is_list(t)
  if next(t) == nil then return true end
  local n = 0
  for _ in pairs(t) do n = n + 1 end
  return n == #t
end

local function word(v)
  if type(v) == "number" and v % 1 == 0 and math.abs(v) < 1e21 then return string.format("%d", v) end
  return tostring(v)
end

-- matches tells whether the item of a keyword, nil when it is not set,
-- satisfies the rule "op want": "unset" wants it not set; the comparison
-- operators (=, !=, >, <, >=, <=) compare the evaluated value, converted as
-- the keyword is, to want converted the same way: a duration to a
-- duration, a size to a size, a number to a number, a boolean to a
-- boolean, a list to the words of want, and a string to want; the raw
-- value when the keyword is not evaluated.
function om.matches(item, op, want)
  if op == "unset" then return item == nil end
  if item == nil then return false end
  want = tostring(want)
  local raw = tostring(item.value or "")
  local v = item.evaluated
  if v == nil or item.error ~= nil then return compare(raw, want, op) end
  if type(v) == "boolean" then
    local w = booleans[want:lower()]
    if w == nil then return false end
    if op == "=" then return v == w end
    if op == "!=" then return v ~= w end
    return false
  end
  if type(v) == "number" then
    local w = om.number(want, item.evaluated_text)
    if w == nil then return compare(raw, want, op) end
    return compare(v, w, op)
  end
  if type(v) == "table" then
    if not is_list(v) then return compare(raw, want, op) end
    local words = text.split(want)
    local equal = #words == #v
    for i = 1, #v do
      if not equal then break end
      equal = words[i] == word(v[i])
    end
    if op == "=" then return equal end
    if op == "!=" then return not equal end
    return false
  end
  if type(v) == "string" then return compare(v, want, op) end
  return compare(raw, want, op)
end

-- collector returns how to reach the api of the collector with the
-- credentials of the node: {url, user, password, insecure}, url the base
-- of the api (https://collector/api).
function om.collector()
  local server, err = om.get("node", "collector.server", false)
  if err ~= nil then return nil, err end
  if server == nil or server.value == "" then return nil, "collector.server is not set" end
  local uuid
  uuid, err = om.get("node", "node.uuid", false)
  if err ~= nil then return nil, err end
  if uuid == nil or uuid.value == "" then return nil, "the node is not registered: node.uuid is not set" end
  local insecure = om.get("node", "collector.insecure", true)
  local url = server.value:gsub("/+$", "")
  if not url:find("/api$") then url = url .. "/api" end
  return {
    url = url,
    user = sys.hostname,
    password = uuid.value,
    insecure = insecure ~= nil and (insecure.evaluated == true or insecure.value == "true"),
  }
end

-- safe_get returns the content of a file of the safe of the collector,
-- named by a safe uri: safe://<id> or safe://safe.uuid.<hex>.<ext>.
function om.safe_get(uri)
  local id = tostring(uri):gsub("^safe://", "")
  -- the id is a path component of the api: a number or a stored name only
  if not (id:match("^%d+$") or id:match("^safe%.uuid%.[%x%-]+[%w%._%-]*$")) or id:find("%.%.") then
    return nil, "invalid safe uri, use safe://<int> or safe://safe.uuid.<hex>.<ext>"
  end
  local c, err = om.collector()
  if c == nil then return nil, err end
  return http.get(c.url .. "/safe/" .. id .. "/download",
    { user = c.user, password = c.password, insecure = c.insecure })
end

return om
