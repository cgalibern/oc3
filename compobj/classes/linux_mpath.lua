-- linux_mpath: the parameters of the Linux native multipath, in
-- /etc/multipath.conf, multipathd reconfigured after a change.
--
-- A key is a path in the sections of the file:
--   defaults.<keyword>, overrides.<keyword>
--   blacklist.wwid, blacklist.devnode (lists: the target is one of them)
--   blacklist.device.{vendor}.{product}[.<keyword>], same for
--   blacklist_exceptions
--   devices.device.{vendor}.{product}[.<keyword>]
--   multipaths.multipath.{wwid}.<keyword>
-- A key ending with a device and no keyword checks the device is there.
local text = require("text")
local ops = require("ops")

local CONF = "/etc/multipath.conf"

-- the sections of the file, and the section they hold
local SECTIONS = { "defaults", "blacklist", "blacklist_exceptions", "devices", "multipaths", "overrides" }
local SUB = { blacklist = "device", blacklist_exceptions = "device", devices = "device", multipaths = "multipath" }

local DEVICE_RE = "device.{([^}]+)}.{([^}]+)}"
local MULTIPATH_RE = "multipath.{([^}]+)}"

local obj = {
  class = "linux_mpath",
  prefix = "OSVC_COMP_MPATH_",
  description = [[
* Setup and verify the Linux native multipath configuration
* The > and < operators are strict: a fix sets the target plus or minus one
]],
  example = {
    { key = "defaults.polling_interval", op = ">=", value = 20 },
    { key = "devices.device.{HP}.{HSV210.*}.prio", op = "=", value = "alua" },
    { key = "blacklist.wwid", op = "=", value = 600600000001 },
  },
  form = {
    desc = "A rule to set a list of Linux multipath.conf parameters. Current values can be checked as equal, or superior/inferior to their target value.",
    inputs = {
      { id = "key", label = "Key", type = "string", mandatory = true,
        help = "The multipath.conf parameter to check. ex: defaults.polling_interval or devices.device.{HP}.{HSV210.*} or multipaths.multipath.{6006000000000000}.alias or blacklist.wwid or blacklist.device.{HP}.{HSV210.*}" },
      { id = "op", label = "Comparison operator", type = "string", mandatory = true, default = "=",
        candidates = { "=", ">=", "<=", ">", "<" },
        help = "The comparison operator to use to check the parameter current value. A fix of > or < sets the target plus or minus one." },
      { id = "value", label = "Value", type = "string or integer", mandatory = true,
        help = "The multipath.conf parameter target value." },
    },
  },
}

local reconfigure = false

local function fmtvalue(v)
  if type(v) == "number" then
    if v % 1 == 0 then return string.format("%d", v) end
    return tostring(v)
  end
  return v
end

-- confvalue returns the value as written in the file: quoted when it holds
-- spaces.
local function confvalue(v)
  v = fmtvalue(v)
  if v == "" or v:find("%s") then return '"' .. v .. '"' end
  return v
end

local function unquote(s)
  return (s:gsub('^"+', ""):gsub('"+$', ""))
end

local function key_of(rule)
  return text.trim(rule.key)
end

function obj.validate(rule)
  if type(rule) ~= "table" then return "a rule is a dict" end
  if type(rule.key) ~= "string" or text.trim(rule.key) == "" then return "key should be in dict" end
  local key = key_of(rule)
  if rule.op ~= "=" and not ops.ORDER[rule.op] then
    return "op should be equal to =, >=, <=, > or <"
  end
  if rule.value == nil then return "value should be in dict" end
  if ops.ORDER[rule.op] and ops.integer(rule.value) == nil then
    return "value should be an int when using operators >=, <=, > or <"
  end
  if type(rule.value) ~= "string" and type(rule.value) ~= "number" then
    return "value should be an int or a string"
  end
  -- the key and the value are written in the file
  if key:find("[\n#]") or (type(rule.value) == "string" and rule.value:find("[\n#{}\"]")) then
    return "the key and the value must not hold line breaks, #, braces nor quotes"
  end
  for _, part in ipairs(text.split(key, ".")) do
    if part == "device" and not key:match(DEVICE_RE) then
      return "in the key field device must be used with the form: device.{vendor}.{product}"
    elseif part == "multipath" and not key:match(MULTIPATH_RE) then
      return "in the key field multipath must be used with the form: multipath.{WWID}"
    end
  end
end

-- get_index returns the {vendor, product} or {wwid} of the key, and the key
-- with device.{vendor}.{product} replaced by device, multipath.{wwid} by
-- multipath.
local function get_index(key)
  local clean = function(s) return unquote(text.trim(s)) end
  local vendor, product = key:match(DEVICE_RE)
  if vendor ~= nil then
    return { clean(vendor), clean(product) }, (key:gsub(DEVICE_RE, "device"))
  end
  local wwid = key:match(MULTIPATH_RE)
  if wwid ~= nil then
    return { clean(wwid), "" }, (key:gsub(MULTIPATH_RE, "multipath"))
  end
  return {}, key
end

local function key_parts(key)
  local idx, nkey = get_index(key)
  return text.split(nkey, "."), idx
end

---------------------------------------------------------------------------
-- the parser of the file

-- strip_comments returns the lines trimmed, without the comments and the
-- empty lines.
local function strip_comments(content)
  local out = {}
  for _, line in ipairs(text.lines(content)) do
    line = text.trim(line)
    local i = line:find("#", 1, true)
    if i then line = line:sub(1, i - 1) end
    if line ~= "" then out[#out + 1] = line end
  end
  return text.join(out)
end

-- load_section returns the content of the first section name of buf,
-- between its braces, and the content after it.
local function load_section(buf, name)
  local _, brace = ("\n" .. buf):find("\n" .. name .. "%s*{")
  if brace == nil then return nil end
  -- brace is the position of { in buf plus one: the start of the content
  local depth, pos = 1, brace
  while true do
    local i = buf:find("[{}]", pos)
    if i == nil then return nil end
    if buf:sub(i, i) == "{" then depth = depth + 1 else depth = depth - 1 end
    if depth == 0 then return buf:sub(brace, i - 1), buf:sub(i + 1) end
    pos = i + 1
  end
end

-- keyval returns the keyword and the value of a line, unquoted.
local function keyval(line)
  local k, v = line:match("^%s*(%S+)%s+(.-)%s*$")
  if k == nil then return nil end
  return k, unquote(v)
end

-- keywords returns the values of the keywords of a section, but the
-- sub-section headers: the last value of each, all the values of wwid and
-- devnode in the blacklists.
local function keywords(body, sub, multi)
  local kw = {}
  for _, line in ipairs(text.lines(body)) do
    local k, v = keyval(line)
    if k ~= nil and k ~= sub then
      if multi and (k == "wwid" or k == "devnode") then
        kw[k] = kw[k] or {}
        kw[k][#kw[k] + 1] = v
      else
        kw[k] = { v }
      end
    end
  end
  return kw
end

-- load_conf returns the configuration of the content of the file.
local function load_conf(content)
  local conf = {
    defaults = {}, overrides = {}, devices = {}, multipaths = {},
    blacklist = { wwid = {}, devnode = {}, devices = {} },
    blacklist_exceptions = { wwid = {}, devnode = {}, devices = {} },
  }
  local buf = strip_comments(content)
  for _, name in ipairs(SECTIONS) do
    local body = load_section(buf, name)
    if body ~= nil then
      local sub = SUB[name]
      local blacklist = name == "blacklist" or name == "blacklist_exceptions"
      local kw = keywords(body, sub, blacklist)
      if name == "defaults" or name == "overrides" then
        conf[name] = kw
      elseif blacklist then
        conf[name].wwid = kw.wwid or {}
        conf[name].devnode = kw.devnode or {}
      end
      if sub ~= nil then
        local list = conf[name]
        if blacklist then list = conf[name].devices end
        local rest = body
        while true do
          local b, r = load_section(rest, sub)
          if b == nil then break end
          list[#list + 1] = keywords(b, nil, false)
          rest = r
        end
      end
    end
  end
  return conf
end

local function find_device(list, idx)
  for _, d in ipairs(list) do
    if d.vendor ~= nil and d.product ~= nil and d.vendor[1] == idx[1] and d.product[1] == idx[2] then
      return d
    end
  end
end

local function find_multipath(list, wwid)
  for _, m in ipairs(list) do
    if m.wwid ~= nil and m.wwid[1] == wwid then return m end
  end
end

-- device_list returns the devices of a section.
local function device_list(conf, section)
  if section == "blacklist" or section == "blacklist_exceptions" then return conf[section].devices end
  return conf.devices
end

-- get_values returns the values of the key in the configuration, {} for
-- a key not set, or nil and why the key is malformed.
local function get_values(key, conf)
  local k, idx = key_parts(key)
  local s = k[1]
  if s == "blacklist" or s == "blacklist_exceptions" then
    if #k < 2 then
      return nil, string.format('the key %s is malformed: %s must be followed by ".anotherSection"', key, s)
    end
    if k[2] == "wwid" or k[2] == "devnode" then return conf[s][k[2]] end
    if k[2] == "device" then
      if #k < 3 then
        return nil, string.format('the key %s is malformed: %s.device.{vendor}.{product} must be followed by ".anotherSection"', key, s)
      end
      local d = find_device(conf[s].devices, idx)
      return d and d[k[3]] or {}
    end
    return nil, string.format("the key %s is malformed: unknown section %s", key, k[2])
  elseif s == "defaults" or s == "overrides" then
    if #k < 2 then
      return nil, string.format('the key %s is malformed: %s must be followed by ".anotherSection"', key, s)
    end
    return conf[s][k[2]] or {}
  elseif s == "devices" then
    if #k < 3 or k[2] ~= "device" then
      return nil, string.format('the key %s is malformed: devices must be followed by ".device.{vendor}.{product}.attribute"', key)
    end
    local d = find_device(conf.devices, idx)
    return d and d[k[3]] or {}
  elseif s == "multipaths" then
    if #k < 3 then
      return nil, string.format('the key %s is malformed: multipaths must be followed by ".multipath.{wwid}.attribute"', key)
    end
    if k[2] ~= "multipath" then
      return nil, string.format('the key %s is malformed: multipaths must be followed by ".multipath.{wwid}"', key)
    end
    local m = find_multipath(conf.multipaths, idx[1])
    return m and m[k[3]] or {}
  end
  return nil, string.format("the first word of key must be in: [blacklist, blacklist_exceptions, defaults, devices, multipaths, overrides] in key: %s", key)
end

-- is_device_presence tells a key checking a device is there:
-- <section>.device.{vendor}.{product}, no keyword after.
local function is_device_presence(key)
  local k = key_parts(key)
  return #k == 2 and k[2] == "device"
    and (k[1] == "blacklist" or k[1] == "blacklist_exceptions" or k[1] == "devices")
end

---------------------------------------------------------------------------
-- check

local function quiet() end

-- norm returns the rule with the integer of a bound given as a string, as
-- "-1" the historical forms wrote.
local function norm(rule)
  if ops.ORDER[rule.op] then rule.value = ops.integer(rule.value) end
  return rule
end

local function check_rule(rule, verbose)
  rule = norm(rule)
  local info = verbose and log.info or quiet
  local err = verbose and log.err or quiet
  local key = key_of(rule)
  local content, rerr = fs.read(CONF)
  if content == nil then
    err("%s", rerr)
    return NOK
  end
  local conf = load_conf(content)
  if is_device_presence(key) then
    local k, idx = key_parts(key)
    if find_device(device_list(conf, k[1]), idx) ~= nil then
      info("the key %s is set", key)
      return OK
    end
    err("the key %s is not set", key)
    return NOK
  end
  local values, verr = get_values(key, conf)
  if values == nil then
    err("%s", verr)
    return NOK
  end
  if #values == 0 then
    err("the key %s is not set", key)
    return NOK
  end
  if type(rule.value) == "string" then
    for _, v in ipairs(values) do
      if v == rule.value then
        info("%s=%s on target", key, rule.value)
        return OK
      end
    end
    err("%s=%s is not set", key, rule.value)
    return NOK
  end
  local what = ops.words(rule.op)
  for _, v in ipairs(values) do
    local n = tonumber(v)
    if n ~= nil then
      local ok
      ok = ops.compare(rule.op, n, rule.value)
      if ok then
        info("%s=%s on target", key, v)
        return OK
      end
    end
  end
  err("the values of %s are [%s], one on these value should be %s %s", key, table.concat(values, " "), what, fmtvalue(rule.value))
  return NOK
end

function obj.check(rule)
  return check_rule(rule, true)
end

function obj.fixable(rule)
  return NA
end

---------------------------------------------------------------------------
-- the editor of the file: lines, blocks {s=, e=} of the header and the
-- closing brace lines

local function uncomment(line)
  local i = line:find("#", 1, true)
  if i then return line:sub(1, i - 1) end
  return line
end

local function is_header(line, name)
  local l = uncomment(line)
  return l:match("^%s*" .. name .. "%s*{") ~= nil or l:match("^%s*" .. name .. "%s*$") ~= nil
end

-- block_end returns the line closing the block opened at the line i.
local function block_end(lines, i, last)
  local depth, opened = 0, false
  for j = i, last do
    for c in uncomment(lines[j]):gmatch("[{}]") do
      if c == "{" then
        depth, opened = depth + 1, true
      else
        depth = depth - 1
      end
    end
    if opened and depth <= 0 then return j end
  end
  return last
end

-- blocks returns the blocks name between the lines first and last.
local function blocks(lines, name, first, last)
  local l, j = {}, first
  while j <= last do
    if is_header(lines[j], name) then
      local e = block_end(lines, j, last)
      l[#l + 1] = { s = j, e = e }
      j = e + 1
    else
      j = j + 1
    end
  end
  return l
end

-- find_key returns the line of the keyword in the block, nested blocks
-- skipped.
local function find_key(lines, b, key)
  local depth = 0
  for j = b.s + 1, b.e - 1 do
    local l = uncomment(lines[j])
    if depth == 0 and l:match("^%s*(%S+)") == key then return j end
    for c in l:gmatch("[{}]") do
      if c == "{" then depth = depth + 1 else depth = depth - 1 end
    end
  end
end

-- block_value returns the value of the keyword in the block, and its line.
local function block_value(lines, b, key)
  local j = find_key(lines, b, key)
  if j == nil then return nil end
  local _, v = keyval(uncomment(lines[j]))
  return v, j
end

-- find_sub returns the device or multipath block of the indexes in the
-- block top.
local function find_sub(lines, top, sub, idx)
  for _, b in ipairs(blocks(lines, sub, top.s + 1, top.e - 1)) do
    if sub == "device" then
      if block_value(lines, b, "vendor") == idx[1] and block_value(lines, b, "product") == idx[2] then return b end
    elseif sub == "multipath" then
      if block_value(lines, b, "wwid") == idx[1] then return b end
    end
  end
end

-- line_index returns the line setting the key, nil if none.
local function line_index(lines, k, idx)
  local top = blocks(lines, k[1], 1, #lines)[1]
  if top == nil then return nil end
  if #k == 2 then return find_key(lines, top, k[2]) end
  if #k ~= 3 then return nil end
  local b = find_sub(lines, top, k[2], idx)
  if b == nil then return nil end
  return find_key(lines, b, k[3])
end

local function insert(lines, after, new)
  for n, l in ipairs(new) do table.insert(lines, after + n, l) end
end

local function append(lines, new)
  for _, l in ipairs(new) do lines[#lines + 1] = l end
end

-- fix_existing changes the value of the line setting the key, its comment
-- kept.
local function fix_existing(lines, key, value)
  local k, idx = key_parts(key)
  local i = line_index(lines, k, idx)
  if i == nil then
    log.err("error during the fix: the key is supposed to exist but can't find it")
    return false
  end
  local comment = ""
  local c = lines[i]:find("#", 1, true)
  if c then comment = " " .. lines[i]:sub(c) end
  lines[i] = string.rep("\t", #k - 1) .. k[#k] .. " " .. confvalue(value) .. comment
  log.info("changing value of the key %s to %s", key, fmtvalue(value))
  return true
end

-- fix_missing adds the key: a line in its section, the section, the
-- device or the multipath block created as needed.
local function fix_missing(lines, key, value)
  local k, idx = key_parts(key)
  local s, sub, attr = k[1], k[2], k[3]
  local v = confvalue(value)
  local top = blocks(lines, s, 1, #lines)[1]
  if s == "defaults" or s == "overrides"
    or ((s == "blacklist" or s == "blacklist_exceptions") and sub ~= "device") then
    if top ~= nil then
      insert(lines, top.s, { "\t" .. sub .. " " .. v })
    else
      append(lines, { s .. " {", "\t" .. sub .. " " .. v, "}" })
    end
  elseif sub == "device" then
    local b = top and find_sub(lines, top, "device", idx)
    if b then
      local _, jv = block_value(lines, b, "vendor")
      local _, jp = block_value(lines, b, "product")
      insert(lines, math.max(jv, jp), { "\t\t" .. attr .. " " .. v })
    else
      local dev = { "\tdevice {", '\t\tvendor "' .. idx[1] .. '"', '\t\tproduct "' .. idx[2] .. '"' }
      if attr ~= nil and attr ~= "vendor" and attr ~= "product" then dev[#dev + 1] = "\t\t" .. attr .. " " .. v end
      dev[#dev + 1] = "\t}"
      if top ~= nil then
        insert(lines, top.s, dev)
      else
        append(lines, { s .. " {" })
        append(lines, dev)
        append(lines, { "}" })
      end
    end
  elseif sub == "multipath" then
    local b = top and find_sub(lines, top, "multipath", idx)
    if b then
      local _, jw = block_value(lines, b, "wwid")
      insert(lines, jw, { "\t\t" .. attr .. " " .. v })
    else
      local mp = { "\tmultipath {", "\t\twwid " .. idx[1] }
      if attr ~= "wwid" then mp[#mp + 1] = "\t\t" .. attr .. " " .. v end
      mp[#mp + 1] = "\t}"
      if top ~= nil then
        insert(lines, top.s, mp)
      else
        append(lines, { "multipaths {" })
        append(lines, mp)
        append(lines, { "}" })
      end
    end
  else
    log.err("the key %s is not valid", key)
    return false
  end
  log.info("adding the key %s and its associated value %s in %s", key, fmtvalue(value), CONF)
  return true
end

function obj.fix(rule)
  if check_rule(rule, false) == OK then return OK end
  local key, value = key_of(rule), rule.value
  if ops.ORDER[rule.op] then value = ops.bound(rule.op, value) end
  local content, err = fs.read(CONF)
  if content == nil then
    log.err("%s", err)
    return NOK
  end
  local conf = load_conf(content)
  if is_device_presence(key) then
    -- a device is added with its vendor
    local _, idx = key_parts(key)
    key, value = key .. ".vendor", idx[1]
  end
  local values, verr = get_values(key, conf)
  if values == nil then
    log.err("%s", verr)
    return NOK
  end
  local k = key_parts(key)
  local lines = text.lines(content)
  local done
  if #values ~= 0 and k[#k] ~= "wwid" and k[#k] ~= "devnode" then
    done = fix_existing(lines, key, value)
  else
    done = fix_missing(lines, key, value)
  end
  if not done then return NOK end
  fs.write(CONF, text.join(lines))
  reconfigure = true
  return OK
end

-- finish reconfigures multipathd once, after a fix changed the file, if
-- it runs.
function obj.finish(action)
  if action ~= "fix" or not reconfigure then return nil end
  local r = cmd.read({ "pgrep", "multipathd" })
  if r.rc ~= 0 then
    local out = text.trim(r.stdout .. r.stderr)
    if out == "" or r.rc == 127 then return nil end
    log.err("error in command line pgrep multipathd: exit status %d: %s", r.rc, out)
    return NOK
  end
  r = cmd.change({ "multipathd", "reconfigure" })
  if r.rc ~= 0 then
    log.err("error in command line multipathd reconfigure: exit status %d: %s", r.rc, text.trim(r.stdout .. r.stderr))
    return NOK
  end
  log.info("multipathd reconfigured")
  return OK
end

---------------------------------------------------------------------------
-- tests, on the files of the Go tests

local DEFAULTS = [[
defaults {
        user_friendly_names     yes
        path_grouping_policy    multibus
}
]]

local function blacklist(name)
  return name .. [[ {
       devnode "^hd[a-z]"
       device {
               vendor  "IBM"
               product "3S42"       #DS4200 Product 10
       }
       wwid *
       wwid "laal"
       device {
               vendor  "HP"
               product "*"
       }
}
]]
end

local MULTIPATHS = [[
multipaths {
       multipath {
              wwid                  3600508b4000156d70001200000b0000
       }
       multipath {
              wwid                  1DEC_____321816758474
              alias                 red
              rr_weight             priorities
        }
}
]]

local DEVICES = [[
devices {
       device {
               vendor  "IBM"
               product "3S42"       #DS4200 Product 10
       }

        #bipboup


       device {
               vendor  "HP"
               product "*"
               alias red #test
       }
}
]]

local OVERRIDES = [[
overrides             {
        user_friendly_names     yes  #lalaal
        path_grouping_policy    multibus
}
]]

local GOLDEN = table.concat({ DEFAULTS, blacklist("blacklist"), blacklist("blacklist_exceptions"), MULTIPATHS,
  DEVICES, OVERRIDES }, "\n")
local GOLDEN2 = table.concat({ DEVICES, blacklist("blacklist"), blacklist("blacklist_exceptions"), DEFAULTS,
  OVERRIDES, MULTIPATHS }, "\n") .. "\n\n\n"

-- replace returns s, its first old replaced by new
local function replace(s, old, new)
  local i, j = s:find(old, 1, true)
  return s:sub(1, i - 1) .. new .. s:sub(j + 1)
end

local MULTIPATHS_FIXED = [[
multipaths {
	multipath {
		wwid test
		alias green
	}
       multipath {
              wwid                  3600508b4000156d70001200000b0000
		idontexist vendor
       }
       multipath {
              wwid                  1DEC_____321816758474
		alias blue
              rr_weight             priorities
        }
}
]]

local DEVICES_FIXED = replace(replace(GOLDEN, "devices {\n", 'devices {\n\tdevice {\n\t\tvendor "vendor"\n\t\tproduct "product"\n\t\talias "a b"\n\t}\n' ..
  '\tdevice {\n\t\tvendor "NETAPP"\n\t\tproduct "LUN"\n\t}\n'),
  '               product "3S42"       #DS4200 Product 10\n       }\n\n        #bipboup',
  '               product "3S42"       #DS4200 Product 10\n\t\tidontexist vendor\n       }\n\n        #bipboup')

local RUNNING = { ["pgrep multipathd"] = { stdout = "812\n" }, ["multipathd reconfigure"] = { stdout = "ok\n" } }
local NOT_RUNNING = { ["pgrep multipathd"] = { rc = 1 } }

obj.tests = {
  {
    name = "historical form: a list of dict in one variable, > and < strict",
    files = { [CONF] = "defaults {\n\tpolling_interval\t10\n\tno_path_retry\t\"fail\"\n}\n" },
    env = { OSVC_COMP_MPATH_1 = '[{"key": "defaults.polling_interval", "op": ">", "value": 9}, ' ..
      '{"key": "defaults.polling_interval", "op": "<", "value": 11}, ' ..
      '{"key": "defaults.no_path_retry", "op": "=", "value": "fail"}]' },
    want = OK,
  },
  {
    name = "historical form: > equal is off target",
    files = { [CONF] = "defaults {\n\tpolling_interval\t10\n}\n" },
    rule = { key = "defaults.polling_interval", op = ">", value = 10 },
    want = NOK, want_out = "one on these value should be greater than 10",
  },
  {
    name = "historical form: < equal is off target, a bound as a string",
    files = { [CONF] = "defaults {\n\tpolling_interval\t10\n}\n" },
    rule = { key = "defaults.polling_interval", op = "<", value = "10" },
    want = NOK, want_out = "should be less than 10",
  },
  {
    name = "historical form: fix of > sets the target plus one",
    action = "fix",
    files = { [CONF] = "defaults {\n\tpolling_interval\t10\n}\n" },
    exec = RUNNING,
    rule = { key = "defaults.polling_interval", op = ">", value = 20 },
    want = OK, want_files = { [CONF] = "defaults {\n\tpolling_interval 21\n}\n" },
    want_ran = { "pgrep multipathd", "multipathd reconfigure" },
  },
  {
    name = "historical form: fix of < on target changes nothing",
    action = "fix",
    files = { [CONF] = "defaults {\n\tpolling_interval\t10\n}\n" },
    rule = { key = "defaults.polling_interval", op = "<", value = 20 },
    want = OK, want_files = { [CONF] = "defaults {\n\tpolling_interval\t10\n}\n" }, want_not_ran = "multipathd",
  },
  {
    name = "the keywords of all the sections, in any order",
    files = { [CONF] = GOLDEN2 },
    rules = {
      { key = "defaults.path_grouping_policy", op = "=", value = "multibus" },
      { key = "overrides.user_friendly_names", op = "=", value = "yes" },
      { key = "blacklist.wwid", op = "=", value = "laal" },
      { key = "blacklist.wwid", op = "=", value = "*" },
      { key = "blacklist_exceptions.devnode", op = "=", value = "^hd[a-z]" },
      { key = "multipaths.multipath.{1DEC_____321816758474}.rr_weight", op = "=", value = "priorities" },
      { key = "devices.device.{HP}.{*}.alias", op = "=", value = "red" },
      { key = 'devices.device.{"IBM"}.{3S42}', op = "=", value = "x" },
      { key = "blacklist.device.{IBM}.{3S42}", op = "=", value = "x" },
      { key = "blacklist_exceptions.device.{HP}.{*}", op = "=", value = "x" },
    },
    want = OK,
    want_out = { "defaults.path_grouping_policy=multibus on target", 'the key devices.device.{"IBM"}.{3S42} is set' },
  },
  {
    name = "a value off target",
    files = { [CONF] = GOLDEN },
    rule = { key = "multipaths.multipath.{1DEC_____321816758474}.alias", op = "=", value = "blue" },
    want = NOK, want_out = "multipaths.multipath.{1DEC_____321816758474}.alias=blue is not set",
  },
  {
    name = "a value not in the list of the blacklist",
    files = { [CONF] = GOLDEN },
    rule = { key = "blacklist_exceptions.wwid", op = "=", value = "zzz" },
    want = NOK, want_out = "blacklist_exceptions.wwid=zzz is not set",
  },
  {
    name = "a keyword not set",
    files = { [CONF] = GOLDEN },
    rule = { key = "defaults.polling_interval", op = ">=", value = 10 },
    want = NOK, want_out = "the key defaults.polling_interval is not set",
  },
  {
    name = "a device not there",
    files = { [CONF] = GOLDEN },
    rules = {
      { key = "devices.device.{NETAPP}.{LUN}", op = "=", value = "x" },
      { key = "blacklist.device.{HP}.{3S42}", op = "=", value = "x" },
    },
    want = NOK, want_out = { "the key devices.device.{NETAPP}.{LUN} is not set", "the key blacklist.device.{HP}.{3S42} is not set" },
  },
  {
    name = "integer values, tab separated",
    files = { [CONF] = "defaults {\n\tpolling_interval\t10\n\tno_path_retry\t\"fail\"\n}\nblacklist {\n\twwid 600600000001\n}\n" },
    rules = {
      { key = "defaults.polling_interval", op = ">=", value = 5 },
      { key = "defaults.polling_interval", op = "<=", value = 10 },
      { key = "defaults.no_path_retry", op = "=", value = "fail" },
      { key = "blacklist.wwid", op = "=", value = 600600000001 },
    },
    want = OK,
  },
  {
    name = "integer values off target",
    files = { [CONF] = "defaults {\n\tpolling_interval\t10\n\tno_path_retry fail\n}\n" },
    rules = {
      { key = "defaults.polling_interval", op = "<=", value = 5 },
      { key = "defaults.no_path_retry", op = ">=", value = 3 },
    },
    want = NOK,
    want_out = { "the values of defaults.polling_interval are [10], one on these value should be less than or equal to 5",
      "should be greater than or equal to 3" },
  },
  {
    name = "malformed keys",
    files = { [CONF] = GOLDEN },
    rules = {
      { key = "fake.user_friendly_names", op = "=", value = "yes" },
      { key = "overrides", op = "=", value = "yes" },
      { key = "multipaths.zozo.att", op = "=", value = "yes" },
      { key = "devices.zozo.att", op = "=", value = "yes" },
      { key = "blacklist.falseSection", op = "=", value = "yes" },
    },
    want = NOK,
    want_out = { "the first word of key must be in", 'the key overrides is malformed: overrides must be followed by ".anotherSection"',
      'multipaths must be followed by ".multipath.{wwid}"', 'devices must be followed by ".device.{vendor}.{product}.attribute"',
      "unknown section falseSection" },
  },
  {
    name = "no multipath.conf",
    rule = { key = "defaults.polling_interval", op = "=", value = 10 },
    want = NOK,
  },
  {
    name = "invalid rules run none",
    files = { [CONF] = GOLDEN },
    rules = {
      { key = "defaults.user_friendly_names", op = "=", value = "yes" },
      { op = "=", value = "ok" },
      { key = "lala", value = "ok" },
      { key = "lala", op = "=" },
      { key = "lala", op = ">>>", value = "ok" },
      { key = "lala", op = "=", value = true },
      { key = "lala", op = ">=", value = "true" },
      { key = "lala.device.{vendor}", op = "=", value = "ok" },
      { key = "lala.multipath", op = "=", value = "ok" },
      { key = "defaults.alias", op = "=", value = "a\n}\nblacklist {" },
    },
    want = NOK,
    want_out = { "key should be in dict", "op should be equal to =, >=, <=, > or <", "value should be in dict",
      "value should be an int or a string", "value should be an int when using operators >=, <=, > or <",
      "device must be used with the form: device.{vendor}.{product}", "multipath must be used with the form: multipath.{WWID}",
      "must not hold line breaks" },
  },
  {
    name = "fixable is not applicable",
    action = "fixable",
    files = { [CONF] = GOLDEN },
    rule = { key = "defaults.polling_interval", op = "=", value = 10 },
    want = NA,
  },
  {
    name = "fix changes the values, keeps the comments, reconfigures multipathd",
    action = "fix",
    files = { [CONF] = { content = GOLDEN, mode = "0600" } },
    exec = RUNNING,
    rules = {
      { key = "defaults.path_grouping_policy", op = "=", value = "failover" },
      { key = "overrides.user_friendly_names", op = "=", value = "no" },
      { key = "devices.device.{HP}.{*}.alias", op = "=", value = "blue" },
    },
    want = OK,
    want_files = { [CONF] = { mode = "0600", content = replace(replace(replace(GOLDEN,
      "        path_grouping_policy    multibus", "\tpath_grouping_policy failover"),
      "        user_friendly_names     yes  #lalaal", "\tuser_friendly_names no #lalaal"),
      "               alias red #test", "\t\talias blue #test") } },
    want_ran = { "pgrep multipathd", "multipathd reconfigure" },
    want_out = "changing value of the key overrides.user_friendly_names to no",
  },
  {
    name = "fix adds a keyword in its section, or the section",
    action = "fix",
    files = { [CONF] = DEVICES },
    exec = RUNNING,
    rules = {
      { key = "defaults.lala", op = "=", value = 4 },
      { key = "defaults.polling_interval", op = ">=", value = 10 },
      { key = "overrides.no_path_retry", op = "=", value = "queue" },
    },
    want = OK,
    want_files = { [CONF] = DEVICES .. "defaults {\n\tpolling_interval 10\n\tlala 4\n}\noverrides {\n\tno_path_retry queue\n}\n" },
    want_out = "adding the key defaults.lala and its associated value 4 in /etc/multipath.conf",
  },
  {
    name = "fix adds a wwid to the blacklist, multipathd not running",
    action = "fix",
    files = { [CONF] = blacklist("blacklist") },
    exec = NOT_RUNNING,
    rule = { key = "blacklist.wwid", op = "=", value = 600600000001 },
    want = OK,
    want_files = { [CONF] = replace(blacklist("blacklist"), "blacklist {\n", "blacklist {\n\twwid 600600000001\n") },
    want_ran = "pgrep multipathd", want_not_ran = "multipathd",
  },
  {
    name = "fix adds the blacklist and its exceptions",
    action = "fix",
    files = { [CONF] = DEFAULTS },
    exec = RUNNING,
    rules = {
      { key = "blacklist.device.{vendor}.{product}", op = "=", value = "x" },
      { key = "blacklist_exceptions.wwid", op = "=", value = "3600" },
    },
    want = OK,
    want_files = { [CONF] = DEFAULTS .. 'blacklist {\n\tdevice {\n\t\tvendor "vendor"\n\t\tproduct "product"\n\t}\n}\n' ..
      "blacklist_exceptions {\n\twwid 3600\n}\n" },
  },
  {
    name = "fix adds a device to the blacklist exceptions",
    action = "fix",
    files = { [CONF] = blacklist("blacklist_exceptions") },
    exec = RUNNING,
    rule = { key = "blacklist_exceptions.device.{vendor}.{product}.vendor", op = "=", value = "vendor" },
    want = OK,
    want_files = { [CONF] = replace(blacklist("blacklist_exceptions"), "blacklist_exceptions {\n",
      'blacklist_exceptions {\n\tdevice {\n\t\tvendor "vendor"\n\t\tproduct "product"\n\t}\n') },
  },
  {
    name = "fix changes and adds keywords of multipaths",
    action = "fix",
    files = { [CONF] = MULTIPATHS },
    exec = RUNNING,
    rules = {
      { key = "multipaths.multipath.{1DEC_____321816758474}.alias", op = "=", value = "blue" },
      { key = "multipaths.multipath.{3600508b4000156d70001200000b0000}.idontexist", op = "=", value = "vendor" },
      { key = "multipaths.multipath.{test}.alias", op = "=", value = "green" },
    },
    want = OK,
    want_files = { [CONF] = MULTIPATHS_FIXED },
  },
  {
    name = "fix adds the multipaths section",
    action = "fix",
    files = { [CONF] = DEFAULTS },
    exec = RUNNING,
    rule = { key = "multipaths.multipath.{test}.alias", op = "=", value = "vendor" },
    want = OK,
    want_files = { [CONF] = DEFAULTS .. "multipaths {\n\tmultipath {\n\t\twwid test\n\t\talias vendor\n\t}\n}\n" },
  },
  {
    name = "fix adds keywords and devices to devices",
    action = "fix",
    files = { [CONF] = GOLDEN },
    exec = RUNNING,
    rules = {
      { key = "devices.device.{IBM}.{3S42}.idontexist", op = "=", value = "vendor" },
      { key = "devices.device.{NETAPP}.{LUN}", op = "=", value = "x" },
      { key = "devices.device.{vendor}.{product}.alias", op = "=", value = "a b" },
    },
    want = OK,
    want_files = { [CONF] = DEVICES_FIXED },
  },
  {
    name = "fix adds the devices section",
    action = "fix",
    files = { [CONF] = DEFAULTS },
    exec = RUNNING,
    rule = { key = "devices.device.{vendor}.{product}.alias", op = "<=", value = 3 },
    want = OK,
    want_files = { [CONF] = DEFAULTS .. 'devices {\n\tdevice {\n\t\tvendor "vendor"\n\t\tproduct "product"\n\t\talias 3\n\t}\n}\n' },
  },
  {
    name = "the fixed files are on target",
    files = { [CONF] = replace(DEVICES_FIXED, MULTIPATHS, MULTIPATHS_FIXED) },
    rules = {
      { key = "devices.device.{IBM}.{3S42}.idontexist", op = "=", value = "vendor" },
      { key = "devices.device.{NETAPP}.{LUN}", op = "=", value = "x" },
      { key = "devices.device.{vendor}.{product}.alias", op = "=", value = "a b" },
      { key = "devices.device.{HP}.{*}.alias", op = "=", value = "red" },
      { key = "multipaths.multipath.{1DEC_____321816758474}.alias", op = "=", value = "blue" },
      { key = "multipaths.multipath.{3600508b4000156d70001200000b0000}.idontexist", op = "=", value = "vendor" },
      { key = "multipaths.multipath.{test}.alias", op = "=", value = "green" },
    },
    want = OK,
  },
  {
    name = "fix on target changes nothing",
    action = "fix",
    files = { [CONF] = GOLDEN },
    exec = RUNNING,
    rule = { key = "defaults.path_grouping_policy", op = "=", value = "multibus" },
    want = OK, want_files = { [CONF] = GOLDEN }, want_not_ran = { "pgrep", "multipathd" },
  },
  {
    name = "fix of a malformed key",
    action = "fix",
    files = { [CONF] = GOLDEN },
    rule = { key = "fake.user_friendly_names", op = "=", value = "yes" },
    want = NOK, want_files = { [CONF] = GOLDEN }, want_out = "the first word of key must be in",
  },
  {
    name = "fix and a failed reconfigure",
    action = "fix",
    files = { [CONF] = DEFAULTS },
    exec = { ["pgrep multipathd"] = { stdout = "812\n" }, ["multipathd reconfigure"] = { rc = 1, stderr = "timeout\n" } },
    rule = { key = "defaults.polling_interval", op = "=", value = 10 },
    want = NOK, want_out = "error in command line multipathd reconfigure: exit status 1: timeout",
  },
}

return obj
