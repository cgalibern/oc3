-- account: the users and groups, as the name service switch resolves them
-- (getent), the local files when getent is missing.
local text = require("text")

local account = {}

-- valid_name returns nil for a user or group name the account tools take
-- as a name, or why not: a name starting with "-" would be read as an
-- option, a ":" or a line break would end a field or a record of the
-- account files and of the lines fed to chpasswd. deletable allows the
-- leading "-" marking a name to delete.
function account.valid_name(name, deletable)
  if type(name) ~= "string" then return "the name is not a string" end
  local s = name
  if deletable and s:sub(1, 1) == "-" then s = s:sub(2) end
  if s == "" or s:sub(1, 1) == "-" or s:find("[:\r\n]") then
    return "invalid user or group name " .. string.format("%q", name)
  end
  return nil
end

-- valid_hash returns nil for a password hash, or why not.
function account.valid_hash(s)
  if type(s) ~= "string" or s:find("[:\r\n]") then
    return "invalid password hash: a hash holds no ':' nor line break"
  end
  return nil
end

local function lookup(db, key, file)
  -- No account is named with a leading '-', which getent would read as an
  -- option: the getent of musl refuses "--".
  if tostring(key):sub(1, 1) == "-" then return nil end
  if cmd.which("getent") then
    local r = cmd.read({ "getent", db, tostring(key) })
    if r.rc == 2 then return nil end
    if r.rc ~= 0 then return nil, string.format("getent %s %s: %s", db, key, text.trim(r.stderr)) end
    return text.split(text.lines(r.stdout)[1] or "", ":")
  end
  local content, err = fs.read(file)
  if content == nil then return nil, err end
  for _, line in ipairs(text.lines(content)) do
    local f = text.split(line, ":")
    if f[1] == tostring(key) or f[3] == tostring(key) then return f end
  end
  return nil
end

-- user returns {name, uid, gid, gecos, home, shell} of a user name or uid,
-- nil when there is none, nil and an error when the lookup fails.
function account.user(key)
  local f, err = lookup("passwd", key, "/etc/passwd")
  if f == nil then return nil, err end
  return { name = f[1], uid = tonumber(f[3]), gid = tonumber(f[4]), gecos = f[5] or "",
           home = f[6] or "", shell = f[7] or "" }
end

-- group returns {name, gid, members} of a group name or gid, nil when
-- there is none, nil and an error when the lookup fails.
function account.group(key)
  local f, err = lookup("group", key, "/etc/group")
  if f == nil then return nil, err end
  local members = {}
  if f[4] ~= nil and f[4] ~= "" then members = text.split(f[4], ",") end
  return { name = f[1], gid = tonumber(f[3]), members = members }
end

-- uid returns the uid of a user name or number, nil and an error for an
-- unknown user.
function account.uid(v)
  if type(v) == "number" then return v end
  if tonumber(v) ~= nil then return tonumber(v) end
  local u, err = account.user(v)
  if u == nil then return nil, err or ("unknown user " .. tostring(v)) end
  return u.uid
end

-- gid returns the gid of a group name or number, nil and an error for an
-- unknown group.
function account.gid(v)
  if type(v) == "number" then return v end
  if tonumber(v) ~= nil then return tonumber(v) end
  local g, err = account.group(v)
  if g == nil then return nil, err or ("unknown group " .. tostring(v)) end
  return g.gid
end

return account
