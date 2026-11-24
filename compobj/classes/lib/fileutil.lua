-- fileutil: helpers shared by the file classes (file, fileprop, fileinc,
-- symlink, remove_files): the keys of a rule, the wildcards of a content,
-- the content of a reference, and the existence, ownership and mode of a
-- path.
local account = require("account")
local om = require("om")

local fileutil = {}

-- norm returns the rule with its keys in lower case, as the json decoding
-- of the agents matched them: {"Symlink": ...} is {"symlink": ...}. A key
-- already in lower case wins.
function fileutil.norm(rule)
  if type(rule) ~= "table" then return rule end
  local t = {}
  for k, v in pairs(rule) do
    if type(k) == "string" then
      local lk = k:lower()
      if lk == k or t[lk] == nil then t[lk] = v end
    else
      t[k] = v
    end
  end
  return t
end

-- vinfo and verr log the messages a check prints, quiet during a fix, as the
-- verbose messages of the agents.
function fileutil.vinfo(...)
  if not sys.fixing then log.info(...) end
end

function fileutil.verr(...)
  if not sys.fixing then log.err(...) end
end

-- subst returns s with its wildcards replaced: %%HOSTNAME%%,
-- %%SHORT_HOSTNAME%% and %%ENV:VAR%%, VAR read as OSVC_COMP_VAR unless it
-- starts with OSVC_.
function fileutil.subst(s)
  s = s:gsub("%%%%HOSTNAME%%%%", function() return sys.hostname end)
  s = s:gsub("%%%%SHORT_HOSTNAME%%%%", function() return sys.short_hostname end)
  s = s:gsub("%%%%ENV:([A-Z_][A-Z0-9_]*)%%%%", function(name)
    if name:sub(1, 5) ~= "OSVC_" then name = "OSVC_COMP_" .. name end
    return sys.getenv(name) or ""
  end)
  return s
end

-- is_safe returns whether a reference names a file of the safe of the
-- collector.
function fileutil.is_safe(ref)
  return type(ref) == "string" and ref:sub(1, 4) == "safe"
end

-- fetch returns the content a reference points to, a file of the safe of
-- the collector (safe://...) or an url, or nil and the error.
function fileutil.fetch(ref)
  if type(ref) ~= "string" or ref == "" then return nil, "no reference" end
  if fileutil.is_safe(ref) then return om.safe_get(ref) end
  return http.get(ref)
end

-- isdirpath returns whether the path of a rule names a directory: it ends
-- with a /.
function fileutil.isdirpath(path)
  return path:sub(-1) == "/"
end

-- owner_id returns the id of an owner of a rule: a number, a name resolved
-- by the name service, -1 to keep it for no owner, or nil and the error.
function fileutil.owner_id(v, what)
  if type(v) == "number" then
    if v >= 0 then return math.floor(v) end
    return math.ceil(v)
  end
  if type(v) ~= "string" then return -1 end
  if tonumber(v) ~= nil then return tonumber(v) end
  local rec, err
  if what == "user" then rec, err = account.user(v) else rec, err = account.group(v) end
  if rec == nil then
    if err ~= nil then return nil, err end
    return nil, string.format("the %s %s does not exist", what, v)
  end
  if what == "user" then return rec.uid end
  return rec.gid
end

-- valid_mode returns nil for a mode of a rule, an integer of octal digits
-- (644), or why not.
function fileutil.valid_mode(mode)
  if mode == nil then return nil end
  if type(mode) ~= "number" or mode % 1 ~= 0 then
    return "mode must be an integer in octal form, as 644"
  end
  return nil
end

-- check_exists returns OK when the path exists, NOK otherwise.
function fileutil.check_exists(path)
  if path == "" then
    fileutil.verr("the file %s does not exist", path)
    return NOK
  end
  local st, err = fs.lstat(path)
  if err ~= nil then
    fileutil.verr("can't check if the file %s exist: %s", path, err)
    return NOK
  end
  if st == nil then
    fileutil.verr("the file %s does not exist", path)
    return NOK
  end
  return OK
end

-- fix_exists creates the path: a directory for a path ending with a /, an
-- empty file otherwise, its parent directories created.
function fileutil.fix_exists(path)
  if path == "" then
    log.err("can't create the file: %s", path)
    return NOK
  end
  if fileutil.isdirpath(path) then
    local ok = pcall(fs.mkdir, path, "0755")
    if not ok then
      log.err("can't create the dir: %s", path)
      return NOK
    end
    log.info("create the dir %s", path)
    return OK
  end
  local dir = path:match("^(.*)/[^/]*$")
  if dir ~= nil and dir ~= "" and fs.stat(dir) == nil then
    local ok, err = pcall(fs.mkdir, dir, "0755")
    if not ok then
      log.err("%s", tostring(err))
      return NOK
    end
  end
  local ok = pcall(fs.write, path, "")
  if not ok then
    log.err("can't create the file: %s", path)
    return NOK
  end
  log.info("create the file %s", path)
  return OK
end

-- owners returns the uid and gid of a rule, -1 for none, or nil.
local function owners(rule, logf)
  local ok = true
  local uid, err = fileutil.owner_id(rule.uid, "user")
  if uid == nil then
    logf("%s", err)
    ok = false
  end
  local gid
  gid, err = fileutil.owner_id(rule.gid, "group")
  if gid == nil then
    logf("%s", err)
    ok = false
  end
  if not ok then return nil end
  return uid, gid
end

-- check_ownership returns whether the owner and group of the path are the
-- ones of the rule.
function fileutil.check_ownership(rule)
  local uid, gid = owners(rule, fileutil.verr)
  if uid == nil then return NOK end
  local st, err = fs.stat(rule.path)
  if st == nil then
    fileutil.verr("file %s get current ownership: %s", rule.path, err or "no such file or directory")
    return NOK
  end
  local ret = OK
  if uid >= 0 then
    if st.uid ~= uid then
      fileutil.verr("file %s uid should be %d but is %d", rule.path, uid, st.uid)
      ret = NOK
    else
      fileutil.vinfo("file %s uid is %d", rule.path, uid)
    end
  end
  if gid >= 0 then
    if st.gid ~= gid then
      fileutil.verr("file %s gid should be %d but is %d", rule.path, gid, st.gid)
      ret = NOK
    else
      fileutil.vinfo("file %s gid is %d", rule.path, gid)
    end
  end
  return ret
end

function fileutil.fix_ownership(rule)
  local uid, gid = owners(rule, log.err)
  if uid == nil then return NOK end
  local ok, err = pcall(fs.chown, rule.path, uid, gid)
  if not ok then
    log.err("file %s ownership set to %d:%d failed: %s", rule.path, uid, gid, tostring(err))
    return NOK
  end
  log.info("file %s ownership set to %d:%d", rule.path, uid, gid)
  return OK
end

-- check_mode returns whether the mode of the path is the one of the rule,
-- NA for no mode.
function fileutil.check_mode(rule)
  if rule.mode == nil then return NA end
  local target, err = fs.mode(rule.mode)
  if target == nil then
    fileutil.verr("file %s parse target mode: %s", rule.path, err)
    return NOK
  end
  local st
  st, err = fs.stat(rule.path)
  if st == nil then
    fileutil.verr("file %s get current mode: %s", rule.path, err or "no such file or directory")
    return NOK
  end
  if st.mode == target then
    fileutil.vinfo("file %s mode is %s", rule.path, fs.octal(target))
    return OK
  end
  fileutil.verr("file %s mode should be %s but is %s", rule.path, fs.octal(target), fs.octal(st.mode))
  return NOK
end

function fileutil.fix_mode(rule)
  local target, err = fs.mode(rule.mode)
  if target == nil then
    log.err("file %s parse target mode: %s", rule.path, err)
    return NOK
  end
  local ok
  ok, err = pcall(fs.chmod, rule.path, target)
  if not ok then
    log.err("file %s mode set to %s failed: %s", rule.path, fs.octal(target), tostring(err))
    return NOK
  end
  log.info("file %s mode set to %s", rule.path, fs.octal(target))
  return OK
end

-- merge merges the exit codes of two checks: a NOK wins, then an OK.
function fileutil.merge(a, b)
  if a == NOK or b == NOK then return NOK end
  if a == OK or b == OK then return OK end
  return NA
end

return fileutil
