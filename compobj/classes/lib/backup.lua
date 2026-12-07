-- backup: the copy of a file a fix is about to change, in the backup
-- directory of the session of the agent, $OSVC_PATH_VAR/compliance_backup/
-- <OSVC_SESSION_UUID>/<path>, once a session: the file as it was before the
-- run. The engine purges the copies of the old sessions.
local backup = {}

local function dirname(p)
  return p:match("^(.*)/[^/]*$") or "."
end

-- path returns where the copy of the file goes, nil outside of a session
-- of the agent.
function backup.path(path)
  local session, var = sys.getenv("OSVC_SESSION_UUID") or "", sys.getenv("OSVC_PATH_VAR") or ""
  if session == "" or var == "" then return nil end
  return var .. "/compliance_backup/" .. session .. "/" .. (path:gsub("^/+", ""))
end

-- save copies the file before a fix changes it, its mode kept: true when
-- copied, or nothing to copy (no file, no session, a copy already), nil and
-- the error otherwise.
function backup.save(path)
  if not fs.exists(path) then return true end
  local b = backup.path(path)
  if b == nil or fs.exists(b) then return true end
  local dir = dirname(b)
  if not fs.exists(dir) then
    local ok, err = pcall(fs.mkdir, dir, "0700")
    if not ok then return nil, string.format("create dir %s: %s", dir, err) end
  end
  local data, err = fs.read(path)
  if data == nil then return nil, string.format("read %s: %s", path, err) end
  local st = fs.stat(path)
  local ok
  ok, err = pcall(fs.write, b, data, { mode = st and st.mode or 384 })
  if not ok then return nil, string.format("backup copy of %s => %s: %s", path, b, err) end
  log.info("backup of %s in %s", path, b)
  return true
end

return backup
