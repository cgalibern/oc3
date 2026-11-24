-- accounts_fix: helpers shared by the user, group and group_membership
-- classes: the rules of these classes are dicts of accounts, merged across
-- the rules as the Go objects did, the messages of the checks given in a
-- check only, the account commands run with their combined output.
local text = require("text")

local M = {}

-- vinfo and verr log the messages of a check: a fix runs the checks too,
-- silently, as the Go objects did (verbose in a check only).
function M.vinfo(...)
  if not sys.fixing then log.info(...) end
end

function M.verr(...)
  if not sys.fixing then log.err(...) end
end

function M.is_int(v)
  return type(v) == "number" and v % 1 == 0
end

-- sorted_names returns the keys of a dict, sorted.
function M.sorted_names(t)
  local l = {}
  for k in pairs(t) do l[#l + 1] = k end
  table.sort(l)
  return l
end

-- nsswitch_files returns whether the databases of the name service switch
-- named in dbs use the local files. Each database of the list with a line
-- must have "files" in it; first_only decides on the first line of a
-- database alone. A database with no line, or no /etc/nsswitch.conf (musl
-- has none), uses the files, as glibc and musl do.
function M.nsswitch_files(dbs, first_only)
  if not fs.exists("/etc/nsswitch.conf") then return true end
  local content, err = fs.read("/etc/nsswitch.conf")
  if content == nil then return false, err end
  local found = {}
  for _, line in ipairs(text.lines(content)) do
    local f = text.split(line)
    if #f >= 1 then
      for _, db in ipairs(dbs) do
        if f[1] == db .. ":" and not (first_only and found[db] ~= nil) then
          found[db] = found[db] or false
          for _, w in ipairs(f) do
            if w == "files" then found[db] = true end
          end
        end
      end
    end
  end
  for _, db in ipairs(dbs) do
    if found[db] == false then return false end
  end
  return true
end

-- entry returns the fields of the line of the name in the content of an
-- account file (passwd, group, shadow), nil when no line has it.
function M.entry(content, name, max)
  for _, line in ipairs(text.lines(content or "")) do
    local f = text.split(line, ":")
    if f[1] == name then
      if max ~= nil and #f > max then
        -- the last field keeps its ':', as strings.SplitN
        local head = {}
        for i = 1, max - 1 do head[i] = f[i] end
        local rest = {}
        for i = max, #f do rest[#rest + 1] = f[i] end
        head[max] = table.concat(rest, ":")
        f = head
      end
      return f
    end
  end
  return nil
end

-- run runs a command changing the system, and returns whether it exited
-- 0 and its combined output.
function M.run(argv, opts)
  local r = cmd.change(argv, opts)
  local out = text.trim((r.stdout or "") .. (r.stderr or ""))
  if r.rc ~= 0 then
    return false, string.format("exit status %d: %s", r.rc, out)
  end
  return true, out
end

-- merger returns the store of the accounts of the rules, merged across the
-- rules as the Go objects merged them when they were added: validate adds
-- the accounts of each rule (add), in the order of the rules, before any
-- rule runs; check and fix then take the accounts a rule brought first
-- (take), the accounts of an earlier rule merged into.
--
--   find(entries, name) returns the entry of an earlier rule the account
--   merges into, merge(entry, name, data) merges it.
function M.merger(find, merge)
  local m = { entries = {}, validated = 0, ran = 0 }

  -- start begins the accounts of the next rule validated.
  function m.start()
    m.validated = m.validated + 1
  end

  function m.add(name, data)
    local e = find(m.entries, name)
    if e ~= nil then
      merge(e, name, data)
      return
    end
    m.entries[#m.entries + 1] = { owner = m.validated, name = name, data = data }
  end

  -- take returns the entries of the next rule run, {name, data} in the
  -- order they were added; fallback(rule) returns the entries of a rule
  -- that was not validated.
  function m.take(rule, fallback)
    m.ran = m.ran + 1
    if m.ran > m.validated then return fallback(rule) end
    local l = {}
    for _, e in ipairs(m.entries) do
      if e.owner == m.ran then l[#l + 1] = e end
    end
    return l
  end

  return m
end

return M
