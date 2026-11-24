-- linefile: the text files the lineinfile and blockinfile classes edit:
-- their lines with their line breaks, the attributes of the file, and the
-- write of a fix. A line is compared without its line break, so a CRLF
-- file is read as its lines and keeps its line breaks.
local args = require("args")
local backup = require("backup")
local fileutil = require("fileutil")

local linefile = {}

-- ALIASES are the other names of the arguments shared by the classes.
linefile.ALIASES = { dest = "path", destfile = "path", name = "path" }

-- UNSUPPORTED are the file arguments the classes refuse, with the reason.
linefile.UNSUPPORTED = {
  validate = "the engine runs no command on the new content before replacing the file",
  unsafe_writes = "the file is always replaced atomically",
  attributes = "the attributes of the file system (chattr) are not set",
  seuser = "the SELinux context of the file is not set",
  serole = "the SELinux context of the file is not set",
  setype = "the SELinux context of the file is not set",
  selevel = "the SELinux context of the file is not set",
  follow = "the symbolic links of path are always followed",
}

-- normalize returns the rule with the aliases of its arguments replaced by
-- their names, or nil and why when an argument is given twice.
function linefile.normalize(rule, aliases)
  local r = {}
  for k, v in pairs(rule) do
    local name = aliases[k] or k
    if r[name] ~= nil then return nil, string.format("%s is given twice, through an alias", name) end
    r[name] = v
  end
  return r
end

-- validate returns why the shared arguments of the rule are invalid: path,
-- mode, owner, group and the booleans.
function linefile.validate(r, bools)
  if type(r.path) ~= "string" or r.path == "" then return "path is mandatory" end
  if r.path:sub(1, 1) ~= "/" then return "path must be absolute" end
  if r.path:find("[%z\n]") then return "invalid path" end
  if r.path:sub(-1) == "/" then return "path must name a file, not a directory" end
  if r.state ~= nil and r.state ~= "present" and r.state ~= "absent" then
    return "state must be present or absent"
  end
  if r.mode ~= nil then
    local m, err = fs.mode(r.mode)
    if m == nil then return "mode must be octal, as \"0644\": " .. tostring(err) end
  end
  for _, k in ipairs({ "owner", "group" }) do
    local v = r[k]
    if v ~= nil and not ((type(v) == "string" and v ~= "" and not v:find("[:%s]")) or (type(v) == "number" and v >= 0 and v % 1 == 0)) then
      return k .. " must be a name or an id"
    end
  end
  return args.check_bools(r, bools)
end

-- compile returns the compiled regular expression of the argument k of
-- the rule, or nil and why.
function linefile.compile(r, k)
  if type(r[k]) ~= "string" then return nil, k .. " must be a string" end
  local x, err = re.compile(r[k])
  if x == nil then return nil, string.format("%s %s: %s", k, r[k], err) end
  return x
end

local function dirname(p)
  local d = p:match("^(.*)/[^/]*$")
  if d == nil or d == "" then return "/" end
  return d
end

-- resolve returns the path the symbolic links of path lead to: the file a
-- fix replaces, or nil and why.
local function resolve(path)
  for _ = 1, 40 do
    local st, err = fs.lstat(path)
    if err ~= nil then return nil, err end
    if st == nil or st.type ~= "link" then return path end
    local t
    t, err = fs.readlink(path)
    if t == nil then return nil, err end
    if t:sub(1, 1) ~= "/" then t = dirname(path) .. "/" .. t end
    path = t
  end
  return nil, path .. ": too many levels of symbolic links"
end

-- load returns the file of the path: {path, exists, lines, eol}, a line
-- {text, eol}, eol the line break of the file ("\r\n" when its first line
-- ends so, "\n" otherwise); nil and why when it can't be read.
function linefile.load(path)
  local real, err = resolve(path)
  if real == nil then return nil, err end
  local f = { path = real, exists = false, lines = {}, eol = "\n" }
  local st
  st, err = fs.stat(real)
  if err ~= nil then return nil, err end
  if st == nil then return f end
  if st.type == "dir" then return nil, path .. " is a directory" end
  if st.type ~= "file" then return nil, path .. " is not a regular file" end
  local content
  content, err = fs.read(real)
  if content == nil then return nil, err end
  f.exists = true
  local start = 1
  while start <= #content do
    local i = content:find("\n", start, true)
    local raw, eol
    if i == nil then
      raw, eol = content:sub(start), ""
      start = #content + 1
    else
      raw, eol = content:sub(start, i - 1), "\n"
      start = i + 1
    end
    local cr = raw:match("\r+$") or ""
    f.lines[#f.lines + 1] = { text = raw:sub(1, #raw - #cr), eol = cr .. eol }
  end
  if f.lines[1] ~= nil and f.lines[1].eol == "\r\n" then f.eol = "\r\n" end
  return f
end

-- line returns a new line of the file f.
function linefile.line(f, s)
  return { text = s, eol = f.eol }
end

-- same returns whether two lists of lines hold the same texts: their line
-- breaks are not compared.
function linefile.same(a, b)
  if #a ~= #b then return false end
  for i = 1, #a do
    if a[i].text ~= b[i].text then return false end
  end
  return true
end

-- render returns the content of the lines, a line break added to a line
-- followed by another one.
function linefile.render(f, lines)
  local l = {}
  for i, x in ipairs(lines) do
    local eol = x.eol
    if eol == "" and i < #lines then eol = f.eol end
    l[#l + 1] = x.text .. eol
  end
  return table.concat(l)
end

-- owners returns the uid and gid of the rule, -1 for none, or nil and why.
local function owners(r)
  local uid, err = fileutil.owner_id(r.owner, "user")
  if uid == nil then return nil, nil, err end
  local gid
  gid, err = fileutil.owner_id(r.group, "group")
  if gid == nil then return nil, nil, err end
  return uid, gid
end

-- attrs returns the differences of the mode and ownership of the existing
-- file with the ones of the rule: a list of {what, msg}; nil and why when
-- they can't be told.
function linefile.attrs(r, path)
  if r.mode == nil and r.owner == nil and r.group == nil then return {} end
  local uid, gid, err = owners(r)
  if uid == nil then return nil, err end
  local st
  st, err = fs.stat(path)
  if st == nil then return nil, err or (path .. " does not exist") end
  local l = {}
  if r.mode ~= nil then
    local m = fs.mode(r.mode)
    if st.mode ~= m then
      l[#l + 1] = { what = "mode", value = m, msg = string.format("mode is %s, target: %s", fs.octal(st.mode), fs.octal(m)) }
    end
  end
  if uid >= 0 and st.uid ~= uid then
    l[#l + 1] = { what = "owner", value = uid, msg = string.format("uid is %d, target: %d", st.uid, uid) }
  end
  if gid >= 0 and st.gid ~= gid then
    l[#l + 1] = { what = "group", value = gid, msg = string.format("gid is %d, target: %d", st.gid, gid) }
  end
  return l
end

-- fix_attrs sets the mode and ownership of the rule on the file, and
-- returns OK or NOK.
function linefile.fix_attrs(r, path, label)
  local diffs, err = linefile.attrs(r, path)
  if diffs == nil then
    log.err("%s: %s", label, err)
    return NOK
  end
  local ret = OK
  for _, d in ipairs(diffs) do
    local ok
    if d.what == "mode" then
      ok, err = pcall(fs.chmod, path, d.value)
    elseif d.what == "owner" then
      ok, err = pcall(fs.chown, path, d.value, -1)
    else
      ok, err = pcall(fs.chown, path, -1, d.value)
    end
    if ok then
      log.info("%s: %s, fixed", label, d.msg)
    else
      log.err("%s: %s: %s", label, d.msg, tostring(err))
      ret = NOK
    end
  end
  return ret
end

-- write replaces the content of the file f with the lines, a backup copy
-- made first when the rule asks for it, and creates it with the mode and
-- ownership of the rule, its directory too, when it does not exist. It
-- returns OK or NOK.
function linefile.write(r, f, lines, label)
  local opts = {}
  if args.bool(r.backup) and f.exists then
    local ok, err = backup.save(f.path)
    if not ok then
      log.err("%s: backup: %s", label, err)
      return NOK
    end
  end
  if not f.exists then
    local uid, gid, err = owners(r)
    if uid == nil then
      log.err("%s: %s", label, err)
      return NOK
    end
    opts = { uid = uid, gid = gid }
    if r.mode ~= nil then opts.mode = fs.mode(r.mode) end
    local dir = dirname(f.path)
    if fs.stat(dir) == nil then
      local ok
      ok, err = pcall(fs.mkdir, dir, "0755")
      if not ok then
        log.err("%s: create the directory %s: %s", label, dir, tostring(err))
        return NOK
      end
      log.info("%s: directory %s created", label, dir)
    end
  end
  local ok, err = pcall(fs.write, f.path, linefile.render(f, lines), opts)
  if not ok then
    log.err("%s: %s", label, tostring(err))
    return NOK
  end
  return OK
end

return linefile
