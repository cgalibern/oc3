-- mount: a filesystem entry of /etc/fstab, and its mounted state.
local text = require("text")
local args = require("args")
local backup = require("backup")

local FSTAB = "/etc/fstab"
local MOUNTINFO = "/proc/self/mountinfo"
local MOUNTS = "/proc/mounts"

local STATES = { mounted = true, present = true, unmounted = true, absent = true }

local KNOWN = {
  path = true, src = true, fstype = true, opts = true, opts_include = true, dump = true, passno = true,
  state = true, fstab = true, backup = true, boot = true,
}

local UNSUPPORTED = {
  name = "the mount point is named path",
  opts_no_log = "the output of a run is not filtered",
}

-- The options the kernel shows in the mount table, by kind: the last option
-- of a kind given wins, as mount reads them. test tells whether the live
-- options l (a set) honor the option.
local function has(o) return function(l) return l[o] == true end end
local function hasnt(o) return function(l) return l[o] ~= true end end

local VFS = {
  ro = { kind = "rw", test = has("ro") },
  rw = { kind = "rw", test = hasnt("ro") },
  nodev = { kind = "dev", test = has("nodev") },
  dev = { kind = "dev", test = hasnt("nodev") },
  nosuid = { kind = "suid", test = has("nosuid") },
  suid = { kind = "suid", test = hasnt("nosuid") },
  noexec = { kind = "exec", test = has("noexec") },
  exec = { kind = "exec", test = hasnt("noexec") },
  nosymfollow = { kind = "symfollow", test = has("nosymfollow") },
  symfollow = { kind = "symfollow", test = hasnt("nosymfollow") },
  noatime = { kind = "atime", test = has("noatime") },
  relatime = { kind = "atime", test = has("relatime") },
  strictatime = { kind = "atime", test = function(l) return not l.noatime and not l.relatime end },
  atime = { kind = "atime", test = hasnt("noatime") },
  norelatime = { kind = "atime", test = hasnt("relatime") },
  nodiratime = { kind = "diratime", test = has("nodiratime") },
  diratime = { kind = "diratime", test = hasnt("nodiratime") },
  sync = { kind = "sync", test = has("sync") },
  async = { kind = "sync", test = hasnt("sync") },
  dirsync = { kind = "dirsync", test = has("dirsync") },
  lazytime = { kind = "lazytime", test = has("lazytime") },
  nolazytime = { kind = "lazytime", test = hasnt("lazytime") },
}

-- defaults, as mount reads it: the kernel part of it.
local DEFAULTS = { "rw", "suid", "dev", "exec", "async" }

-- The options of fstab mount(8) handles itself, not given to a mount
-- command naming the source and the mount point.
local function userspace(o)
  return o == "auto" or o == "noauto" or o == "nofail" or o == "_netdev" or o:sub(1, 2) == "x-" or o:sub(1, 8) == "comment="
end

local obj = {
  class = "mount",
  prefix = "OSVC_COMP_MOUNT_",
  description = [[
* Verify a filesystem entry of fstab, and its mounted state
* state mounted: the entry in fstab, the mount point created, the filesystem mounted with the options of the entry
* state present: the entry in fstab only, the mount untouched
* state unmounted: the filesystem unmounted, fstab untouched
* state absent: the entry removed from fstab, the filesystem unmounted; the mount point directory is kept
* The options of an entry compare as sets, defaults aside: opts is the whole list
* opts_include lists options the entry and the mount must have, the others free: as /tmp with nodev,nosuid,noexec; src, fstype, dump and passno not given are those of the entry then
* The live mount is read from /proc/self/mountinfo: its source and type, and the options the kernel shows (ro, nodev, nosuid, noexec, noatime, relatime...); the options of the filesystem itself (size=, mode=...) are checked in fstab only
* The fix remounts a filesystem mounted with other options, or whose entry it changed; it does not unmount a filesystem mounted from another source
* fstab is backed up before a change, always
* boot false adds noauto to the entry
]],
  example = { path = "/tmp", src = "tmpfs", fstype = "tmpfs", opts = "nodev,nosuid,noexec,mode=1777", state = "mounted" },
  form = {
    desc = "A rule setting a filesystem entry of fstab and its mounted state.",
    inputs = {
      { id = "path", label = "Mount point", type = "string", mandatory = true,
        help = "The absolute path of the mount point." },
      { id = "src", label = "Source", type = "string",
        help = "The device or remote filesystem to mount, as /dev/vg0/lv1, UUID=..., tmpfs or server:/export. Mandatory with state mounted or present, unless opts_include is set and the entry exists." },
      { id = "fstype", label = "Type", type = "string",
        help = "The filesystem type, as ext4, xfs, tmpfs or nfs. Mandatory with state mounted or present, unless opts_include is set and the entry exists." },
      { id = "opts", label = "Options", type = "string", default = "defaults",
        help = "The comma-separated mount options of the entry, the whole list, compared as a set." },
      { id = "opts_include", label = "Included options", type = "string",
        help = "Comma-separated mount options the entry and the mount must have, the other options free. Exclusive with opts. The fix adds them to the entry, removing their opposites (exec for noexec)." },
      { id = "dump", label = "Dump", type = "integer", default = 0,
        help = "The dump field of the entry." },
      { id = "passno", label = "Pass number", type = "integer", default = 0,
        help = "The fsck pass field of the entry." },
      { id = "state", label = "State", type = "string", mandatory = true, default = "mounted",
        candidates = { "mounted", "present", "unmounted", "absent" },
        help = "mounted: in fstab and mounted. present: in fstab only. unmounted: not mounted, fstab untouched. absent: not in fstab and not mounted." },
      { id = "fstab", label = "fstab", type = "string", default = FSTAB,
        help = "The path of the fstab file." },
      { id = "boot", label = "Mounted at boot", type = "boolean", default = true,
        help = "false adds noauto to the options of the entry." },
      { id = "backup", label = "Backup", type = "boolean", default = true,
        help = "Accepted for compatibility: fstab is always backed up before a change." },
    },
  },
}

-- escape returns s as fstab and the mount table write a field.
local function escape(s)
  return (s:gsub("\\", "\\134"):gsub(" ", "\\040"):gsub("\t", "\\011"))
end

local function unescape(s)
  return (s:gsub("\\(%d%d%d)", function(o) return string.char(tonumber(o, 8)) end))
end

-- normpath returns the path without its trailing slashes.
local function normpath(p)
  if p == "/" then return p end
  return (p:gsub("/+$", ""))
end

-- optlist returns the options of a value of a rule, a comma-separated
-- string or a list, nil and why when invalid.
local function optlist(v, key)
  local l = {}
  if type(v) == "string" then
    if v == "" then return nil, key .. " is empty" end
    l = text.split(v, ",")
  elseif type(v) == "table" and #v > 0 then
    for _, o in ipairs(v) do l[#l + 1] = o end
  else
    return nil, key .. " must be a comma-separated string"
  end
  for _, o in ipairs(l) do
    if type(o) ~= "string" or o == "" or o:find("[%s%c,]") or o:sub(1, 1) == "-" then
      return nil, "invalid " .. key .. " " .. tostring(v)
    end
  end
  return l
end

local function intarg(v)
  local n = tonumber(v)
  if n == nil or n % 1 ~= 0 or n < 0 or n > 9 then return nil end
  return n
end

local function fstab_path(rule) return rule.fstab or FSTAB end
local function mountpoint(rule) return normpath(rule.path) end
local function include_mode(rule) return rule.opts_include ~= nil end

-- seen, the mount points of the rules of the run, by fstab.
local seen = {}

function obj.validate(rule)
  if type(rule) ~= "table" then return "a rule is a dict" end
  local err = args.check_keys(rule, KNOWN, UNSUPPORTED)
  if err then return err end
  err = args.check_bools(rule, { "backup", "boot" })
  if err then return err end
  if type(rule.path) ~= "string" or rule.path:sub(1, 1) ~= "/" or rule.path:find("%c") then
    return "path must be an absolute path"
  end
  for _, part in ipairs(text.split(rule.path, "/")) do
    if part == "." or part == ".." then return "path must be a normalized absolute path" end
  end
  if rule.state == "remounted" then
    return "state remounted is an action, not a state: mounted remounts a filesystem mounted with other options"
  end
  if not STATES[rule.state] then return "state must be mounted, present, unmounted or absent" end
  if rule.fstab ~= nil and (type(rule.fstab) ~= "string" or rule.fstab:sub(1, 1) ~= "/" or rule.fstab:find("%c")) then
    return "fstab must be an absolute path"
  end
  if rule.src ~= nil and (type(rule.src) ~= "string" or rule.src == "" or rule.src:find("%c") or rule.src:sub(1, 1) == "-") then
    return "invalid src " .. tostring(rule.src)
  end
  if rule.fstype ~= nil and not args.is_word(rule.fstype, "%w_.+,-") then
    return "invalid fstype " .. tostring(rule.fstype)
  end
  if rule.opts ~= nil and rule.opts_include ~= nil then
    return "opts and opts_include are exclusive: opts is the whole list of options, opts_include a part of it"
  end
  local opts
  if rule.opts ~= nil then
    opts, err = optlist(rule.opts, "opts")
    if opts == nil then return err end
  end
  if rule.opts_include ~= nil then
    opts, err = optlist(rule.opts_include, "opts_include")
    if opts == nil then return err end
  end
  if args.bool(rule.boot) == true and opts and text.contains(opts, "noauto") then
    return "boot true and the noauto option contradict each other"
  end
  if rule.dump ~= nil and intarg(rule.dump) == nil then return "dump must be an integer from 0 to 9" end
  if rule.passno ~= nil and intarg(rule.passno) == nil then return "passno must be an integer from 0 to 9" end
  local mp = mountpoint(rule)
  if mp == "/" and (rule.state == "unmounted" or rule.state == "absent") then
    return "the root filesystem is not unmounted"
  end
  if (rule.state == "mounted" or rule.state == "present") and not include_mode(rule) then
    if rule.src == nil then return "src is mandatory with state " .. rule.state .. ", unless opts_include is set" end
    if rule.fstype == nil then return "fstype is mandatory with state " .. rule.state .. ", unless opts_include is set" end
  end
  local key = fstab_path(rule) .. "\n" .. mp
  if seen[key] then return "another rule sets the mount point " .. mp end
  seen[key] = true
end

-- Paths.

-- clean returns the path, its . and .. elements resolved.
local function clean(p)
  local l = {}
  for _, part in ipairs(text.split(p, "/")) do
    if part == ".." then
      if #l > 0 then l[#l] = nil end
    elseif part ~= "" and part ~= "." then
      l[#l + 1] = part
    end
  end
  return "/" .. table.concat(l, "/")
end

-- realpath returns the path, the symlinks of its last element followed: a
-- device of /dev/disk/by-* or /dev/mapper.
local function realpath(p)
  for _ = 1, 16 do
    local st = fs.lstat(p)
    if st == nil or st.type ~= "link" then return p end
    local t = fs.readlink(p)
    if t == nil then return p end
    if t:sub(1, 1) ~= "/" then t = (p:match("^(.*)/[^/]*$") or "") .. "/" .. t end
    p = clean(t)
  end
  return p
end

-- fstab

-- parse returns the entry of a line of fstab, nil for a comment, a blank
-- line or a line of less than 2 fields. The separators are kept, a changed
-- entry written as the line was.
local function parse(line)
  if line:match("^%s*#") or line:match("^%s*$") then return nil end
  local e = { lead = line:match("^(%s*)"), fields = {}, seps = {} }
  for f, sep in line:gmatch("(%S+)(%s*)") do
    e.fields[#e.fields + 1] = f
    e.seps[#e.seps + 1] = sep
  end
  if #e.fields < 2 then return nil end
  e.src = unescape(e.fields[1])
  e.path = normpath(unescape(e.fields[2]))
  e.fstype = e.fields[3]
  e.opts = text.split(e.fields[4] or "defaults", ",")
  e.dump = tonumber(e.fields[5] or "0") or 0
  e.passno = tonumber(e.fields[6] or "0") or 0
  return e
end

local function format_entry(e, like)
  local fields = { escape(e.src), escape(e.path), e.fstype, table.concat(e.opts, ","),
    string.format("%d", e.dump), string.format("%d", e.passno) }
  local lead, seps = "", {}
  if like then lead, seps = like.lead, like.seps end
  local s = lead
  for i, f in ipairs(fields) do
    s = s .. f
    if i < #fields then
      local sep = seps[i]
      if sep == nil or sep == "" then sep = " " end
      s = s .. sep
    end
  end
  return s
end

local function short(e)
  return string.format("%s %s %s %d %d", e.src, e.fstype or "?", table.concat(e.opts, ","), e.dump, e.passno)
end

-- read_fstab returns the lines of fstab, and the indexes of the lines of
-- the entries of the mount point; nil and why when unreadable. A missing
-- fstab has no line.
local function read_fstab(rule)
  local path = fstab_path(rule)
  local lines, found = {}, {}
  if fs.exists(path) then
    local content, err = fs.read(path)
    if content == nil then return nil, nil, string.format("can't read %s: %s", path, err) end
    lines = text.lines(content)
  end
  local mp = mountpoint(rule)
  for i, line in ipairs(lines) do
    local e = parse(line)
    if e and e.path == mp then
      e.index = i
      found[#found + 1] = e
    end
  end
  return lines, found
end

-- Options.

local function optset(l)
  local s = {}
  for _, o in ipairs(l) do
    if o ~= "defaults" then s[o] = true end
  end
  return s
end

local function same_opts(a, b)
  local sa, sb = optset(a), optset(b)
  for o in pairs(sa) do
    if not sb[o] then return false end
  end
  for o in pairs(sb) do
    if not sa[o] then return false end
  end
  return true
end

-- conflicts returns whether the option o of an entry is replaced by the
-- option w: the same kind of the kernel, its opposite, or the same key.
local function conflicts(o, w)
  if o == w then return false end
  if VFS[o] and VFS[w] then return VFS[o].kind == VFS[w].kind end
  if o == "no" .. w or w == "no" .. o then return true end
  if (o == "auto" and w == "noauto") or (o == "noauto" and w == "auto") then return true end
  local ko, kw = o:match("^([^=]+)="), w:match("^([^=]+)=")
  return ko ~= nil and ko == kw
end

-- effective returns the option of the kind the options set, the last one,
-- defaults expanded; nil when none does.
local function effective(opts, kind)
  local v
  for _, o in ipairs(opts) do
    if o == "defaults" then
      for _, d in ipairs(DEFAULTS) do
        if VFS[d].kind == kind then v = d end
      end
    elseif VFS[o] and VFS[o].kind == kind then
      v = o
    end
  end
  return v
end

-- holds returns whether the options set the option w: an option of the
-- kernel set by the last option of its kind, defaults expanded, as rw by
-- defaults; any other one written.
local function holds(opts, w)
  if VFS[w] then return effective(opts, VFS[w].kind) == w end
  return text.contains(opts, w)
end

-- include returns the options with the options of want, those they do not
-- hold added, their conflicting ones removed, the order kept; the
-- exclusions of without removed too.
local function include(opts, want, without)
  local add = {}
  for _, w in ipairs(want) do
    if not holds(opts, w) then add[#add + 1] = w end
  end
  local l = {}
  for _, o in ipairs(opts) do
    local keep = not (without and without[o])
    for _, w in ipairs(add) do
      if o == w or conflicts(o, w) then keep = false end
    end
    if keep then l[#l + 1] = o end
  end
  for _, w in ipairs(add) do l[#l + 1] = w end
  if #l == 0 then l = { "defaults" } end
  return l
end

-- wanted returns the entry the rule wants, the current one cur given, nil
-- and why when the rule does not tell it.
local function wanted(rule, cur)
  local boot = args.bool(rule.boot)
  local e = { path = mountpoint(rule) }
  if include_mode(rule) then
    cur = cur or {}
    e.src = rule.src or cur.src
    e.fstype = rule.fstype or cur.fstype
    if e.src == nil or e.fstype == nil then
      return nil, string.format("no entry of %s in %s, and no src and fstype to add one", e.path, fstab_path(rule))
    end
    local inc = optlist(rule.opts_include, "opts_include")
    if boot == false then inc[#inc + 1] = "noauto" end
    local without = boot == true and { noauto = true } or nil
    e.opts = include(cur.opts or {}, inc, without)
    e.dump = rule.dump ~= nil and intarg(rule.dump) or cur.dump or 0
    e.passno = rule.passno ~= nil and intarg(rule.passno) or cur.passno or 0
    return e
  end
  e.src, e.fstype = rule.src, rule.fstype
  e.opts = optlist(rule.opts or "defaults", "opts")
  if boot == false and not text.contains(e.opts, "noauto") then
    e.opts = include(e.opts, { "noauto" })
  end
  e.dump = intarg(rule.dump or 0)
  e.passno = intarg(rule.passno or 0)
  return e
end

local function same_entry(a, b)
  return a.src == b.src and a.fstype == b.fstype and same_opts(a.opts, b.opts) and a.dump == b.dump and a.passno == b.passno
end

-- live_wanted returns the options the live mount must honor: those of the
-- kernel in opts, the last of a kind, over the defaults of mount; those of
-- opts_include only with it.
local function live_wanted(rule, e)
  local l
  if include_mode(rule) then
    l = optlist(rule.opts_include, "opts_include")
  else
    l = e.opts
  end
  local last, kinds = {}, {}
  local function add(o)
    local v = VFS[o]
    if v == nil then return end
    if last[v.kind] == nil then kinds[#kinds + 1] = v.kind end
    last[v.kind] = o
  end
  if not include_mode(rule) then
    -- what the options do not set is the default of mount
    for _, d in ipairs(DEFAULTS) do add(d) end
  end
  for _, o in ipairs(l) do
    if o == "defaults" and not include_mode(rule) then
      for _, d in ipairs(DEFAULTS) do add(d) end
    else
      add(o)
    end
  end
  local out = {}
  for _, k in ipairs(kinds) do out[#out + 1] = last[k] end
  return out
end

-- mount_opts returns the -o argument of a mount command: the options of
-- the entry, those fstab alone uses removed.
local function mount_opts(e)
  local l = {}
  for _, o in ipairs(e.opts) do
    if not userspace(o) then l[#l + 1] = o end
  end
  if #l == 0 then return "defaults" end
  return table.concat(l, ",")
end

-- The mount table.

-- read_mounts returns the mounts, in their order: {path, src, fstype,
-- opts (a set), shown (the options as listed)}; nil and why when the
-- kernel tells none.
local function read_mounts()
  local l = {}
  local content = fs.read(MOUNTINFO)
  if content ~= nil then
    for _, line in ipairs(text.lines(content)) do
      local f = text.split(line)
      local sep
      for i = 7, #f do
        if f[i] == "-" then
          sep = i
          break
        end
      end
      if sep and f[sep + 2] then
        local m = { path = unescape(f[5]), fstype = f[sep + 1], src = unescape(f[sep + 2]), opts = {}, shown = {} }
        for _, o in ipairs(text.split(f[6], ",")) do
          m.opts[o] = true
          m.shown[#m.shown + 1] = o
        end
        for _, o in ipairs(text.split(f[sep + 3] or "", ",")) do
          if o ~= "" and not m.opts[o] then
            m.opts[o] = true
            m.shown[#m.shown + 1] = o
          end
        end
        if m.opts.ro then m.opts.rw = nil end
        l[#l + 1] = m
      end
    end
    return l
  end
  local err
  content, err = fs.read(MOUNTS)
  if content == nil then return nil, "can't read the mount table: " .. tostring(err) end
  for _, line in ipairs(text.lines(content)) do
    local f = text.split(line)
    if #f >= 4 then
      local m = { src = unescape(f[1]), path = unescape(f[2]), fstype = f[3], opts = {}, shown = text.split(f[4], ",") }
      for _, o in ipairs(m.shown) do m.opts[o] = true end
      l[#l + 1] = m
    end
  end
  return l
end

-- mounted returns the mount on top of the mount point, nil when none.
local function mounted(mounts, mp)
  local top
  for _, m in ipairs(mounts) do
    if normpath(m.path) == mp then top = m end
  end
  return top
end

local function same_src(want, got)
  if want == got then return true end
  if want:sub(1, 1) == "/" and got:sub(1, 1) == "/" then return realpath(want) == realpath(got) end
  return false
end

local function same_fstype(want, got)
  if want == got then return true end
  -- mount -t nfs mounts a nfs4 filesystem; fuse ones show their subtype
  if want == "nfs" and got == "nfs4" then return true end
  return text.startswith(got, want .. ".")
end

-- other_fs returns why the mount m is not the filesystem of the entry e,
-- nil when it is or can't tell: a source named by a tag, a bind mount.
local function other_fs(e, m)
  if e == nil then return nil end
  local bind = text.contains(e.opts, "bind") or text.contains(e.opts, "rbind")
  if bind or e.fstype == "none" then return nil end
  if e.fstype and e.fstype ~= "auto" and not e.fstype:find(",") and not same_fstype(e.fstype, m.fstype) then
    return string.format("a %s filesystem, target: %s", m.fstype, e.fstype)
  end
  -- a loop device mounts a file
  local st = e.src and e.src:sub(1, 1) == "/" and fs.stat(e.src)
  local loop = text.contains(e.opts, "loop") or (st and st.type == "file")
  if e.src and not loop and not e.src:match("^%u+=") and not same_src(e.src, m.src) then
    return string.format("from %s, target: %s", m.src, e.src)
  end
end

-- missing returns the options of want the mount m does not honor.
local function missing(want, m)
  local l = {}
  for _, o in ipairs(want) do
    if not VFS[o].test(m.opts) then l[#l + 1] = o end
  end
  return l
end

-- Check and fix.

-- fstab_status returns whether fstab is on target, the lines of fstab, the
-- entries of the mount point, the entry wanted and a message; nil and why
-- when it can't tell.
local function fstab_status(rule)
  local lines, found, err = read_fstab(rule)
  if lines == nil then return nil, err end
  local mp, path = mountpoint(rule), fstab_path(rule)
  if rule.state == "absent" then
    if #found == 0 then return true, nil, lines, found, nil, string.format("mount %s: not in %s", mp, path) end
    return false, nil, lines, found, nil, string.format("mount %s: in %s, target: absent", mp, path)
  end
  local e
  e, err = wanted(rule, found[1])
  if e == nil then return nil, err end
  if #found == 0 then
    return false, nil, lines, found, e, string.format("mount %s: not in %s, target: %s", mp, path, short(e))
  end
  if not same_entry(found[1], e) then
    return false, nil, lines, found, e, string.format("mount %s: %s entry %s, target: %s", mp, path, short(found[1]), short(e))
  end
  if #found > 1 then
    return false, nil, lines, found, e, string.format("mount %s: %d entries in %s, target: one", mp, #found, path)
  end
  return true, nil, lines, found, e, string.format("mount %s: %s entry %s", mp, path, short(e))
end

-- live_status returns whether the live mount is on target, the mount, the
-- options it misses, why it is another filesystem, and a message; nil and
-- why when it can't tell. e is the entry wanted, nil without one.
local function live_status(rule, e)
  local mounts, err = read_mounts()
  if mounts == nil then return nil, err end
  local mp = mountpoint(rule)
  local m = mounted(mounts, mp)
  if rule.state ~= "mounted" then
    if m == nil then return true, nil, nil, nil, nil, string.format("mount %s: not mounted", mp) end
    return false, nil, m, nil, nil, string.format("mount %s: mounted from %s, target: %s", mp, m.src, rule.state)
  end
  if m == nil then return false, nil, nil, nil, nil, string.format("mount %s: not mounted, target: mounted", mp) end
  local other = other_fs(e, m)
  if other then
    return false, nil, m, nil, other, string.format("mount %s: mounted %s", mp, other)
  end
  local want = live_wanted(rule, e or { opts = {} })
  local miss = missing(want, m)
  if #miss > 0 then
    return false, nil, m, miss, nil, string.format("mount %s: mounted with %s, options not on target: %s",
      mp, table.concat(m.shown, ","), table.concat(miss, ","))
  end
  return true, nil, m, miss, nil, string.format("mount %s: mounted with %s", mp, table.concat(m.shown, ","))
end

local function uses_fstab(rule) return rule.state ~= "unmounted" end
local function uses_live(rule) return rule.state ~= "present" end

function obj.check(rule)
  local ret = OK
  local e
  if uses_fstab(rule) then
    local ok, err, _, found, want, msg = fstab_status(rule)
    if ok == nil then
      log.err("mount %s: %s", mountpoint(rule), err)
      ret = NOK
    elseif ok then
      log.info("%s, on target", msg)
    else
      log.err(msg)
      ret = NOK
    end
    -- the live mount is compared to the entry wanted, or to the one there
    e = want or (found and found[1])
  end
  if uses_live(rule) then
    local ok, err, _, _, _, msg = live_status(rule, e)
    if ok == nil then
      log.err("mount %s: %s", mountpoint(rule), err)
      ret = NOK
    elseif ok then
      log.info("%s, on target", msg)
    else
      log.err(msg)
      ret = NOK
    end
  end
  return ret
end

function obj.fixable(rule)
  return NA
end

local function output(r) return text.trim(r.stderr .. r.stdout) end

-- write_fstab writes the lines of fstab, backed up first.
local function write_fstab(rule, lines)
  local path = fstab_path(rule)
  local ok, err = backup.save(path)
  if not ok then return nil, err end
  local opts
  if not fs.exists(path) then opts = { mode = "0644" } end
  ok, err = pcall(fs.write, path, text.join(lines), opts)
  if not ok then return nil, tostring(err) end
  return true
end

-- fix_fstab puts fstab on target: the first entry of the mount point
-- replaced in place, the others removed, or the entry appended. It returns
-- whether it changed fstab, the entry wanted, and the exit code.
local function fix_fstab(rule)
  local ok, err, lines, found, e, msg = fstab_status(rule)
  if ok == nil then
    log.err("mount %s: %s", mountpoint(rule), err)
    return false, nil, NOK
  end
  if ok then return false, e, OK end
  local drop = {}
  for i, f in ipairs(found) do
    if rule.state == "absent" or i > 1 then drop[f.index] = true end
  end
  local out = {}
  for i, line in ipairs(lines) do
    if found[1] and i == found[1].index and rule.state ~= "absent" then
      out[#out + 1] = format_entry(e, found[1])
    elseif not drop[i] then
      out[#out + 1] = line
    end
  end
  if #found == 0 then out[#out + 1] = format_entry(e) end
  ok, err = write_fstab(rule, out)
  if not ok then
    log.err("%s: %s", msg, err)
    return false, e, NOK
  end
  log.info("%s: %s written", msg, fstab_path(rule))
  -- the entry changed, not only its duplicates removed
  return e == nil or found[1] == nil or not same_entry(found[1], e), e, OK
end

-- run runs a mount command, logging it.
local function run(argv, what)
  local r = cmd.change(argv)
  if r.rc ~= 0 then
    log.err("%s: %s: %s", what, table.concat(argv, " "), output(r))
    return false
  end
  log.info("%s: %s", what, table.concat(argv, " "))
  return true
end

-- verify logs the live mount after a change: NOK when still off target.
local function verify(rule, e)
  local ok, err, _, _, _, msg = live_status(rule, e)
  if ok == nil then
    log.err("mount %s: %s", mountpoint(rule), err)
    return NOK
  end
  if not ok then
    log.err("%s, after the fix", msg)
    return NOK
  end
  log.info("%s, on target", msg)
  return OK
end

local function fix_mounted(rule, e, changed)
  local mp = mountpoint(rule)
  local ok, err, m, miss, other, msg = live_status(rule, e)
  if ok == nil then
    log.err("mount %s: %s", mp, err)
    return NOK
  end
  if other then
    log.err("%s: a filesystem in use, not unmounted by the fix", msg)
    return NOK
  end
  if m == nil then
    local st = fs.stat(mp)
    if st == nil then
      local done
      done, err = pcall(fs.mkdir, mp, "0755")
      if not done then
        log.err("mount %s: create the mount point: %s", mp, tostring(err))
        return NOK
      end
      log.info("mount %s: mount point created", mp)
    elseif st.type ~= "dir" then
      log.err("mount %s: the mount point is not a directory", mp)
      return NOK
    end
    local argv = { "mount" }
    if e.fstype ~= "auto" then
      argv[#argv + 1] = "-t"
      argv[#argv + 1] = e.fstype
    end
    for _, a in ipairs({ "-o", mount_opts(e), e.src, mp }) do argv[#argv + 1] = a end
    if not run(argv, msg) then return NOK end
    return verify(rule, e)
  end
  if ok and not changed then return OK end
  -- the options of the entry, to the kernel and to the filesystem, and
  -- the options missing said: a busybox remount keeps the flags not given
  local opts = mount_opts(e)
  for _, o in ipairs(miss or {}) do
    if not text.contains(e.opts, o) then opts = opts .. "," .. o end
  end
  if not run({ "mount", "-o", "remount," .. opts, mp }, ok and string.format("mount %s: entry changed", mp) or msg) then
    return NOK
  end
  return verify(rule, e)
end

local function fix_unmounted(rule)
  local ok, err, m, _, _, msg = live_status(rule)
  if ok == nil then
    log.err("mount %s: %s", mountpoint(rule), err)
    return NOK
  end
  if ok then return OK end
  if not run({ "umount", mountpoint(rule) }, msg) then return NOK end
  return verify(rule)
end

function obj.fix(rule)
  if rule.state == "unmounted" then return fix_unmounted(rule) end
  if rule.state == "absent" then
    -- unmounted first: the entry is removed even when the umount fails
    local ret = fix_unmounted(rule)
    local _, _, r = fix_fstab(rule)
    if r ~= OK then ret = NOK end
    return ret
  end
  local changed, e, ret = fix_fstab(rule)
  if rule.state == "present" then return ret end
  if e == nil then return NOK end
  local r = fix_mounted(rule, e, changed)
  if r ~= OK then ret = NOK end
  return ret
end

-- Tests.

local ROOT = "21 1 8:1 / / rw,relatime shared:1 - ext4 /dev/sda1 rw\n"
local n = 30

-- mi returns a line of the mountinfo of a mount.
local function mi(path, src, fstype, mopts, sopts)
  n = n + 1
  return string.format("%d 21 0:%d / %s %s shared:%d - %s %s %s\n", n, n, path, mopts, n, fstype, src, sopts or "rw")
end

local FSTAB_HEAD = "# /etc/fstab: static file system information.\n#\n# <file system> <mount point> <type> <options> <dump> <pass>\nUUID=0a1b /    ext4    errors=remount-ro 0       1\n"
local TMP_OK = mi("/tmp", "tmpfs", "tmpfs", "rw,nosuid,nodev,noexec,relatime", "rw,size=524288k,mode=1777,inode64")
local TMP_EXEC = mi("/tmp", "tmpfs", "tmpfs", "rw,nosuid,nodev,relatime", "rw,size=524288k,mode=1777,inode64")
local TMP = { path = "/tmp", src = "tmpfs", fstype = "tmpfs", opts = "nodev,nosuid,noexec,size=512M,mode=1777", state = "mounted" }
local TMP_LINE = "tmpfs /tmp tmpfs nodev,nosuid,noexec,size=512M,mode=1777 0 0\n"
local HARDEN = { path = "/tmp", opts_include = "nodev,nosuid,noexec", state = "mounted" }
local BACKUP_ENV = { OSVC_SESSION_UUID = "s1", OSVC_PATH_VAR = "/var/lib/opensvc" }

local function with(t, more)
  local r = {}
  for k, v in pairs(t) do r[k] = v end
  for k, v in pairs(more or {}) do r[k] = v end
  return r
end

obj.tests = {
  -- check
  {
    name = "mounted, on target, the kernel showing more options",
    files = { [FSTAB] = FSTAB_HEAD .. TMP_LINE, [MOUNTINFO] = ROOT .. TMP_OK },
    rule = TMP, want = OK,
    want_out = { "entry tmpfs tmpfs nodev,nosuid,noexec,size=512M,mode=1777 0 0, on target", "mounted with rw,nosuid,nodev,noexec,relatime" },
  },
  {
    name = "the options of fstab compare as sets, defaults aside",
    files = { [FSTAB] = "tmpfs\t/tmp\ttmpfs\tdefaults,mode=1777,noexec,size=512M,nosuid,nodev\t0\t0\n", [MOUNTINFO] = ROOT .. TMP_OK },
    rule = TMP, want = OK,
  },
  {
    name = "an entry with other options",
    files = { [FSTAB] = FSTAB_HEAD .. "tmpfs /tmp tmpfs defaults 0 0\n", [MOUNTINFO] = ROOT .. TMP_OK },
    rule = TMP, want = NOK,
    want_out = "mount /tmp: /etc/fstab entry tmpfs tmpfs defaults 0 0, target: tmpfs tmpfs nodev,nosuid,noexec,size=512M,mode=1777 0 0",
  },
  {
    name = "not in fstab",
    files = { [FSTAB] = FSTAB_HEAD, [MOUNTINFO] = ROOT .. TMP_OK },
    rule = TMP, want = NOK, want_out = "mount /tmp: not in /etc/fstab, target: tmpfs tmpfs",
  },
  {
    name = "no fstab",
    files = { [MOUNTINFO] = ROOT .. TMP_OK },
    rule = TMP, want = NOK, want_out = "not in /etc/fstab",
  },
  {
    name = "mounted without an option",
    files = { [FSTAB] = TMP_LINE, [MOUNTINFO] = ROOT .. TMP_EXEC },
    rule = TMP, want = NOK,
    want_out = "mount /tmp: mounted with rw,nosuid,nodev,relatime,size=524288k,mode=1777,inode64, options not on target: noexec",
  },
  {
    name = "not mounted",
    files = { [FSTAB] = TMP_LINE, [MOUNTINFO] = ROOT },
    rule = TMP, want = NOK, want_out = "mount /tmp: not mounted, target: mounted",
  },
  {
    name = "mounted from another source",
    files = { [FSTAB] = "/dev/vg0/data /data xfs defaults 0 2\n", [MOUNTINFO] = ROOT .. mi("/data", "/dev/sdb1", "xfs", "rw,relatime") },
    rule = { path = "/data", src = "/dev/vg0/data", fstype = "xfs", passno = 2, state = "mounted" }, want = NOK,
    want_out = "mount /data: mounted from /dev/sdb1, target: /dev/vg0/data",
  },
  {
    name = "mounted with another type",
    files = { [FSTAB] = "/dev/sdb1 /data xfs defaults 0 2\n", [MOUNTINFO] = ROOT .. mi("/data", "/dev/sdb1", "ext4", "rw,relatime") },
    rule = { path = "/data", src = "/dev/sdb1", fstype = "xfs", passno = 2, state = "mounted" }, want = NOK,
    want_out = "mounted a ext4 filesystem, target: xfs",
  },
  {
    name = "a source through a symlink of /dev",
    files = {
      [FSTAB] = "/dev/disk/by-label/data /data ext4 defaults 0 2\n",
      ["/dev/disk/by-label/data"] = { type = "link", target = "../../sdb1" },
      ["/dev/sdb1"] = "",
      [MOUNTINFO] = ROOT .. mi("/data", "/dev/sdb1", "ext4", "rw,relatime"),
    },
    rule = { path = "/data", src = "/dev/disk/by-label/data", fstype = "ext4", passno = "2", state = "mounted" }, want = OK,
  },
  {
    name = "a source named by UUID, not compared live",
    files = { [FSTAB] = "UUID=0a1b /data ext4 defaults 0 2\n", [MOUNTINFO] = ROOT .. mi("/data", "/dev/sdb1", "ext4", "rw,relatime") },
    rule = { path = "/data/", src = "UUID=0a1b", fstype = "ext4", passno = 2, state = "mounted" }, want = OK,
  },
  {
    name = "escaped spaces in fstab and the mount table",
    files = {
      [FSTAB] = "/srv/my\\040disk.img /mnt/my\\040dir ext4 loop 0 0\n",
      [MOUNTINFO] = ROOT .. mi("/mnt/my\\040dir", "/dev/loop0", "ext4", "rw,relatime"),
    },
    rule = { path = "/mnt/my dir", src = "/srv/my disk.img", fstype = "auto", opts = "loop", state = "present" }, want = NOK,
    want_out = "entry /srv/my disk.img ext4 loop 0 0, target: /srv/my disk.img auto loop 0 0",
  },
  {
    name = "escaped spaces, on target",
    files = {
      [FSTAB] = "srv:/my\\040share /mnt/my\\040dir nfs ro 0 0\n",
      [MOUNTINFO] = ROOT .. mi("/mnt/my\\040dir", "srv:/my\\040share", "nfs4", "ro,relatime"),
    },
    rule = { path = "/mnt/my dir", src = "srv:/my share", fstype = "nfs", opts = "ro", state = "mounted" }, want = OK,
  },
  {
    name = "the last option of a kind wins, defaults expanded",
    files = { [FSTAB] = "/dev/sdb1 /data ext4 defaults,ro,noatime 0 0\n", [MOUNTINFO] = ROOT .. mi("/data", "/dev/sdb1", "ext4", "ro,noatime") },
    rule = { path = "/data", src = "/dev/sdb1", fstype = "ext4", opts = "defaults,ro,noatime", state = "mounted" }, want = OK,
  },
  {
    name = "defaults wants rw, dev, suid and exec",
    files = { [FSTAB] = "/dev/sdb1 /data ext4 defaults 0 0\n", [MOUNTINFO] = ROOT .. mi("/data", "/dev/sdb1", "ext4", "rw,nosuid,relatime") },
    rule = { path = "/data", src = "/dev/sdb1", fstype = "ext4", state = "mounted" }, want = NOK,
    want_out = "options not on target: suid",
  },
  {
    name = "opts without rw wants rw",
    files = { [FSTAB] = "/dev/sdb1 /data ext4 nodev 0 0\n", [MOUNTINFO] = ROOT .. mi("/data", "/dev/sdb1", "ext4", "ro,nodev,relatime") },
    rule = { path = "/data", src = "/dev/sdb1", fstype = "ext4", opts = "nodev", state = "mounted" }, want = NOK,
    want_out = "options not on target: rw",
  },
  {
    name = "strictatime, the mount on relatime",
    files = { [FSTAB] = "/dev/sdb1 /data ext4 strictatime 0 0\n", [MOUNTINFO] = ROOT .. mi("/data", "/dev/sdb1", "ext4", "rw,relatime") },
    rule = { path = "/data", src = "/dev/sdb1", fstype = "ext4", opts = "strictatime", state = "mounted" }, want = NOK,
    want_out = "options not on target: strictatime",
  },
  {
    name = "sync, shown in the options of the superblock",
    files = { [FSTAB] = "/dev/sdb1 /data ext4 sync 0 0\n", [MOUNTINFO] = ROOT .. mi("/data", "/dev/sdb1", "ext4", "rw,relatime", "rw,sync") },
    rule = { path = "/data", src = "/dev/sdb1", fstype = "ext4", opts = "sync", state = "mounted" }, want = OK,
  },
  {
    name = "stacked mounts: the top one counts",
    files = { [FSTAB] = TMP_LINE, [MOUNTINFO] = ROOT .. TMP_OK .. TMP_EXEC },
    rule = TMP, want = NOK, want_out = "options not on target: noexec",
  },
  {
    name = "no mountinfo: /proc/mounts",
    files = { [FSTAB] = TMP_LINE, [MOUNTS] = "/dev/sda1 / ext4 rw,relatime 0 0\ntmpfs /tmp tmpfs rw,nosuid,nodev,noexec,relatime,size=524288k 0 0\n" },
    rule = TMP, want = OK,
  },
  {
    name = "no mount table",
    files = { [FSTAB] = TMP_LINE },
    rule = TMP, want = NOK, want_out = "can't read the mount table",
  },
  {
    name = "two entries of the mount point",
    files = { [FSTAB] = TMP_LINE .. "tmpfs /tmp/ tmpfs defaults 0 0\n", [MOUNTINFO] = ROOT .. TMP_OK },
    rule = TMP, want = NOK, want_out = "mount /tmp: 2 entries in /etc/fstab, target: one",
  },
  {
    name = "dump and passno, missing fields as 0",
    files = { [FSTAB] = "tmpfs /tmp tmpfs nodev,nosuid,noexec,size=512M,mode=1777\n", [MOUNTINFO] = ROOT .. TMP_OK },
    rule = TMP, want = OK,
  },
  {
    name = "another passno",
    files = { [FSTAB] = "/dev/sdb1 /data ext4 defaults 0 1\n" },
    rule = { path = "/data", src = "/dev/sdb1", fstype = "ext4", passno = 2, state = "present" }, want = NOK,
    want_out = "entry /dev/sdb1 ext4 defaults 0 1, target: /dev/sdb1 ext4 defaults 0 2",
  },
  {
    name = "boot false wants noauto",
    files = { [FSTAB] = "/dev/sdb1 /data ext4 defaults 0 0\n" },
    rule = { path = "/data", src = "/dev/sdb1", fstype = "ext4", boot = "no", state = "present" }, want = NOK,
    want_out = "target: /dev/sdb1 ext4 defaults,noauto 0 0",
  },
  {
    name = "present ignores the mount",
    files = { [FSTAB] = TMP_LINE },
    rule = with(TMP, { state = "present" }), want = OK,
  },
  {
    name = "an alternate fstab",
    files = { ["/etc/fstab.d/tmp"] = TMP_LINE, [FSTAB] = "" },
    rule = with(TMP, { state = "present", fstab = "/etc/fstab.d/tmp" }), want = OK,
  },
  {
    name = "opts_include, on target",
    files = { [FSTAB] = FSTAB_HEAD .. "tmpfs /tmp tmpfs rw,nosuid,nodev,noexec,mode=1777 0 0\n", [MOUNTINFO] = ROOT .. TMP_OK },
    rule = HARDEN, want = OK,
  },
  {
    name = "opts_include, an option missing in fstab",
    files = { [FSTAB] = "/dev/sda3 /tmp ext4 defaults,nodev 0 2\n", [MOUNTINFO] = ROOT .. mi("/tmp", "/dev/sda3", "ext4", "rw,nodev,relatime") },
    rule = HARDEN, want = NOK,
    want_out = {
      "entry /dev/sda3 ext4 defaults,nodev 0 2, target: /dev/sda3 ext4 defaults,nodev,nosuid,noexec 0 2",
      "options not on target: nosuid,noexec",
    },
  },
  {
    name = "opts_include, the opposite option in fstab",
    files = { [FSTAB] = "tmpfs /tmp tmpfs nodev,nosuid,exec 0 0\n", [MOUNTINFO] = ROOT .. TMP_OK },
    rule = HARDEN, want = NOK, want_out = "target: tmpfs tmpfs nodev,nosuid,noexec 0 0",
  },
  {
    name = "opts_include, an option defaults sets",
    files = { [FSTAB] = "/dev/sda1 / ext4 defaults 0 1\n", [MOUNTINFO] = ROOT },
    rule = { path = "/", opts_include = "rw,exec", state = "mounted" }, want = OK,
  },
  {
    name = "opts_include, an option the last of its kind overrides",
    files = { [FSTAB] = "/dev/sda1 / ext4 defaults,noexec,exec 0 1\n", [MOUNTINFO] = ROOT },
    rule = { path = "/", opts_include = "noexec", state = "present" }, want = NOK,
    want_out = "target: /dev/sda1 ext4 defaults,noexec 0 1",
  },
  {
    name = "opts_include, no entry and no source",
    files = { [FSTAB] = FSTAB_HEAD, [MOUNTINFO] = ROOT .. TMP_OK },
    rule = HARDEN, want = NOK, want_out = "no entry of /tmp in /etc/fstab, and no src and fstype to add one",
  },
  {
    name = "unmounted, on target",
    files = { [FSTAB] = TMP_LINE, [MOUNTINFO] = ROOT },
    rule = { path = "/tmp", state = "unmounted" }, want = OK,
  },
  {
    name = "unmounted, mounted",
    files = { [MOUNTINFO] = ROOT .. TMP_OK },
    rule = { path = "/tmp", state = "unmounted" }, want = NOK, want_out = "mount /tmp: mounted from tmpfs, target: unmounted",
  },
  {
    name = "absent, in fstab",
    files = { [FSTAB] = FSTAB_HEAD .. TMP_LINE, [MOUNTINFO] = ROOT },
    rule = { path = "/tmp", state = "absent" }, want = NOK, want_out = "mount /tmp: in /etc/fstab, target: absent",
  },
  {
    name = "absent, no fstab",
    files = { [MOUNTINFO] = ROOT },
    rule = { path = "/tmp", state = "absent" }, want = OK,
  },
  -- invalid rules
  { name = "no path", rule = { src = "tmpfs", fstype = "tmpfs", state = "mounted" }, want = NOK, want_out = "path must be an absolute path" },
  { name = "a relative path", rule = { path = "mnt", state = "unmounted" }, want = NOK, want_out = "path must be an absolute path" },
  { name = "a path with ..", rule = { path = "/mnt/../etc", state = "unmounted" }, want = NOK, want_out = "normalized" },
  { name = "remounted", rule = { path = "/tmp", state = "remounted" }, want = NOK, want_out = "state remounted is an action" },
  { name = "an unknown state", rule = { path = "/tmp", state = "ephemeral" }, want = NOK, want_out = "state must be mounted, present, unmounted or absent" },
  { name = "no state", rule = { path = "/tmp" }, want = NOK, want_out = "state must be" },
  { name = "an unknown argument", rule = with(TMP, { owner = "root" }), want = NOK, want_out = "unknown argument owner" },
  { name = "an unsupported argument", rule = with(TMP, { opts_no_log = true }), want = NOK, want_out = "opts_no_log is not supported" },
  { name = "name for path", rule = { name = "/tmp", state = "unmounted" }, want = NOK, want_out = "name is not supported: the mount point is named path" },
  { name = "opts and opts_include", rule = with(HARDEN, { opts = "defaults" }), want = NOK, want_out = "opts and opts_include are exclusive" },
  { name = "mounted without src", rule = { path = "/tmp", fstype = "tmpfs", state = "mounted" }, want = NOK, want_out = "src is mandatory with state mounted" },
  { name = "present without fstype", rule = { path = "/tmp", src = "tmpfs", state = "present" }, want = NOK, want_out = "fstype is mandatory" },
  { name = "an invalid dump", rule = with(TMP, { dump = "x" }), want = NOK, want_out = "dump must be an integer" },
  { name = "an invalid passno", rule = with(TMP, { passno = -1 }), want = NOK, want_out = "passno must be an integer" },
  { name = "opts with a space", rule = with(TMP, { opts = "nodev, nosuid" }), want = NOK, want_out = "invalid opts" },
  { name = "opts with an empty option", rule = with(TMP, { opts = "nodev,,nosuid" }), want = NOK, want_out = "invalid opts" },
  { name = "an option of the command line", rule = with(TMP, { opts = "--bind" }), want = NOK, want_out = "invalid opts" },
  { name = "an invalid fstype", rule = with(TMP, { fstype = "ext4 x" }), want = NOK, want_out = "invalid fstype" },
  { name = "an src of the command line", rule = with(TMP, { src = "-L" }), want = NOK, want_out = "invalid src" },
  { name = "boot true and noauto", rule = with(TMP, { opts = "noauto", boot = true }), want = NOK, want_out = "contradict" },
  { name = "boot not a boolean", rule = with(TMP, { boot = "maybe" }), want = NOK, want_out = "boot must be a boolean" },
  { name = "a relative fstab", rule = with(TMP, { fstab = "fstab" }), want = NOK, want_out = "fstab must be an absolute path" },
  { name = "unmount the root", rule = { path = "/", state = "unmounted" }, want = NOK, want_out = "the root filesystem is not unmounted" },
  {
    name = "two rules of the same mount point",
    files = { [FSTAB] = TMP_LINE, [MOUNTINFO] = ROOT .. TMP_OK },
    rules = { TMP, { path = "/tmp/", state = "unmounted" } }, want = NOK,
    want_out = "another rule sets the mount point /tmp",
  },
  {
    name = "the same mount point in two fstab",
    files = { [FSTAB] = TMP_LINE, ["/etc/fstab.alt"] = TMP_LINE },
    rules = { with(TMP, { state = "present" }), with(TMP, { state = "present", fstab = "/etc/fstab.alt" }) }, want = OK,
  },
  { name = "fixable", action = "fixable", files = { [FSTAB] = TMP_LINE }, rule = TMP, want = NA },
  -- fix
  {
    name = "fix mounts: entry appended, comments kept, mount point created",
    action = "fix",
    env = BACKUP_ENV,
    files = { [FSTAB] = { content = FSTAB_HEAD, mode = "0640" }, [MOUNTINFO] = ROOT, ["/mnt"] = { type = "dir" } },
    exec = { ["mount -t tmpfs -o nodev,nosuid,size=64M tmpfs /mnt/t"] = { files = { [MOUNTINFO] = ROOT .. mi("/mnt/t", "tmpfs", "tmpfs", "rw,nosuid,nodev,relatime", "rw,size=65536k") } } },
    rule = { path = "/mnt/t", src = "tmpfs", fstype = "tmpfs", opts = "nodev,nosuid,size=64M", state = "mounted" }, want = OK,
    want_files = {
      [FSTAB] = { content = FSTAB_HEAD .. "tmpfs /mnt/t tmpfs nodev,nosuid,size=64M 0 0\n", mode = "0640" },
      ["/var/lib/opensvc/compliance_backup/s1/etc/fstab"] = { content = FSTAB_HEAD, mode = "0640" },
      ["/mnt/t"] = { type = "dir" },
    },
    want_ran = { "mount -t tmpfs -o nodev,nosuid,size=64M tmpfs /mnt/t" },
    want_out = { "mount point created", "mount /mnt/t: mounted with rw,nosuid,nodev,relatime,size=65536k, on target" },
  },
  {
    name = "fix creates fstab",
    action = "fix",
    files = { [MOUNTINFO] = ROOT, ["/etc"] = { type = "dir" }, ["/mnt/t"] = { type = "dir" } },
    exec = { ["mount -t tmpfs -o defaults tmpfs /mnt/t"] = { files = { [MOUNTINFO] = ROOT .. mi("/mnt/t", "tmpfs", "tmpfs", "rw,relatime") } } },
    rule = { path = "/mnt/t", src = "tmpfs", fstype = "tmpfs", state = "mounted" }, want = OK,
    want_files = { [FSTAB] = { content = "tmpfs /mnt/t tmpfs defaults 0 0\n", mode = "0644" } },
  },
  {
    name = "fix replaces the entry in place, its separators kept",
    action = "fix",
    files = {
      [FSTAB] = FSTAB_HEAD .. "  tmpfs\t/tmp\ttmpfs\tdefaults\t0\t0\n/dev/sdb1 /data xfs defaults 0 2\n# end\n",
      [MOUNTINFO] = ROOT .. TMP_EXEC,
    },
    exec = { ["mount -o remount,nodev,nosuid,noexec,size=512M,mode=1777 /tmp"] = { files = { [MOUNTINFO] = ROOT .. TMP_OK } } },
    rule = TMP, want = OK,
    want_files = { [FSTAB] = FSTAB_HEAD .. "  tmpfs\t/tmp\ttmpfs\tnodev,nosuid,noexec,size=512M,mode=1777\t0\t0\n/dev/sdb1 /data xfs defaults 0 2\n# end\n" },
    want_ran = { "mount -o remount,nodev,nosuid,noexec,size=512M,mode=1777 /tmp" },
    want_not_ran = { "mount -t" },
  },
  {
    name = "fix remounts a filesystem mounted with other options",
    action = "fix",
    files = { [FSTAB] = TMP_LINE, [MOUNTINFO] = ROOT .. TMP_EXEC },
    exec = { ["mount -o remount,nodev,nosuid,noexec,size=512M,mode=1777 /tmp"] = { files = { [MOUNTINFO] = ROOT .. TMP_OK } } },
    rule = TMP, want = OK,
    want_files = { [FSTAB] = TMP_LINE },
    want_out = "options not on target: noexec: mount -o remount,",
  },
  {
    name = "fix remounts with the options missing said",
    action = "fix",
    files = { [FSTAB] = "tmpfs /mnt/t tmpfs nodev,size=16M 0 0\n", [MOUNTINFO] = ROOT .. mi("/mnt/t", "tmpfs", "tmpfs", "ro,nodev,noexec,noatime") },
    exec = { ["mount -o remount,nodev,size=16M,rw,exec /mnt/t"] = { files = { [MOUNTINFO] = ROOT .. mi("/mnt/t", "tmpfs", "tmpfs", "rw,nodev,noatime") } } },
    rule = { path = "/mnt/t", src = "tmpfs", fstype = "tmpfs", opts = "nodev,size=16M", state = "mounted" }, want = OK,
    want_ran = { "mount -o remount,nodev,size=16M,rw,exec /mnt/t" },
  },
  {
    name = "fix remounts after a change of the options of the filesystem",
    action = "fix",
    files = { [FSTAB] = "tmpfs /tmp tmpfs nodev,nosuid,noexec,size=256M,mode=1777 0 0\n", [MOUNTINFO] = ROOT .. TMP_OK },
    exec = { ["mount -o remount,nodev,nosuid,noexec,size=512M,mode=1777 /tmp"] = {} },
    rule = TMP, want = OK,
    want_files = { [FSTAB] = TMP_LINE },
    want_out = "mount /tmp: entry changed: mount -o remount",
  },
  {
    name = "fix the hardening of /tmp with opts_include",
    action = "fix",
    files = { [FSTAB] = FSTAB_HEAD .. "/dev/sda3 /tmp ext4 defaults,exec,noauto 0 2\n", [MOUNTINFO] = ROOT .. mi("/tmp", "/dev/sda3", "ext4", "rw,relatime") },
    exec = { ["mount -o remount,defaults,nodev,nosuid,noexec /tmp"] = { files = { [MOUNTINFO] = ROOT .. mi("/tmp", "/dev/sda3", "ext4", "rw,nosuid,nodev,noexec,relatime") } } },
    rule = with(HARDEN, { boot = true }), want = OK,
    want_files = { [FSTAB] = FSTAB_HEAD .. "/dev/sda3 /tmp ext4 defaults,nodev,nosuid,noexec 0 2\n" },
  },
  {
    name = "fix opts_include adds an entry from src and fstype",
    action = "fix",
    files = { [FSTAB] = FSTAB_HEAD, [MOUNTINFO] = ROOT .. TMP_EXEC },
    exec = { ["mount -o remount,nodev,nosuid,noexec /tmp"] = { files = { [MOUNTINFO] = ROOT .. TMP_OK } } },
    rule = with(HARDEN, { src = "tmpfs", fstype = "tmpfs" }), want = OK,
    want_files = { [FSTAB] = FSTAB_HEAD .. "tmpfs /tmp tmpfs nodev,nosuid,noexec 0 0\n" },
  },
  {
    name = "fix opts_include without an entry nor a source",
    action = "fix",
    files = { [FSTAB] = FSTAB_HEAD, [MOUNTINFO] = ROOT .. TMP_EXEC },
    rule = HARDEN, want = NOK, want_out = "no src and fstype to add one",
    want_not_ran = "mount", want_files = { [FSTAB] = FSTAB_HEAD },
  },
  {
    name = "fix, the mount fails",
    action = "fix",
    files = { [FSTAB] = TMP_LINE, [MOUNTINFO] = ROOT },
    exec = { ["mount -t tmpfs -o nodev,nosuid,noexec,size=512M,mode=1777 tmpfs /tmp"] = { rc = 32, stderr = "mount: /tmp: permission denied.\n" } },
    rule = TMP, want = NOK, want_out = "permission denied",
  },
  {
    name = "fix, mounted but still off target",
    action = "fix",
    files = { [FSTAB] = TMP_LINE, [MOUNTINFO] = ROOT .. TMP_EXEC },
    exec = { ["mount -o remount,nodev,nosuid,noexec,size=512M,mode=1777 /tmp"] = {} },
    rule = TMP, want = NOK, want_out = "options not on target: noexec, after the fix",
  },
  {
    name = "fix does not unmount another filesystem",
    action = "fix",
    files = { [FSTAB] = "/dev/vg0/data /data xfs defaults 0 2\n", [MOUNTINFO] = ROOT .. mi("/data", "/dev/sdb1", "xfs", "rw,relatime") },
    rule = { path = "/data", src = "/dev/vg0/data", fstype = "xfs", passno = 2, state = "mounted" }, want = NOK,
    want_out = "a filesystem in use, not unmounted by the fix", want_not_ran = { "umount", "mount" },
  },
  {
    name = "fix, the mount point is a file",
    action = "fix",
    files = { [FSTAB] = TMP_LINE, [MOUNTINFO] = ROOT, ["/tmp"] = "x" },
    rule = TMP, want = NOK, want_out = "the mount point is not a directory", want_not_ran = "mount",
  },
  {
    name = "fix with fstype auto",
    action = "fix",
    files = { [FSTAB] = "", [MOUNTINFO] = ROOT, ["/mnt/my dir"] = { type = "dir" } },
    exec = { ["mount -o loop /srv/my disk.img /mnt/my dir"] = { files = { [MOUNTINFO] = ROOT .. mi("/mnt/my\\040dir", "/dev/loop0", "ext4", "rw,relatime") } } },
    rule = { path = "/mnt/my dir", src = "/srv/my disk.img", fstype = "auto", opts = "loop", state = "mounted" }, want = OK,
    want_files = { [FSTAB] = "/srv/my\\040disk.img /mnt/my\\040dir auto loop 0 0\n" },
  },
  {
    name = "fix, the options fstab alone uses not given to mount",
    action = "fix",
    files = { [FSTAB] = "", [MOUNTINFO] = ROOT, ["/mnt/t"] = { type = "dir" } },
    exec = { ["mount -t tmpfs -o defaults tmpfs /mnt/t"] = { files = { [MOUNTINFO] = ROOT .. mi("/mnt/t", "tmpfs", "tmpfs", "rw,relatime") } } },
    rule = { path = "/mnt/t", src = "tmpfs", fstype = "tmpfs", opts = "nofail,x-systemd.automount", boot = false, state = "mounted" }, want = OK,
    want_files = { [FSTAB] = "tmpfs /mnt/t tmpfs nofail,x-systemd.automount,noauto 0 0\n" },
  },
  {
    name = "fix removes the other entries",
    action = "fix",
    files = { [FSTAB] = "# x\n" .. TMP_LINE .. "/dev/sdb1 /data xfs defaults 0 2\ntmpfs /tmp tmpfs defaults 0 0\n", [MOUNTINFO] = ROOT .. TMP_OK },
    rule = TMP, want = OK,
    want_files = { [FSTAB] = "# x\n" .. TMP_LINE .. "/dev/sdb1 /data xfs defaults 0 2\n" },
    want_not_ran = "mount",
  },
  {
    name = "fix present writes fstab only",
    action = "fix",
    files = { [FSTAB] = FSTAB_HEAD, [MOUNTINFO] = ROOT },
    rule = with(TMP, { state = "present" }), want = OK,
    want_files = { [FSTAB] = FSTAB_HEAD .. TMP_LINE },
    want_not_ran = "mount",
  },
  {
    name = "fix unmounts",
    action = "fix",
    files = { [FSTAB] = TMP_LINE, [MOUNTINFO] = ROOT .. TMP_OK },
    exec = { ["umount /tmp"] = { files = { [MOUNTINFO] = ROOT } } },
    rule = { path = "/tmp", state = "unmounted" }, want = OK,
    want_ran = { "umount /tmp" }, want_files = { [FSTAB] = TMP_LINE },
  },
  {
    name = "fix, the umount fails",
    action = "fix",
    files = { [MOUNTINFO] = ROOT .. TMP_OK },
    exec = { ["umount /tmp"] = { rc = 32, stderr = "umount: /tmp: target is busy.\n" } },
    rule = { path = "/tmp", state = "unmounted" }, want = NOK, want_out = "target is busy",
  },
  {
    name = "fix, still mounted after the umount: stacked mounts",
    action = "fix",
    files = { [MOUNTINFO] = ROOT .. TMP_OK .. TMP_EXEC },
    exec = { ["umount /tmp"] = { files = { [MOUNTINFO] = ROOT .. TMP_OK } } },
    rule = { path = "/tmp", state = "unmounted" }, want = NOK, want_out = "target: unmounted, after the fix",
  },
  {
    name = "fix absent: unmounted and removed from fstab, backed up",
    action = "fix",
    env = BACKUP_ENV,
    files = { [FSTAB] = FSTAB_HEAD .. TMP_LINE .. "/dev/sdb1 /data xfs defaults 0 2\n", [MOUNTINFO] = ROOT .. TMP_OK, ["/tmp/x"] = "data" },
    exec = { ["umount /tmp"] = { files = { [MOUNTINFO] = ROOT } } },
    rule = { path = "/tmp", state = "absent" }, want = OK,
    want_ran = { "umount /tmp" },
    want_files = {
      [FSTAB] = FSTAB_HEAD .. "/dev/sdb1 /data xfs defaults 0 2\n",
      ["/var/lib/opensvc/compliance_backup/s1/etc/fstab"] = FSTAB_HEAD .. TMP_LINE .. "/dev/sdb1 /data xfs defaults 0 2\n",
      ["/tmp"] = { type = "dir" },
    },
  },
  {
    name = "fix absent, the umount fails: the entry removed anyway",
    action = "fix",
    files = { [FSTAB] = TMP_LINE, [MOUNTINFO] = ROOT .. TMP_OK },
    exec = { ["umount /tmp"] = { rc = 32, stderr = "umount: /tmp: target is busy.\n" } },
    rule = { path = "/tmp", state = "absent" }, want = NOK,
    want_files = { [FSTAB] = "" }, want_out = "target is busy",
  },
  {
    name = "fix on target changes nothing",
    action = "fix",
    env = BACKUP_ENV,
    files = { [FSTAB] = FSTAB_HEAD .. TMP_LINE, [MOUNTINFO] = ROOT .. TMP_OK },
    rule = TMP, want = OK,
    want_not_ran = { "mount", "umount" },
    want_files = { [FSTAB] = FSTAB_HEAD .. TMP_LINE, ["/var/lib/opensvc/compliance_backup/s1/etc/fstab"] = false },
  },
  {
    name = "fix in an alternate fstab, mounted by its fields",
    action = "fix",
    files = { [FSTAB] = FSTAB_HEAD, [MOUNTINFO] = ROOT, ["/etc/fstab.d"] = { type = "dir" }, ["/mnt/t"] = { type = "dir" } },
    exec = { ["mount -t tmpfs -o nodev tmpfs /mnt/t"] = { files = { [MOUNTINFO] = ROOT .. mi("/mnt/t", "tmpfs", "tmpfs", "rw,nodev,relatime") } } },
    rule = { path = "/mnt/t", src = "tmpfs", fstype = "tmpfs", opts = "nodev", fstab = "/etc/fstab.d/t", state = "mounted" }, want = OK,
    want_files = { [FSTAB] = FSTAB_HEAD, ["/etc/fstab.d/t"] = "tmpfs /mnt/t tmpfs nodev 0 0\n" },
  },
}

return obj
