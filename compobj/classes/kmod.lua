-- kmod: a Linux kernel module kept loaded or not, loaded at boot or not,
-- blacklisted or not, and allowed to load or not.
local text = require("text")
local args = require("args")
local backup = require("backup")

local PROC = "/proc/modules"

-- The directories of the configuration, the first one winning over the
-- next ones for a file of the same name.
local MODPROBE_DIRS = { "/etc/modprobe.d", "/run/modprobe.d", "/usr/local/lib/modprobe.d", "/usr/lib/modprobe.d", "/lib/modprobe.d" }
local LOAD_DIRS = { "/etc/modules-load.d", "/run/modules-load.d", "/usr/local/lib/modules-load.d", "/usr/lib/modules-load.d", "/lib/modules-load.d" }
-- The list of the modules loaded at boot of the Debian family, read by the
-- kmod init script, and by systemd through a link in /etc/modules-load.d.
local ETC_MODULES = "/etc/modules"

-- The commands of an install line preventing any load of a module.
local FALSE = { ["/bin/false"] = true, ["/bin/true"] = true, ["/usr/bin/false"] = true, ["/usr/bin/true"] = true,
  ["false"] = true, ["true"] = true }

local KNOWN = { name = true, state = true, params = true, persistent = true, blacklist = true, disabled = true, blacklist_file = true }

local obj = {
  class = "kmod",
  prefix = "OSVC_COMP_KMOD_",
  description = [[
* Verify a Linux kernel module is loaded or not (state, read from /proc/modules; a module built into the kernel is loaded and can't be unloaded)
* Loaded at boot or not (persistent: /etc/modules-load.d/<name>.conf, with its params in an options line of /etc/modprobe.d/<name>.conf)
* Blacklisted or not (blacklist: a "blacklist <name>" line, which prevents the load by an alias, not an explicit load)
* Allowed to load or not (disabled: an "install <name> /bin/false" line, which prevents any load)
* The blacklist and install lines go in blacklist_file, /etc/modprobe.d/<name>.conf by default
* The configuration read is the one modprobe and systemd read: the .conf files of /etc, /run, /usr/local/lib, /usr/lib and /lib, a file of /etc replacing the file of the same name of the other directories, and /etc/modules
* The fix changes the files of /etc only, a copy of a file kept before it changes; it writes the files before it loads or unloads the module
* A module in use is not unloaded: NOK
* Dashes and underscores are the same in a module name
* To make a module unloadable, as the hardening guides do: state absent, disabled true, blacklist true
]],
  example = { name = "cramfs", state = "absent", disabled = true, blacklist = true },
  form = {
    desc = "A rule setting the state of a Linux kernel module.",
    inputs = {
      { id = "name", label = "Name", type = "string", mandatory = true,
        help = "The module name, as cramfs or nf_conntrack." },
      { id = "state", label = "State", type = "string", candidates = { "present", "absent" },
        help = "present: the module is loaded. absent: the module is not loaded. Empty: not verified." },
      { id = "params", label = "Parameters", type = "string",
        help = "The parameters of the module, as: max_loop=64 max_part=8. Given to modprobe when the fix loads the module, and in the options line of a persistent module." },
      { id = "persistent", label = "Persistent", type = "string", candidates = { "present", "absent" },
        help = "present: the module is loaded at boot. absent: it is not. Empty: not verified." },
      { id = "blacklist", label = "Blacklist", type = "boolean",
        help = "Whether the module is blacklisted, so that no alias loads it. Empty: not verified." },
      { id = "disabled", label = "Disabled", type = "boolean",
        help = "Whether an install line running /bin/false prevents any load of the module. Empty: not verified." },
      { id = "blacklist_file", label = "Blacklist file", type = "string",
        help = "The file of the blacklist and install lines, a .conf file of /etc/modprobe.d. Default: /etc/modprobe.d/<name>.conf." },
    },
  },
}

-- norm returns the module name as the kernel shows it: underscores.
local function norm(name) return (name:gsub("%-", "_")) end

local function blacklist_file(rule) return rule.blacklist_file or ("/etc/modprobe.d/" .. rule.name .. ".conf") end
local function options_file(rule) return "/etc/modprobe.d/" .. rule.name .. ".conf" end
local function load_file(rule) return "/etc/modules-load.d/" .. rule.name .. ".conf" end

-- param_list returns the parameters of the rule, nil and why for an
-- invalid one.
local function param_list(rule)
  if rule.params == nil then return {} end
  if type(rule.params) ~= "string" then return nil, "params must be a string" end
  local l = text.split(rule.params)
  for _, p in ipairs(l) do
    if not p:find("^[%a_][%w_.%-]*=[^%c]*$") and not p:find("^[%a_][%w_.%-]*$") then
      return nil, "invalid parameter " .. p .. ": <name>[=<value>], no quoted spaces"
    end
  end
  return l
end

function obj.validate(rule)
  if type(rule) ~= "table" then return "a rule is a dict" end
  local err = args.check_keys(rule, KNOWN)
  if err then return err end
  if rule.name == nil then return "name is mandatory" end
  if not args.is_word(rule.name, "%w_%-") then return "invalid module name " .. tostring(rule.name) end
  if rule.state ~= nil and rule.state ~= "present" and rule.state ~= "absent" then
    return "state must be present or absent"
  end
  if rule.persistent ~= nil and rule.persistent ~= "present" and rule.persistent ~= "absent" then
    return "persistent must be present or absent, or not set to leave it as it is"
  end
  err = args.check_bools(rule, { "blacklist", "disabled" })
  if err then return err end
  if rule.state == nil and rule.persistent == nil and rule.blacklist == nil and rule.disabled == nil then
    return "state, persistent, blacklist or disabled is mandatory"
  end
  local l
  l, err = param_list(rule)
  if l == nil then return err end
  if rule.params ~= nil and rule.state ~= "present" and rule.persistent ~= "present" then
    return "params is for a module to load: state present or persistent present"
  end
  if args.bool(rule.disabled) then
    if rule.state == "present" then return "a disabled module can't be loaded: state present and disabled true" end
    if rule.persistent == "present" then return "a disabled module can't be loaded at boot: persistent present and disabled true" end
  end
  if rule.blacklist_file ~= nil then
    if rule.blacklist == nil and rule.disabled == nil then return "blacklist_file is for blacklist or disabled" end
    if type(rule.blacklist_file) ~= "string" or not rule.blacklist_file:find("^/etc/modprobe%.d/[%w_.%-]+%.conf$")
      or rule.blacklist_file:find("/%.") then
      return "blacklist_file must be a .conf file of /etc/modprobe.d"
    end
  end
end

-- Paths.

local function dirname(p) return p:match("^(.*)/[^/]*$") or "/" end
local function basename(p) return p:match("([^/]*)$") end

local function clean(p)
  local parts = {}
  for seg in p:gmatch("[^/]+") do
    if seg == ".." then
      if #parts > 0 then table.remove(parts) end
    elseif seg ~= "." then
      parts[#parts + 1] = seg
    end
  end
  return "/" .. table.concat(parts, "/")
end

-- realpath returns the path the links of the last element of p lead to: a
-- fix writes there, not over the link.
local function realpath(p)
  for _ = 1, 16 do
    local st = fs.lstat(p)
    if st == nil or st.type ~= "link" then return p end
    local t = fs.readlink(p)
    if t == nil then return p end
    if t:sub(1, 1) ~= "/" then t = dirname(p) .. "/" .. t end
    p = clean(t)
  end
  return p
end

local function in_etc(p) return p:sub(1, 5) == "/etc/" end

-- files returns the .conf files of the directories, in the order of their
-- names, a file hiding the files of the same name of the next directories.
local function files(dirs)
  local seen, names = {}, {}
  for _, dir in ipairs(dirs) do
    for _, n in ipairs(fs.list(dir) or {}) do
      if n:sub(-5) == ".conf" and seen[n] == nil then
        local p = dir .. "/" .. n
        local st = fs.stat(p)
        if st ~= nil and st.type == "file" then
          seen[n] = p
          names[#names + 1] = n
        end
      end
    end
  end
  table.sort(names)
  local l = {}
  for _, n in ipairs(names) do l[#l + 1] = seen[n] end
  return l
end

-- shadowed returns the file a new file of /etc hides, nil when none.
local function shadowed(p, dirs)
  local n = basename(p)
  for i = 2, #dirs do
    local q = dirs[i] .. "/" .. n
    if fs.exists(q) then return q end
  end
end

-- Parsers.

-- modprobe_entries returns the commands of a modprobe file: { first, last,
-- words }, a command continued on the next lines by a backslash.
local function modprobe_entries(content)
  local l = {}
  local lines = text.lines(content or "")
  local i = 1
  while i <= #lines do
    local j, s = i, lines[i]
    while s:sub(-1) == "\\" and j < #lines do
      j = j + 1
      s = s:sub(1, -2) .. " " .. lines[j]
    end
    s = text.trim(s)
    if s ~= "" and s:sub(1, 1) ~= "#" then
      l[#l + 1] = { first = i, last = j, words = text.split(s) }
    end
    i = j + 1
  end
  return l
end

-- load_entries returns the module lines of a modules-load file: { first,
-- last, words }.
local function load_entries(content)
  local l = {}
  for i, line in ipairs(text.lines(content or "")) do
    local s = text.trim(line)
    if s ~= "" and s:sub(1, 1) ~= "#" and s:sub(1, 1) ~= ";" then
      l[#l + 1] = { first = i, last = i, words = text.split(s) }
    end
  end
  return l
end

local function rest(words, from) return table.concat(words, " ", from) end

-- find returns the entries of the files matching the function: { path
-- (the real one), entry }.
local function find(paths, parse, match)
  local l, seen = {}, {}
  for _, p in ipairs(paths) do
    local rp = realpath(p)
    if not seen[rp] then
      seen[rp] = true
      for _, e in ipairs(parse(fs.read(p))) do
        if match(e.words) then l[#l + 1] = { path = rp, entry = e } end
      end
    end
  end
  return l
end

local function modprobe_files() return files(MODPROBE_DIRS) end

local function load_files()
  local l = files(LOAD_DIRS)
  if fs.exists(ETC_MODULES) then l[#l + 1] = ETC_MODULES end
  return l
end

-- The kernel.

-- loaded returns the line of the module in /proc/modules: { refcount,
-- users }, false when not loaded, nil and why when it can't tell.
local function loaded(name)
  local content, err = fs.read(PROC)
  if content == nil then return nil, "can't read " .. PROC .. ": " .. tostring(err) end
  for _, line in ipairs(text.lines(content)) do
    local w = text.split(line)
    if w[1] == norm(name) then
      local users = {}
      for u in (w[4] or "-"):gmatch("[^,]+") do
        if u ~= "-" then users[#users + 1] = u end
      end
      return { refcount = tonumber(w[3]) or 0, users = users }
    end
  end
  return false
end

-- builtin returns whether the module is built into the running kernel.
local function builtin(name)
  local release = fs.read("/proc/sys/kernel/osrelease")
  if release == nil then return false end
  release = text.trim(release)
  for _, dir in ipairs({ "/lib/modules/", "/usr/lib/modules/" }) do
    local content = fs.read(dir .. release .. "/modules.builtin")
    if content ~= nil then
      for _, line in ipairs(text.lines(content)) do
        local m = line:match("([^/]+)%.ko$")
        if m and norm(m) == norm(name) then return true end
      end
      return false
    end
  end
  return false
end

-- Assessment: the deviations of the host from the rule, each with what a
-- fix does about it: { msg, edits = { {path, add=line | remove=entry} },
-- argv } or { msg, why } when the fix can't.

local function is(words, cmd_, name)
  return words[1] == cmd_ and words[2] ~= nil and norm(words[2]) == norm(name)
end

local function where(l)
  local paths, seen = {}, {}
  for _, m in ipairs(l) do
    if not seen[m.path] then
      seen[m.path] = true
      paths[#paths + 1] = m.path
    end
  end
  return table.concat(paths, ", ")
end

-- removal returns the deviation removing the matches: the ones out of /etc
-- make it unfixable.
local function removal(msg, l)
  local d = { msg = msg, edits = {} }
  for _, m in ipairs(l) do
    if in_etc(m.path) then
      d.edits[#d.edits + 1] = { path = m.path, remove = m.entry }
    else
      d.why = string.format("%s is not a file of /etc, the fix does not change it", m.path)
    end
  end
  return d
end

local function assess(rule)
  local l = {}
  local name = rule.name
  local function add(d) l[#l + 1] = d end
  local params = param_list(rule)

  -- the configuration first: the fix writes it before it loads or
  -- unloads the module
  local mp = modprobe_files()
  if args.bool(rule.disabled) ~= nil then
    local installs = find(mp, modprobe_entries, function(w) return is(w, "install", name) end)
    local nofalse, others = {}, {}
    for _, m in ipairs(installs) do
      if FALSE[rest(m.entry.words, 3)] then nofalse[#nofalse + 1] = m else others[#others + 1] = m end
    end
    if args.bool(rule.disabled) then
      if #others > 0 then
        add(removal(string.format("has an install command in %s, target: disabled", where(others)), others))
      end
      if #nofalse == 0 then
        add({ msg = "can be loaded, target: disabled",
          edits = { { path = blacklist_file(rule), add = "install " .. name .. " /bin/false" } } })
      end
    elseif #nofalse > 0 then
      add(removal(string.format("is disabled in %s, target: loadable", where(nofalse)), nofalse))
    end
  end
  if args.bool(rule.blacklist) ~= nil then
    local bl = find(mp, modprobe_entries, function(w) return is(w, "blacklist", name) end)
    if args.bool(rule.blacklist) then
      if #bl == 0 then
        add({ msg = "is not blacklisted, target: blacklisted",
          edits = { { path = blacklist_file(rule), add = "blacklist " .. name } } })
      end
    elseif #bl > 0 then
      add(removal(string.format("is blacklisted in %s, target: not blacklisted", where(bl)), bl))
    end
  end
  if rule.persistent == "present" then
    local lf = find(load_files(), load_entries, function(w) return norm(w[1]) == norm(name) end)
    if #lf == 0 then
      add({ msg = "is not loaded at boot, target: loaded at boot",
        edits = { { path = load_file(rule), add = name } } })
    end
    if #params > 0 then
      local want = "options " .. name .. " " .. table.concat(params, " ")
      local of = realpath(options_file(rule))
      local opts = find({ options_file(rule) }, modprobe_entries, function(w) return is(w, "options", name) end)
      local found = false
      local d = { msg = string.format("has no line '%s' in %s", want, of), edits = {} }
      for _, m in ipairs(opts) do
        if rest(m.entry.words, 1) == want and not found then
          found = true
        else
          d.edits[#d.edits + 1] = { path = m.path, remove = m.entry }
        end
      end
      if not found then d.edits[#d.edits + 1] = { path = of, add = want } end
      if #d.edits > 0 then
        if found then d.msg = string.format("has other options lines in %s", of) end
        add(d)
      end
    end
  elseif rule.persistent == "absent" then
    local lf = find(load_files(), load_entries, function(w) return norm(w[1]) == norm(name) end)
    if #lf > 0 then
      add(removal(string.format("is loaded at boot by %s, target: not loaded at boot", where(lf)), lf))
    end
  end

  if rule.state ~= nil then
    local cur, err = loaded(name)
    if cur == nil then
      add({ msg = "has an unknown state: " .. err, why = "the fix can't tell what to do" })
    elseif rule.state == "present" and not cur then
      if builtin(name) then return l end
      local argv = { "modprobe", name }
      for _, p in ipairs(params) do argv[#argv + 1] = p end
      add({ msg = "is not loaded, target: loaded", argv = argv })
    elseif rule.state == "absent" then
      if cur then
        if cur.refcount > 0 then
          local by = #cur.users > 0 and ("by " .. table.concat(cur.users, ", ")) or ("refcount " .. cur.refcount)
          add({ msg = "is loaded, target: not loaded", why = "the module is in use, " .. by })
        else
          add({ msg = "is loaded, target: not loaded", argv = { "modprobe", "-r", name } })
        end
      elseif builtin(name) then
        add({ msg = "is built into the kernel, target: not loaded", why = "a module built into the kernel can't be unloaded" })
      end
    end
  end
  return l
end

-- summary returns the state of the module, for the log of a rule on target.
local function summary(rule)
  local l = {}
  if rule.state == "present" then l[#l + 1] = "loaded" elseif rule.state == "absent" then l[#l + 1] = "not loaded" end
  if rule.persistent == "present" then l[#l + 1] = "loaded at boot" elseif rule.persistent == "absent" then l[#l + 1] = "not loaded at boot" end
  local b = args.bool(rule.blacklist)
  if b ~= nil then l[#l + 1] = b and "blacklisted" or "not blacklisted" end
  local d = args.bool(rule.disabled)
  if d ~= nil then l[#l + 1] = d and "disabled" or "loadable" end
  return table.concat(l, ", ")
end

function obj.check(rule)
  local l = assess(rule)
  if #l == 0 then
    log.info("module %s is %s, on target", rule.name, summary(rule))
    return OK
  end
  for _, d in ipairs(l) do log.err("module %s %s", rule.name, d.msg) end
  return NOK
end

function obj.fixable(rule)
  local ret = OK
  for _, d in ipairs(assess(rule)) do
    if d.why then
      log.err("module %s %s: %s", rule.name, d.msg, d.why)
      ret = NOK
    end
  end
  return ret
end

-- Fix.

-- open returns the lines of a file to edit; a new file of /etc starts
-- from the file of the same name it hides.
local function open(p)
  local content = fs.read(p)
  local existed = content ~= nil
  local dirs
  if p:find("^/etc/modprobe%.d/") then dirs = MODPROBE_DIRS elseif p:find("^/etc/modules%-load%.d/") then dirs = LOAD_DIRS end
  local q = dirs and shadowed(p, dirs)
  if content == nil and q then
    content = fs.read(q)
    log.info("%s is created from %s, which it hides", p, q)
  end
  return { path = p, existed = existed, hides = q, lines = text.lines(content or ""), drop = {}, add = {} }
end

local function render(f)
  local out = {}
  for i, line in ipairs(f.lines) do
    if not f.drop[i] then out[#out + 1] = line end
  end
  for _, line in ipairs(f.add) do out[#out + 1] = line end
  return text.join(out)
end

-- save writes the file, a copy kept first: true, or false once the error
-- logged.
local function save(f, name)
  local content = render(f)
  local ok, err = backup.save(f.path)
  if not ok then
    log.err("module %s: %s", name, err)
    return false
  end
  -- an empty file of /etc hiding another one is kept: it hides it
  if content == "" and f.existed and not f.hides then
    ok, err = pcall(fs.remove, f.path)
    if not ok then
      log.err("module %s: %s", name, err)
      return false
    end
    log.info("module %s: removed %s, empty", name, f.path)
    return true
  end
  local dir = dirname(f.path)
  if not fs.exists(dir) then
    ok, err = pcall(fs.mkdir, dir)
    if not ok then
      log.err("module %s: %s", name, err)
      return false
    end
  end
  local opts
  if not f.existed then opts = { mode = "0644" } end
  ok, err = pcall(fs.write, f.path, content, opts)
  if not ok then
    log.err("module %s: %s", name, err)
    return false
  end
  return true
end

function obj.fix(rule)
  local name = rule.name
  local l = assess(rule)
  local ret = OK
  local opened, order = {}, {}
  local function get(p)
    p = realpath(p)
    if opened[p] == nil then
      opened[p] = open(p)
      order[#order + 1] = p
    end
    return opened[p]
  end
  for _, d in ipairs(l) do
    if d.why then
      log.err("module %s %s: %s", name, d.msg, d.why)
      ret = NOK
    end
    for _, e in ipairs(d.edits or {}) do
      local f = get(e.path)
      if e.add then
        f.add[#f.add + 1] = e.add
        log.info("module %s %s: add '%s' to %s", name, d.msg, e.add, f.path)
      else
        for i = e.remove.first, e.remove.last do f.drop[i] = true end
        log.info("module %s %s: remove '%s' from %s", name, d.msg, rest(e.remove.words, 1), f.path)
      end
    end
  end
  for _, p in ipairs(order) do
    if not save(opened[p], name) then return NOK end
  end
  for _, d in ipairs(l) do
    if d.argv and not d.why then
      local r = cmd.change(d.argv)
      if r.rc ~= 0 then
        local out = text.trim(r.stderr .. r.stdout)
        if r.rc == 127 then out = "modprobe is not installed" end
        log.err("module %s %s: %s: %s", name, d.msg, table.concat(d.argv, " "), out)
        ret = NOK
      else
        log.info("module %s %s: %s", name, d.msg, table.concat(d.argv, " "))
      end
    end
  end
  return ret
end

-- The tests.

local MODULES = [[
ext4 1081344 1 - Live 0x0000000000000000
mbcache 16384 1 ext4, Live 0x0000000000000000
nf_conntrack 196608 2 nf_nat,xt_conntrack, Live 0x0000000000000000
loop 40960 0 - Live 0x0000000000000000
squashfs 73728 3 - Live 0x0000000000000000
cramfs 16384 0 - Live 0x0000000000000000
]]

local function host(t)
  local f = { [PROC] = MODULES, ["/etc/modprobe.d"] = { type = "dir" }, ["/etc/modules-load.d"] = { type = "dir" } }
  for k, v in pairs(t or {}) do f[k] = v end
  return f
end

local NOT_LOADED = MODULES:gsub("cramfs[^\n]*\n", "")

local BK = "/var/lib/opensvc/compliance_backup/s1"
local SESSION = { OSVC_SESSION_UUID = "s1", OSVC_PATH_VAR = "/var/lib/opensvc" }

obj.tests = {
  -- state
  {
    name = "loaded, on target",
    files = host(),
    rule = { name = "loop", state = "present" }, want = OK,
    want_out = "module loop is loaded, on target",
  },
  {
    name = "a dash in the name, an underscore in the kernel",
    files = host(),
    rule = { name = "nf-conntrack", state = "present" }, want = OK,
  },
  {
    name = "not loaded, target loaded",
    files = host(),
    rule = { name = "dummy", state = "present" }, want = NOK,
    want_out = "module dummy is not loaded, target: loaded",
  },
  {
    name = "built into the kernel is loaded",
    files = host({
      ["/proc/sys/kernel/osrelease"] = "6.1.0-27-amd64\n",
      ["/lib/modules/6.1.0-27-amd64/modules.builtin"] = "kernel/fs/binfmt_script.ko\nkernel/drivers/block/zram/zram.ko\n",
    }),
    rule = { name = "zram", state = "present" }, want = OK,
  },
  {
    name = "built into the kernel can't be unloaded",
    files = host({
      ["/proc/sys/kernel/osrelease"] = "6.1.0-27-amd64\n",
      ["/usr/lib/modules/6.1.0-27-amd64/modules.builtin"] = "kernel/drivers/block/zram/zram.ko\n",
    }),
    rule = { name = "zram", state = "absent" }, want = NOK,
    want_out = "is built into the kernel, target: not loaded",
  },
  {
    name = "loaded, target not loaded",
    files = host(),
    rule = { name = "cramfs", state = "absent" }, want = NOK,
    want_out = "module cramfs is loaded, target: not loaded",
  },
  {
    name = "not loaded, on target",
    files = host(),
    rule = { name = "usb-storage", state = "absent" }, want = OK,
    want_out = "module usb-storage is not loaded, on target",
  },
  {
    name = "in use, not fixable",
    action = "fixable",
    files = host(),
    rule = { name = "nf_conntrack", state = "absent" }, want = NOK,
    want_out = "the module is in use, by nf_nat, xt_conntrack",
  },
  {
    name = "no /proc/modules",
    rule = { name = "loop", state = "present" }, want = NOK,
    want_out = "can't read /proc/modules",
  },
  -- blacklist and disabled
  {
    name = "blacklisted and disabled, on target",
    files = host({ ["/etc/modprobe.d/cramfs.conf"] = "install cramfs /bin/false\nblacklist cramfs\n", [PROC] = NOT_LOADED }),
    rule = { name = "cramfs", state = "absent", disabled = true, blacklist = true }, want = OK,
    want_out = "module cramfs is not loaded, blacklisted, disabled, on target",
  },
  {
    name = "disabled by /bin/true in another file",
    files = host({ ["/etc/modprobe.d/CIS.conf"] = "install cramfs /bin/true\n" }),
    rule = { name = "cramfs", disabled = true }, want = OK,
  },
  {
    name = "blacklisted in a file of /usr/lib",
    files = host({ ["/usr/lib/modprobe.d/fbdev-blacklist.conf"] = "# comment\nblacklist  udlfb\n" }),
    rule = { name = "udlfb", blacklist = true }, want = OK,
  },
  {
    name = "a file of /etc hides the file of the same name of /usr/lib",
    files = host({
      ["/usr/lib/modprobe.d/fbdev-blacklist.conf"] = "blacklist udlfb\n",
      ["/etc/modprobe.d/fbdev-blacklist.conf"] = "# emptied\n",
    }),
    rule = { name = "udlfb", blacklist = true }, want = NOK,
    want_out = "module udlfb is not blacklisted, target: blacklisted",
  },
  {
    name = "a file not .conf is not read",
    files = host({ ["/etc/modprobe.d/cramfs.conf.bak"] = "blacklist cramfs\n" }),
    rule = { name = "cramfs", blacklist = true }, want = NOK,
  },
  {
    name = "a command continued on the next line",
    files = host({ ["/etc/modprobe.d/x.conf"] = "install cramfs \\\n  /bin/false\n" }),
    rule = { name = "cramfs", disabled = true }, want = OK,
  },
  {
    name = "an install command loading another way",
    files = host({ ["/etc/modprobe.d/x.conf"] = "install cramfs /sbin/modprobe --ignore-install cramfs\n" }),
    rule = { name = "cramfs", disabled = true }, want = NOK,
    want_out = "has an install command in /etc/modprobe.d/x.conf, target: disabled",
  },
  {
    name = "disabled, target loadable",
    files = host({ ["/etc/modprobe.d/cramfs.conf"] = "install cramfs /bin/false\n" }),
    rule = { name = "cramfs", disabled = false }, want = NOK,
    want_out = "is disabled in /etc/modprobe.d/cramfs.conf, target: loadable",
  },
  {
    name = "blacklisted, target not blacklisted",
    files = host({ ["/etc/modprobe.d/blacklist.conf"] = "blacklist usb_storage\n" }),
    rule = { name = "usb-storage", blacklist = "no" }, want = NOK,
    want_out = "is blacklisted in /etc/modprobe.d/blacklist.conf, target: not blacklisted",
  },
  {
    name = "blacklisted by a file of /usr/lib, not fixable",
    action = "fixable",
    files = host({ ["/lib/modprobe.d/aliases.conf"] = "blacklist pcspkr\n" }),
    rule = { name = "pcspkr", blacklist = false }, want = NOK,
    want_out = "/lib/modprobe.d/aliases.conf is not a file of /etc",
  },
  -- persistent
  {
    name = "loaded at boot, on target",
    files = host({ ["/etc/modules-load.d/loop.conf"] = "# boot\nloop\n" }),
    rule = { name = "loop", persistent = "present" }, want = OK,
  },
  {
    name = "loaded at boot by /etc/modules",
    files = host({
      ["/etc/modules"] = "# /etc/modules\n; comment\nloop\n",
      ["/etc/modules-load.d/modules.conf"] = { type = "link", target = "../modules" },
    }),
    rule = { name = "loop", persistent = "present" }, want = OK,
  },
  {
    name = "not loaded at boot, target loaded at boot",
    files = host(),
    rule = { name = "loop", persistent = "present" }, want = NOK,
    want_out = "is not loaded at boot, target: loaded at boot",
  },
  {
    name = "loaded at boot, target not",
    files = host({ ["/usr/lib/modules-load.d/fuse.conf"] = "fuse\n" }),
    rule = { name = "fuse", persistent = "absent" }, want = NOK,
    want_out = "is loaded at boot by /usr/lib/modules-load.d/fuse.conf",
  },
  {
    name = "persistent with params, the options line differs",
    files = host({ ["/etc/modules-load.d/loop.conf"] = "loop\n", ["/etc/modprobe.d/loop.conf"] = "options loop max_loop=8\n" }),
    rule = { name = "loop", persistent = "present", params = "max_loop=64" }, want = NOK,
    want_out = "has no line 'options loop max_loop=64' in /etc/modprobe.d/loop.conf",
  },
  {
    name = "persistent with params, on target",
    files = host({ ["/etc/modules-load.d/loop.conf"] = "loop\n", ["/etc/modprobe.d/loop.conf"] = "options  loop max_loop=64   max_part=8\n" }),
    rule = { name = "loop", persistent = "present", params = "max_loop=64 max_part=8" }, want = OK,
  },
  -- invalid rules
  { name = "no name", rule = { state = "present" }, want = NOK, want_out = "name is mandatory" },
  { name = "an option as a name", rule = { name = "-r", state = "absent" }, want = NOK, want_out = "invalid module name" },
  { name = "a path as a name", rule = { name = "../x", state = "absent" }, want = NOK, want_out = "invalid module name" },
  { name = "an invalid state", rule = { name = "loop", state = "loaded" }, want = NOK, want_out = "state must be present or absent" },
  { name = "an invalid persistent", rule = { name = "loop", persistent = "disabled" }, want = NOK, want_out = "persistent must be present or absent" },
  { name = "an invalid boolean", rule = { name = "loop", blacklist = "maybe" }, want = NOK, want_out = "blacklist must be a boolean" },
  { name = "nothing to verify", rule = { name = "loop" }, want = NOK, want_out = "state, persistent, blacklist or disabled is mandatory" },
  { name = "an option as a parameter", rule = { name = "loop", state = "present", params = "-r" }, want = NOK, want_out = "invalid parameter -r" },
  { name = "params, nothing to load", rule = { name = "loop", state = "absent", params = "max_loop=8" }, want = NOK, want_out = "params is for a module to load" },
  { name = "loaded and disabled", rule = { name = "cramfs", state = "present", disabled = true }, want = NOK, want_out = "a disabled module can't be loaded" },
  { name = "loaded at boot and disabled", rule = { name = "cramfs", persistent = "present", disabled = true }, want = NOK, want_out = "can't be loaded at boot" },
  {
    name = "a blacklist file out of /etc/modprobe.d",
    rule = { name = "cramfs", blacklist = true, blacklist_file = "/etc/passwd" }, want = NOK,
    want_out = "blacklist_file must be a .conf file of /etc/modprobe.d",
  },
  {
    name = "a blacklist file climbing up",
    rule = { name = "cramfs", blacklist = true, blacklist_file = "/etc/modprobe.d/../x.conf" }, want = NOK,
    want_out = "blacklist_file must be",
  },
  { name = "a blacklist file alone", rule = { name = "cramfs", state = "absent", blacklist_file = "/etc/modprobe.d/x.conf" }, want = NOK, want_out = "blacklist_file is for blacklist or disabled" },
  { name = "an unknown argument", rule = { name = "cramfs", state = "absent", force = true }, want = NOK, want_out = "unknown argument force" },
  -- fixes
  {
    name = "fix makes cramfs unloadable: files first, then the unload",
    action = "fix",
    env = SESSION,
    files = host(),
    exec = { ["modprobe -r cramfs"] = { files = { [PROC] = NOT_LOADED } } },
    rule = { name = "cramfs", state = "absent", disabled = true, blacklist = true }, want = OK,
    want_files = { ["/etc/modprobe.d/cramfs.conf"] = { content = "install cramfs /bin/false\nblacklist cramfs\n", mode = "0644" } },
    want_ran = { "modprobe -r cramfs" },
    want_out = "add 'install cramfs /bin/false' to /etc/modprobe.d/cramfs.conf",
  },
  {
    name = "fix in a shared blacklist file, kept with a copy",
    action = "fix",
    env = SESSION,
    files = host({ ["/etc/modprobe.d/hardening.conf"] = { content = "# hardening\ninstall freevxfs /bin/false\n", mode = "0640" }, [PROC] = NOT_LOADED }),
    rules = {
      { name = "cramfs", disabled = true, blacklist = true, blacklist_file = "/etc/modprobe.d/hardening.conf" },
      { name = "freevxfs", disabled = true, blacklist = true, blacklist_file = "/etc/modprobe.d/hardening.conf" },
    },
    want = OK,
    want_files = {
      ["/etc/modprobe.d/hardening.conf"] = { content = "# hardening\ninstall freevxfs /bin/false\ninstall cramfs /bin/false\nblacklist cramfs\nblacklist freevxfs\n", mode = "0640" },
      [BK .. "/etc/modprobe.d/hardening.conf"] = "# hardening\ninstall freevxfs /bin/false\n",
    },
    want_not_ran = "modprobe",
  },
  {
    name = "fix replaces an install command loading another way",
    action = "fix",
    files = host({ ["/etc/modprobe.d/x.conf"] = "options cramfs a=1\ninstall cramfs \\\n /sbin/modprobe --ignore-install cramfs\n" }),
    rule = { name = "cramfs", disabled = true }, want = OK,
    want_files = {
      ["/etc/modprobe.d/x.conf"] = "options cramfs a=1\n",
      ["/etc/modprobe.d/cramfs.conf"] = "install cramfs /bin/false\n",
    },
  },
  {
    name = "fix removes the blacklist lines of /etc, the file emptied removed",
    action = "fix",
    env = SESSION,
    files = host({
      ["/etc/modprobe.d/blacklist.conf"] = "blacklist usb_storage\nblacklist firewire_ohci\n",
      ["/etc/modprobe.d/usb.conf"] = "blacklist usb-storage\n",
    }),
    rule = { name = "usb-storage", blacklist = false }, want = OK,
    want_files = {
      ["/etc/modprobe.d/blacklist.conf"] = "blacklist firewire_ohci\n",
      ["/etc/modprobe.d/usb.conf"] = false,
      [BK .. "/etc/modprobe.d/usb.conf"] = "blacklist usb-storage\n",
    },
  },
  {
    name = "fix keeps a file emptied that hides a file of /usr/lib",
    action = "fix",
    files = host({ ["/etc/modprobe.d/x.conf"] = "blacklist pcspkr\n", ["/usr/lib/modprobe.d/x.conf"] = "blacklist pcspkr\n" }),
    rule = { name = "pcspkr", blacklist = false }, want = OK,
    want_files = { ["/etc/modprobe.d/x.conf"] = "" },
  },
  {
    name = "fix makes a module loadable again",
    action = "fix",
    files = host({ ["/etc/modprobe.d/cramfs.conf"] = "install cramfs /bin/false\nblacklist cramfs\n" }),
    rule = { name = "cramfs", disabled = false }, want = OK,
    want_files = { ["/etc/modprobe.d/cramfs.conf"] = "blacklist cramfs\n" },
  },
  {
    name = "fix can't change a file of /usr/lib",
    action = "fix",
    files = host({ ["/usr/lib/modprobe.d/x.conf"] = "blacklist pcspkr\n", ["/etc/modprobe.d/y.conf"] = "blacklist pcspkr\n" }),
    rule = { name = "pcspkr", blacklist = false }, want = NOK,
    want_files = { ["/etc/modprobe.d/y.conf"] = false, ["/usr/lib/modprobe.d/x.conf"] = "blacklist pcspkr\n" },
    want_out = "is not a file of /etc",
  },
  {
    name = "fix a new file of /etc starts from the file it hides",
    action = "fix",
    files = host({ ["/usr/lib/modprobe.d/cramfs.conf"] = "options cramfs x=1\n" }),
    rule = { name = "cramfs", blacklist = true }, want = OK,
    want_files = { ["/etc/modprobe.d/cramfs.conf"] = "options cramfs x=1\nblacklist cramfs\n" },
    want_out = "/etc/modprobe.d/cramfs.conf is created from /usr/lib/modprobe.d/cramfs.conf",
  },
  {
    name = "fix creates the directory",
    action = "fix",
    files = { [PROC] = NOT_LOADED },
    rule = { name = "cramfs", blacklist = true }, want = OK,
    want_files = { ["/etc/modprobe.d/cramfs.conf"] = "blacklist cramfs\n" },
  },
  {
    name = "fix loads at boot, with the options, then loads",
    action = "fix",
    files = host(),
    exec = { ["modprobe dummy numdummies=2"] = {} },
    rule = { name = "dummy", state = "present", persistent = "present", params = "numdummies=2" }, want = OK,
    want_files = {
      ["/etc/modules-load.d/dummy.conf"] = { content = "dummy\n", mode = "0644" },
      ["/etc/modprobe.d/dummy.conf"] = "options dummy numdummies=2\n",
    },
    want_ran = { "modprobe dummy numdummies=2" },
  },
  {
    name = "fix replaces the options lines of the options file",
    action = "fix",
    files = host({
      ["/etc/modules-load.d/loop.conf"] = "loop\n",
      ["/etc/modprobe.d/loop.conf"] = "# loop\noptions loop max_loop=8\noptions loop max_part=4\n",
    }),
    rule = { name = "loop", persistent = "present", params = "max_loop=64" }, want = OK,
    want_files = { ["/etc/modprobe.d/loop.conf"] = "# loop\noptions loop max_loop=64\n" },
  },
  {
    name = "fix: not loaded at boot through the link of /etc/modules",
    action = "fix",
    files = host({
      ["/etc/modules"] = "# /etc/modules\nloop\nfuse\n",
      ["/etc/modules-load.d/modules.conf"] = { type = "link", target = "../modules" },
      ["/etc/modules-load.d/fuse.conf"] = "fuse\n",
    }),
    rule = { name = "fuse", persistent = "absent" }, want = OK,
    want_files = {
      ["/etc/modules"] = "# /etc/modules\nloop\n",
      ["/etc/modules-load.d/modules.conf"] = { type = "link", target = "../modules" },
      ["/etc/modules-load.d/fuse.conf"] = false,
    },
  },
  {
    name = "fix loads a module",
    action = "fix",
    files = host(),
    exec = { ["modprobe dummy"] = {} },
    rule = { name = "dummy", state = "present" }, want = OK,
    want_ran = { "modprobe dummy" },
  },
  {
    name = "fix: modprobe fails",
    action = "fix",
    files = host(),
    exec = { ["modprobe nope"] = { rc = 1, stderr = "modprobe: FATAL: Module nope not found in directory /lib/modules/6.1.0\n" } },
    rule = { name = "nope", state = "present" }, want = NOK,
    want_out = "Module nope not found",
  },
  {
    name = "fix: modprobe not installed",
    action = "fix",
    files = host(),
    rule = { name = "dummy", state = "present" }, want = NOK,
    want_out = "modprobe is not installed",
  },
  {
    name = "fix does not unload a module in use, but writes the files",
    action = "fix",
    files = host(),
    rule = { name = "squashfs", state = "absent", blacklist = true }, want = NOK,
    want_files = { ["/etc/modprobe.d/squashfs.conf"] = "blacklist squashfs\n" },
    want_not_ran = "modprobe",
    want_out = "the module is in use, refcount 3",
  },
  {
    name = "fix: modprobe -r fails",
    action = "fix",
    files = host(),
    exec = { ["modprobe -r cramfs"] = { rc = 1, stderr = "modprobe: FATAL: Module cramfs is in use.\n" } },
    rule = { name = "cramfs", state = "absent" }, want = NOK,
    want_out = "Module cramfs is in use",
  },
  {
    name = "fix on target changes nothing",
    action = "fix",
    files = host({ ["/etc/modprobe.d/cramfs.conf"] = "install cramfs /bin/false\nblacklist cramfs\n", [PROC] = NOT_LOADED }),
    rule = { name = "cramfs", state = "absent", disabled = true, blacklist = true }, want = OK,
    want_files = { ["/etc/modprobe.d/cramfs.conf"] = "install cramfs /bin/false\nblacklist cramfs\n" },
    want_not_ran = "modprobe",
  },
}

return obj
