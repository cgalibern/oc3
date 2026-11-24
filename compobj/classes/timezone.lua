-- timezone: the time zone of the system, /etc/localtime and the
-- /etc/timezone of the distributions using it, and the mode of the
-- real-time clock (UTC or local time).
local text = require("text")
local args = require("args")
local backup = require("backup")

local LOCALTIME = "/etc/localtime"
local ZONEINFO = "/usr/share/zoneinfo"
local TIMEZONE = "/etc/timezone"
local ADJTIME = "/etc/adjtime"
local CONFD_HWCLOCK = "/etc/conf.d/hwclock"

-- The names of UTC, the time of a system without /etc/localtime.
local UTC = { UTC = true, ["Etc/UTC"] = true, ["Etc/Universal"] = true, Universal = true,
  Zulu = true, ["Etc/Zulu"] = true, UCT = true, ["Etc/UCT"] = true }

local HWCLOCK = { utc = "UTC", ["local"] = "local", localtime = "local" }

local obj = {
  class = "timezone",
  prefix = "OSVC_COMP_TIMEZONE_",
  description = [[
* Verify the time zone of the system, and the mode of its real-time clock
* name: an IANA time zone, as Europe/Paris, the data of /usr/share/zoneinfo/<name>; /etc/localtime is a link to it, or a copy of it
* A link to another name of the same zone data, as Etc/UTC for UTC, is on target
* /etc/timezone, which Debian uses, is checked and fixed when it exists
* hwclock: UTC or local, the time the real-time clock keeps: the third line of /etc/adjtime (UTC without the file), and the clock of /etc/conf.d/hwclock where OpenRC keeps it
* The fix uses timedatectl when systemd runs, and writes the files otherwise: /etc/localtime a link (a copy when it is one), /etc/timezone, /etc/adjtime; without systemd the real-time clock itself is not reset, its new mode applies at the next boot
* Without the time zone data (the tzdata package, often missing in Alpine), the check is NOK, the fix too: only UTC is on target then, without /etc/localtime
]],
  example = { name = "Europe/Paris", hwclock = "UTC" },
  form = {
    desc = "A rule setting the time zone of the system and the mode of its real-time clock.",
    inputs = {
      { id = "name", label = "Time zone", type = "string",
        help = "An IANA time zone name, as Europe/Paris or UTC: a file of /usr/share/zoneinfo." },
      { id = "hwclock", label = "Hardware clock", type = "string", candidates = { "UTC", "local" },
        help = "The time the real-time clock keeps. Not checked when empty." },
    },
  },
}

-- The values of the rules, one a host: two rules setting another one are
-- refused.
local seen = {}

local function valid_zone(s)
  if type(s) ~= "string" or s == "" or #s > 255 then return false end
  if not s:find("^[%w_+%-/]+$") or s:find("//") or s:find("^[/%-]") or s:find("/$") then return false end
  return true
end

function obj.validate(rule)
  if type(rule) ~= "table" then return "a rule is a dict" end
  local err = args.check_keys(rule, { name = true, hwclock = true })
  if err then return err end
  if rule.name == nil and rule.hwclock == nil then return "name or hwclock is mandatory" end
  if rule.name ~= nil and not valid_zone(rule.name) then
    return "invalid time zone name " .. tostring(rule.name) .. ": an IANA name, as Europe/Paris"
  end
  if rule.hwclock ~= nil and (type(rule.hwclock) ~= "string" or HWCLOCK[rule.hwclock:lower()] == nil) then
    return "hwclock must be UTC or local"
  end
  for _, k in ipairs({ "name", "hwclock" }) do
    local v = rule[k]
    if k == "hwclock" and v ~= nil then v = HWCLOCK[v:lower()] end
    if v ~= nil then
      if seen[k] ~= nil and seen[k] ~= v then
        return string.format("conflicting rules: %s %s and %s", k, seen[k], v)
      end
      seen[k] = v
    end
  end
end

local function systemd()
  return cmd.which("timedatectl") ~= nil and fs.exists("/run/systemd/system")
end

local function zonefile(name) return ZONEINFO .. "/" .. name end

-- same_data returns whether the path holds the data of the zone.
local function same_data(name, path)
  local a = fs.hash(zonefile(name))
  if a == nil then return false end
  return fs.hash(path) == a
end

-- same_zone returns whether two zone names are one zone: the same name, or
-- the same data.
local function same_zone(a, b)
  if a == b then return true end
  if UTC[a] and UTC[b] then return true end
  if not valid_zone(b) then return false end
  return fs.stat(zonefile(b)) ~= nil and same_data(a, zonefile(b))
end

-- zone_data returns why the data of the zone are missing, nil when present.
local function zone_data(name)
  local st = fs.stat(zonefile(name))
  if st ~= nil and st.type == "file" then return nil end
  if fs.stat(ZONEINFO) == nil then
    return string.format("no %s: the time zone data (the tzdata package) are not installed", ZONEINFO)
  end
  return string.format("unknown time zone %s: no %s", name, zonefile(name))
end

-- localtime returns the state of /etc/localtime against the zone: ok, and
-- the message.
local function localtime(name)
  local st = fs.lstat(LOCALTIME)
  if st == nil then
    if UTC[name] then return true, "no " .. LOCALTIME .. ": the system time is UTC" end
    return false, "no " .. LOCALTIME .. ": the system time is UTC"
  end
  if st.type == "link" then
    local target = fs.readlink(LOCALTIME) or ""
    local cur = target:match("zoneinfo/(.+)$")
    if cur == name then
      -- a dangling link is UTC
      if zone_data(name) ~= nil then return false, string.format("%s links to %s, missing", LOCALTIME, target) end
      return true, string.format("%s links to %s", LOCALTIME, target)
    end
    if cur ~= nil and UTC[cur] and UTC[name] then
      return true, string.format("%s links to %s, a name of %s", LOCALTIME, target, name)
    end
    if zone_data(name) == nil and same_data(name, LOCALTIME) then
      return true, string.format("%s links to %s, the data of %s", LOCALTIME, target, name)
    end
    return false, string.format("%s links to %s", LOCALTIME, target)
  end
  if st.type ~= "file" then return false, string.format("%s is a %s", LOCALTIME, st.type) end
  if zone_data(name) == nil and same_data(name, LOCALTIME) then
    return true, string.format("%s is a copy of %s", LOCALTIME, zonefile(name))
  end
  return false, string.format("%s is a copy of another zone", LOCALTIME)
end

-- etc_timezone returns the state of /etc/timezone against the zone: ok,
-- and the zone it names; ok without the file.
local function etc_timezone(name)
  local s = fs.read(TIMEZONE)
  if s == nil then return true end
  local cur = text.trim((text.lines(s)[1] or ""))
  return same_zone(name, cur), cur
end

-- The modes of the real-time clock.

local function adjtime_mode()
  local s = fs.read(ADJTIME)
  if s == nil then return "UTC" end
  local l = text.lines(s)
  if l[3] ~= nil and text.trim(l[3]) == "LOCAL" then return "local" end
  return "UTC"
end

local function confd_value(s)
  for _, line in ipairs(text.lines(s)) do
    local v = line:match("^%s*clock%s*=%s*(.-)%s*$")
    if v ~= nil then return (v:gsub("^[\"'](.*)[\"']$", "%1")) end
  end
end

-- confd_mode returns the mode of /etc/conf.d/hwclock, nil without the
-- file; UTC when it sets no clock, as the OpenRC script does.
local function confd_mode()
  local s = fs.read(CONFD_HWCLOCK)
  if s == nil then return nil end
  local v = confd_value(s)
  if v ~= nil and v:lower() == "local" then return "local" end
  return "UTC"
end

local function check_name(rule)
  local name = rule.name
  local ret = OK
  local ok, msg = localtime(name)
  if not ok then
    local why = zone_data(name)
    if why ~= nil then
      log.err("time zone %s: %s", name, why)
    else
      log.err("time zone: %s, target: %s", msg, name)
    end
    ret = NOK
  else
    log.info("time zone %s: %s, on target", name, msg)
  end
  local tok, cur = etc_timezone(name)
  if not tok then
    log.err("time zone %s in %s, target: %s", cur, TIMEZONE, name)
    ret = NOK
  elseif cur ~= nil then
    log.info("time zone %s in %s, on target", cur, TIMEZONE)
  end
  return ret
end

local function check_hwclock(rule)
  local want = HWCLOCK[rule.hwclock:lower()]
  local ret = OK
  local mode = adjtime_mode()
  if mode ~= want then
    log.err("real-time clock in %s time (%s), target: %s", mode, ADJTIME, want)
    ret = NOK
  else
    log.info("real-time clock in %s time (%s), on target", mode, ADJTIME)
  end
  local cm = confd_mode()
  if cm ~= nil then
    if cm ~= want then
      log.err("real-time clock in %s time (%s), target: %s", cm, CONFD_HWCLOCK, want)
      ret = NOK
    else
      log.info("real-time clock in %s time (%s), on target", cm, CONFD_HWCLOCK)
    end
  end
  return ret
end

function obj.check(rule)
  local ret = OK
  if rule.name ~= nil and check_name(rule) ~= OK then ret = NOK end
  if rule.hwclock ~= nil and check_hwclock(rule) ~= OK then ret = NOK end
  return ret
end

function obj.fixable(rule)
  if rule.name ~= nil and not localtime(rule.name) then
    local why = zone_data(rule.name)
    if why ~= nil then
      log.err("time zone %s: %s", rule.name, why)
      return NOK
    end
  end
  return OK
end

-- Fix.

local function write(path, content, label)
  local ok, err = backup.save(path)
  if not ok then
    log.err("%s: backup: %s", label, err)
    return false
  end
  ok, err = pcall(fs.write, path, content)
  if not ok then
    log.err("%s: %s", label, tostring(err))
    return false
  end
  return true
end

-- set_localtime makes /etc/localtime the data of the zone: a copy when it
-- is a copy, a link otherwise.
local function set_localtime(name)
  local st = fs.lstat(LOCALTIME)
  if st ~= nil and st.type == "file" then
    local data, err = fs.read(zonefile(name))
    if data == nil then
      log.err("time zone %s: %s", name, tostring(err))
      return false
    end
    if not write(LOCALTIME, data, "time zone " .. name) then return false end
    log.info("copy %s to %s", zonefile(name), LOCALTIME)
    return true
  end
  if st ~= nil then
    local ok, err = pcall(fs.remove, LOCALTIME)
    if not ok then
      log.err("time zone %s: %s", name, tostring(err))
      return false
    end
  end
  local ok, err = pcall(fs.symlink, zonefile(name), LOCALTIME)
  if not ok then
    log.err("time zone %s: %s", name, tostring(err))
    return false
  end
  log.info("link %s to %s", LOCALTIME, zonefile(name))
  return true
end

local function fix_name(rule)
  local name = rule.name
  if not localtime(name) then
    local why = zone_data(name)
    if why ~= nil then
      log.err("time zone %s: %s", name, why)
      return NOK
    end
    if systemd() then
      local r = cmd.change({ "timedatectl", "set-timezone", name })
      if r.rc ~= 0 then
        log.err("timedatectl set-timezone %s: %s", name, text.trim(r.stderr .. r.stdout))
        return NOK
      end
      log.info("set the time zone %s", name)
    elseif not set_localtime(name) then
      return NOK
    end
  end
  local tok, cur = etc_timezone(name)
  if not tok then
    if not write(TIMEZONE, name .. "\n", "time zone " .. name) then return NOK end
    log.info("set the time zone %s in %s, was %s", name, TIMEZONE, cur)
  end
  local ok, msg = localtime(name)
  if not ok then
    log.err("time zone: %s after the fix, target: %s", msg, name)
    return NOK
  end
  return OK
end

local function set_adjtime(want)
  local s = fs.read(ADJTIME)
  if s == nil then
    if want == "UTC" then return true end
    s = ""
  end
  local l = text.lines(s)
  if l[1] == nil then l[1] = "0.0 0 0.0" end
  if l[2] == nil then l[2] = "0" end
  l[3] = want == "UTC" and "UTC" or "LOCAL"
  if not write(ADJTIME, text.join(l), "hwclock") then return false end
  log.info("set the real-time clock mode %s in %s", l[3], ADJTIME)
  return true
end

local function set_confd(want)
  local s = fs.read(CONFD_HWCLOCK)
  local out, done = {}, false
  for _, line in ipairs(text.lines(s)) do
    if not done and line:match("^%s*clock%s*=") then
      line = string.format("clock=\"%s\"", want)
      done = true
    end
    out[#out + 1] = line
  end
  if not done then out[#out + 1] = string.format("clock=\"%s\"", want) end
  if not write(CONFD_HWCLOCK, text.join(out), "hwclock") then return false end
  log.info("set the real-time clock mode %s in %s", want, CONFD_HWCLOCK)
  return true
end

local function fix_hwclock(rule)
  local want = HWCLOCK[rule.hwclock:lower()]
  if adjtime_mode() ~= want then
    if systemd() then
      local v = want == "local" and "1" or "0"
      local r = cmd.change({ "timedatectl", "set-local-rtc", v })
      if r.rc ~= 0 then
        log.err("timedatectl set-local-rtc %s: %s", v, text.trim(r.stderr .. r.stdout))
        return NOK
      end
      log.info("set the real-time clock in %s time", want)
    else
      if not set_adjtime(want) then return NOK end
      log.info("the real-time clock is read in %s time from the next boot", want)
    end
  end
  local cm = confd_mode()
  if cm ~= nil and cm ~= want and not set_confd(want) then return NOK end
  if adjtime_mode() ~= want then
    log.err("real-time clock in %s time after the fix, target: %s", adjtime_mode(), want)
    return NOK
  end
  return OK
end

function obj.fix(rule)
  local ret = OK
  if rule.name ~= nil and fix_name(rule) ~= OK then ret = NOK end
  if rule.hwclock ~= nil and fix_hwclock(rule) ~= OK then ret = NOK end
  return ret
end

-- Tests.

local PARIS, NY, UTCDATA = "TZif2 paris", "TZif2 new york", "TZif2 utc"
local SYSTEMD = { ["/run/systemd/system"] = { type = "dir" } }

local function zones(extra)
  local t = {
    [ZONEINFO .. "/Europe/Paris"] = PARIS,
    [ZONEINFO .. "/America/New_York"] = NY,
    [ZONEINFO .. "/US/Eastern"] = NY,
    [ZONEINFO .. "/UTC"] = UTCDATA,
    [ZONEINFO .. "/Etc/UTC"] = UTCDATA,
    ["/etc"] = { type = "dir" },
  }
  for k, v in pairs(extra or {}) do t[k] = v end
  return t
end

local function link(name) return { type = "link", target = ZONEINFO .. "/" .. name } end

obj.tests = {
  -- check
  {
    name = "a link to the zone, on target",
    files = zones({ [LOCALTIME] = link("Europe/Paris") }),
    rule = { name = "Europe/Paris" }, want = OK, want_out = "links to /usr/share/zoneinfo/Europe/Paris, on target",
  },
  {
    name = "a relative link to the zone, on target",
    files = zones({ [LOCALTIME] = { type = "link", target = "../usr/share/zoneinfo/Europe/Paris" } }),
    rule = { name = "Europe/Paris" }, want = OK,
  },
  {
    name = "a link to another zone",
    files = zones({ [LOCALTIME] = link("America/New_York") }),
    rule = { name = "Europe/Paris" }, want = NOK,
    want_out = "links to /usr/share/zoneinfo/America/New_York, target: Europe/Paris",
  },
  {
    name = "a link to another name of the zone data, on target",
    files = zones({ [LOCALTIME] = link("US/Eastern") }),
    rule = { name = "America/New_York" }, want = OK, want_out = "the data of America/New_York",
  },
  {
    name = "Etc/UTC is UTC",
    files = zones({ [LOCALTIME] = link("Etc/UTC") }),
    rule = { name = "UTC" }, want = OK,
  },
  {
    name = "a copy of the zone, on target",
    files = zones({ [LOCALTIME] = PARIS }),
    rule = { name = "Europe/Paris" }, want = OK, want_out = "is a copy of /usr/share/zoneinfo/Europe/Paris",
  },
  {
    name = "a copy of another zone",
    files = zones({ [LOCALTIME] = NY }),
    rule = { name = "Europe/Paris" }, want = NOK, want_out = "a copy of another zone",
  },
  {
    name = "no /etc/localtime is UTC",
    files = zones(),
    rule = { name = "UTC" }, want = OK, want_out = "the system time is UTC",
  },
  {
    name = "no /etc/localtime nor time zone data is UTC",
    rule = { name = "Etc/UTC" }, want = OK,
  },
  {
    name = "no /etc/localtime, another zone",
    files = zones(),
    rule = { name = "Europe/Paris" }, want = NOK, want_out = "no /etc/localtime",
  },
  {
    name = "a link to the zone, without the time zone data",
    files = { [LOCALTIME] = link("Europe/Paris") },
    rule = { name = "Europe/Paris" }, want = NOK, want_out = "the tzdata package",
  },
  {
    name = "no time zone data, another zone",
    rule = { name = "Europe/Paris" }, want = NOK, want_out = "the tzdata package",
  },
  {
    name = "an unknown zone",
    files = zones({ [LOCALTIME] = link("Etc/UTC") }),
    rule = { name = "Europe/Nowhere" }, want = NOK, want_out = "unknown time zone Europe/Nowhere",
  },
  {
    name = "/etc/timezone on target",
    files = zones({ [LOCALTIME] = link("Europe/Paris"), [TIMEZONE] = "Europe/Paris\n" }),
    rule = { name = "Europe/Paris" }, want = OK, want_out = "in /etc/timezone, on target",
  },
  {
    name = "/etc/timezone off target",
    files = zones({ [LOCALTIME] = link("Europe/Paris"), [TIMEZONE] = "Etc/UTC\n" }),
    rule = { name = "Europe/Paris" }, want = NOK, want_out = "time zone Etc/UTC in /etc/timezone, target: Europe/Paris",
  },
  {
    name = "/etc/timezone naming another name of the zone",
    files = zones({ [LOCALTIME] = link("Etc/UTC"), [TIMEZONE] = "Etc/UTC\n" }),
    rule = { name = "UTC" }, want = OK,
  },
  {
    name = "hwclock UTC without /etc/adjtime",
    rule = { hwclock = "UTC" }, want = OK,
  },
  {
    name = "hwclock local without /etc/adjtime",
    rule = { hwclock = "local" }, want = NOK, want_out = "real-time clock in UTC time (/etc/adjtime), target: local",
  },
  {
    name = "hwclock LOCAL in /etc/adjtime",
    files = { [ADJTIME] = "0.0 0 0.0\n0\nLOCAL\n" },
    rule = { hwclock = "Local" }, want = OK,
  },
  {
    name = "hwclock off target in /etc/conf.d/hwclock",
    files = { [CONFD_HWCLOCK] = "# Set CLOCK\nclock=\"local\"\n" },
    rule = { hwclock = "utc" }, want = NOK, want_out = "real-time clock in local time (/etc/conf.d/hwclock), target: UTC",
  },
  {
    name = "both arguments",
    files = zones({ [LOCALTIME] = link("Europe/Paris"), [ADJTIME] = "0.0 0 0.0\n0\nUTC\n" }),
    rule = { name = "Europe/Paris", hwclock = "UTC" }, want = OK,
  },
  -- invalid rules
  {
    name = "an unknown argument",
    rule = { name = "UTC", zone = "UTC" }, want = NOK, want_out = "unknown argument zone",
  },
  {
    name = "no argument",
    rule = {}, want = NOK, want_out = "name or hwclock is mandatory",
  },
  {
    name = "a path as zone name",
    rule = { name = "../../etc/passwd" }, want = NOK, want_out = "invalid time zone name",
  },
  {
    name = "an absolute zone name",
    rule = { name = "/usr/share/zoneinfo/UTC" }, want = NOK, want_out = "invalid time zone name",
  },
  {
    name = "an invalid hwclock",
    rule = { hwclock = "gmt" }, want = NOK, want_out = "hwclock must be UTC or local",
  },
  {
    name = "conflicting rules",
    files = zones({ [LOCALTIME] = link("Europe/Paris") }),
    rules = { { name = "Europe/Paris" }, { name = "UTC" } }, want = NOK,
    want_out = "conflicting rules: name Europe/Paris and UTC",
  },
  {
    name = "conflicting hwclock rules",
    rules = { { hwclock = "UTC" }, { hwclock = "local" } }, want = NOK, want_out = "conflicting rules: hwclock",
  },
  {
    name = "rules agreeing",
    files = zones({ [LOCALTIME] = link("Europe/Paris") }),
    rules = { { name = "Europe/Paris" }, { name = "Europe/Paris", hwclock = "utc" }, { hwclock = "UTC" } }, want = OK,
  },
  -- fixable
  {
    name = "fixable without time zone data",
    action = "fixable",
    rule = { name = "Europe/Paris" }, want = NOK, want_out = "the tzdata package",
  },
  {
    name = "fixable",
    action = "fixable",
    files = zones({ [LOCALTIME] = link("Etc/UTC") }),
    rule = { name = "Europe/Paris" }, want = OK,
  },
  -- fix without systemd
  {
    name = "fix: replaces the link",
    action = "fix",
    files = zones({ [LOCALTIME] = link("Etc/UTC") }),
    rule = { name = "Europe/Paris" }, want = OK,
    want_files = { [LOCALTIME] = { type = "link", target = ZONEINFO .. "/Europe/Paris" } },
    want_not_ran = "timedatectl",
  },
  {
    name = "fix: creates the link",
    action = "fix",
    files = zones(),
    rule = { name = "Europe/Paris" }, want = OK,
    want_files = { [LOCALTIME] = { type = "link", target = ZONEINFO .. "/Europe/Paris" } },
  },
  {
    name = "fix: a copy stays a copy",
    action = "fix",
    files = zones({ [LOCALTIME] = UTCDATA }),
    rule = { name = "Europe/Paris" }, want = OK,
    want_files = { [LOCALTIME] = { type = "file", content = PARIS } },
  },
  {
    name = "fix: /etc/timezone too",
    action = "fix",
    files = zones({ [LOCALTIME] = link("Etc/UTC"), [TIMEZONE] = "Etc/UTC\n" }),
    rule = { name = "Europe/Paris" }, want = OK,
    want_files = { [TIMEZONE] = "Europe/Paris\n", [LOCALTIME] = { type = "link", target = ZONEINFO .. "/Europe/Paris" } },
  },
  {
    name = "fix: /etc/timezone only",
    action = "fix",
    files = zones({ [LOCALTIME] = link("Europe/Paris"), [TIMEZONE] = "Etc/UTC\n" }),
    rule = { name = "Europe/Paris" }, want = OK,
    want_files = { [TIMEZONE] = "Europe/Paris\n", [LOCALTIME] = { type = "link", target = ZONEINFO .. "/Europe/Paris" } },
  },
  {
    name = "fix: backs /etc/timezone up in a session",
    action = "fix",
    env = { OSVC_SESSION_UUID = "s1", OSVC_PATH_VAR = "/var/lib/opensvc" },
    files = zones({ [LOCALTIME] = link("Europe/Paris"), [TIMEZONE] = "Etc/UTC\n" }),
    rule = { name = "Europe/Paris" }, want = OK,
    want_files = { ["/var/lib/opensvc/compliance_backup/s1/etc/timezone"] = "Etc/UTC\n" },
  },
  {
    name = "fix: no time zone data",
    action = "fix",
    files = { [LOCALTIME] = { type = "link", target = "/usr/share/zoneinfo/UTC" } },
    rule = { name = "Europe/Paris" }, want = NOK, want_out = "the tzdata package",
    want_files = { [LOCALTIME] = { type = "link", target = "/usr/share/zoneinfo/UTC" } },
  },
  {
    name = "fix: an unknown zone",
    action = "fix",
    files = zones({ [LOCALTIME] = link("Etc/UTC") }),
    rule = { name = "Mars/Olympus" }, want = NOK, want_out = "unknown time zone Mars/Olympus",
  },
  {
    name = "fix on target changes nothing",
    action = "fix",
    files = zones({ [LOCALTIME] = PARIS, [TIMEZONE] = "Europe/Paris\n" }),
    rule = { name = "Europe/Paris", hwclock = "UTC" }, want = OK,
    want_files = { [LOCALTIME] = { type = "file", content = PARIS }, [TIMEZONE] = "Europe/Paris\n", [ADJTIME] = false },
    want_not_ran = "timedatectl",
  },
  {
    name = "fix: hwclock local creates /etc/adjtime",
    action = "fix",
    files = { ["/etc"] = { type = "dir" } },
    rule = { hwclock = "local" }, want = OK,
    want_files = { [ADJTIME] = "0.0 0 0.0\n0\nLOCAL\n" },
  },
  {
    name = "fix: hwclock UTC in /etc/adjtime",
    action = "fix",
    files = { [ADJTIME] = "0.012 1700000000 0.0\n1700000000\nLOCAL\n" },
    rule = { hwclock = "UTC" }, want = OK,
    want_files = { [ADJTIME] = "0.012 1700000000 0.0\n1700000000\nUTC\n" },
  },
  {
    name = "fix: hwclock in /etc/conf.d/hwclock",
    action = "fix",
    files = { [CONFD_HWCLOCK] = "# Set CLOCK\nclock=\"UTC\"\nclock_hctosys=\"YES\"\n" },
    rule = { hwclock = "local" }, want = OK,
    want_files = {
      [CONFD_HWCLOCK] = "# Set CLOCK\nclock=\"local\"\nclock_hctosys=\"YES\"\n",
      [ADJTIME] = "0.0 0 0.0\n0\nLOCAL\n",
    },
  },
  -- fix with systemd
  {
    name = "fix with systemd: timedatectl set-timezone",
    action = "fix",
    files = zones({ [LOCALTIME] = link("Etc/UTC"), ["/run/systemd/system"] = { type = "dir" } }),
    exec = { ["timedatectl set-timezone Europe/Paris"] = { files = { [LOCALTIME] = link("Europe/Paris") } } },
    rule = { name = "Europe/Paris" }, want = OK,
    want_ran = { "timedatectl set-timezone Europe/Paris" },
    want_files = { [LOCALTIME] = { type = "link", target = ZONEINFO .. "/Europe/Paris" } },
  },
  {
    name = "fix with systemd: /etc/timezone left behind is written",
    action = "fix",
    files = zones({ [LOCALTIME] = link("Etc/UTC"), [TIMEZONE] = "Etc/UTC\n", ["/run/systemd/system"] = { type = "dir" } }),
    exec = { ["timedatectl set-timezone Europe/Paris"] = { files = { [LOCALTIME] = link("Europe/Paris") } } },
    rule = { name = "Europe/Paris" }, want = OK,
    want_files = { [TIMEZONE] = "Europe/Paris\n" },
  },
  {
    name = "fix with systemd: timedatectl fails",
    action = "fix",
    files = zones({ [LOCALTIME] = link("Etc/UTC"), ["/run/systemd/system"] = { type = "dir" } }),
    exec = { ["timedatectl set-timezone Europe/Paris"] = { rc = 1, stderr = "Failed to set time zone: Access denied\n" } },
    rule = { name = "Europe/Paris" }, want = NOK, want_out = "Access denied",
  },
  {
    name = "fix with systemd: the zone not set after timedatectl",
    action = "fix",
    files = zones({ [LOCALTIME] = link("Etc/UTC"), ["/run/systemd/system"] = { type = "dir" } }),
    exec = { ["timedatectl set-timezone Europe/Paris"] = {} },
    rule = { name = "Europe/Paris" }, want = NOK, want_out = "after the fix",
  },
  {
    name = "fix with systemd: set-local-rtc",
    action = "fix",
    files = SYSTEMD,
    exec = { ["timedatectl set-local-rtc 1"] = { files = { [ADJTIME] = "0.0 0 0.0\n0\nLOCAL\n" } } },
    rule = { hwclock = "local" }, want = OK,
    want_ran = { "timedatectl set-local-rtc 1" },
  },
  {
    name = "fix with systemd: set-local-rtc 0",
    action = "fix",
    files = { ["/run/systemd/system"] = { type = "dir" }, [ADJTIME] = "0.0 0 0.0\n0\nLOCAL\n" },
    exec = { ["timedatectl set-local-rtc 0"] = { files = { [ADJTIME] = "0.0 0 0.0\n0\nUTC\n" } } },
    rule = { hwclock = "UTC" }, want = OK,
    want_ran = { "timedatectl set-local-rtc 0" },
  },
  {
    name = "fix with systemd: set-local-rtc fails",
    action = "fix",
    files = SYSTEMD,
    exec = { ["timedatectl set-local-rtc 1"] = { rc = 1, stderr = "Failed to set local RTC: Access denied\n" } },
    rule = { hwclock = "local" }, want = NOK, want_out = "timedatectl set-local-rtc 1: Failed",
  },
  {
    name = "timedatectl installed but systemd not running: the files",
    action = "fix",
    files = zones({ [LOCALTIME] = link("Etc/UTC") }),
    paths = { timedatectl = "/usr/bin/timedatectl" },
    rule = { name = "Europe/Paris", hwclock = "local" }, want = OK,
    want_files = { [LOCALTIME] = { type = "link", target = ZONEINFO .. "/Europe/Paris" }, [ADJTIME] = "0.0 0 0.0\n0\nLOCAL\n" },
    want_not_ran = "timedatectl",
  },
  {
    name = "a check runs no command",
    files = zones({ [LOCALTIME] = link("Etc/UTC"), ["/run/systemd/system"] = { type = "dir" } }),
    paths = { timedatectl = "/usr/bin/timedatectl" },
    rule = { name = "Europe/Paris", hwclock = "local" }, want = NOK,
    want_not_ran = "timedatectl",
  },
}

return obj
