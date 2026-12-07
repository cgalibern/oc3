-- service: a systemd unit of the system instance kept in a state: active or
-- not, enabled or not, masked or not.
local text = require("text")
local args = require("args")

-- The suffixes of the unit types; a name without one is a service.
local SUFFIXES = {
  service = true, socket = true, target = true, timer = true, mount = true, automount = true,
  swap = true, path = true, slice = true, scope = true, device = true,
}

-- The unit file states of systemctl, as is-enabled prints them, and what a
-- rule makes of them.
local ENABLED = { enabled = true, alias = true }
local DISABLED = { disabled = true, linked = true, ["linked-runtime"] = true }
-- The unit has no install section systemctl could change: enabled through
-- its dependencies, or not by systemctl.
local STATIC = { static = true, indirect = true, generated = true, transient = true, [""] = true }
local MASKED = { masked = true, ["masked-runtime"] = true }

local ACTIVE = { active = true, reloading = true }
local INACTIVE = { inactive = true, failed = true }

local KNOWN = { name = true, state = true, enabled = true, masked = true, daemon_reload = true, scope = true }

local UNSUPPORTED = {
  no_block = "a fix waits for the jobs to end, to report their result",
  force = "a fix does not replace the links of other units",
  daemon_reexec = "a re-execution of systemd is an action, not a state",
}

local SHOW = { "systemctl", "show", "-p", "LoadState,ActiveState,UnitFileState,NeedDaemonReload" }

local obj = {
  class = "service",
  prefix = "OSVC_COMP_SERVICE_",
  description = [[
* Verify a systemd unit of the system instance is in its target state
* state: started (active) or stopped (inactive or failed); restarted and reloaded are actions, not states, and are refused
* enabled: whether the unit starts at boot; a static, indirect, generated or transient unit counts as enabled, and can't be disabled: mask it
* masked: whether the unit is masked; a masked unit counts as disabled, and is unmasked by masked false only
* daemon_reload: reload the configuration of systemd when the unit file changed on disk or the unit is not found, before the other changes
* The fix unmasks, stops, enables or disables, starts, then masks, in this order
* A unit that does not exist is NOK: the fix can't create it
* A host without systemd is NOK
* The system instance only: the scopes user and global are refused
]],
  example = { name = "chronyd", state = "started", enabled = true },
  form = {
    desc = "A rule setting the state of a systemd unit. A name without a unit type suffix is a service.",
    inputs = {
      { id = "name", label = "Name", type = "string", mandatory = true,
        help = "The unit, as sshd or sshd.service, getty@tty1.service, fstrim.timer." },
      { id = "state", label = "State", type = "string", candidates = { "started", "stopped" },
        help = "started: the unit is active. stopped: the unit is inactive or failed. Empty: not verified." },
      { id = "enabled", label = "Enabled", type = "boolean",
        help = "Whether the unit starts at boot. Empty: not verified." },
      { id = "masked", label = "Masked", type = "boolean",
        help = "Whether the unit is masked, so that nothing can start it. Empty: not verified." },
      { id = "daemon_reload", label = "Daemon reload", type = "boolean", default = false,
        help = "Reload the systemd configuration before the other changes when the unit file changed on disk or the unit is not found yet." },
      { id = "scope", label = "Scope", type = "string", default = "system", candidates = { "system" },
        help = "The systemd instance: system only." },
    },
  },
}

-- unit returns the unit of the rule, .service implied.
local function unit(rule)
  local suffix = rule.name:match("%.([%a]+)$")
  if suffix and SUFFIXES[suffix] then return rule.name end
  return rule.name .. ".service"
end

function obj.validate(rule)
  if type(rule) ~= "table" then return "a rule is a dict" end
  local err = args.check_keys(rule, KNOWN, UNSUPPORTED)
  if err then return err end
  if rule.name == nil then return "name is mandatory" end
  if not args.is_word(rule.name, "%w:_.@\\-") then return "invalid unit name " .. tostring(rule.name) end
  if rule.name:find("@$") or rule.name:find("@%.") then
    return "the template unit " .. rule.name .. " needs an instance, as getty@tty1.service"
  end
  if rule.state == "restarted" or rule.state == "reloaded" then
    return "state " .. rule.state .. " is an action, not a state: a rule keeps a unit started or stopped"
  end
  if rule.state ~= nil and rule.state ~= "started" and rule.state ~= "stopped" then
    return "state must be started or stopped"
  end
  err = args.check_bools(rule, { "enabled", "masked", "daemon_reload" })
  if err then return err end
  if rule.scope == "user" or rule.scope == "global" then
    return "scope " .. rule.scope .. " is not supported: the rules set the system instance of systemd"
  end
  if rule.scope ~= nil and rule.scope ~= "system" then return "scope must be system" end
  if rule.state == nil and rule.enabled == nil and rule.masked == nil and not args.bool(rule.daemon_reload) then
    return "state, enabled, masked or daemon_reload is mandatory"
  end
  if args.bool(rule.masked) then
    if args.bool(rule.enabled) then return "a masked unit can't be enabled" end
    if rule.state == "started" then return "a masked unit can't be started" end
  end
end

local function output(r) return text.trim(r.stderr .. r.stdout) end

-- systemd returns nil when the host runs systemd, why not otherwise.
local function systemd()
  if cmd.which("systemctl") == nil then return "systemctl is not installed: not a systemd host" end
  if not fs.exists("/run/systemd/system") then return "systemd is not the init system of the host" end
end

-- read returns the properties of the unit: LoadState, ActiveState,
-- UnitFileState, NeedDaemonReload, or nil and why.
local function read(u)
  local argv = {}
  for _, v in ipairs(SHOW) do argv[#argv + 1] = v end
  argv[#argv + 1] = u
  local r = cmd.read(argv)
  if r.rc ~= 0 then return nil, "systemctl show: " .. output(r) end
  local st = {}
  for _, line in ipairs(text.lines(r.stdout)) do
    local k, v = line:match("^(%w+)=(.*)$")
    if k then st[k] = text.trim(v) end
  end
  if st.LoadState == nil then return nil, "unexpected systemctl show output: " .. text.trim(r.stdout) end
  st.ActiveState = st.ActiveState or ""
  st.UnitFileState = st.UnitFileState or ""
  return st
end

local function is_masked(st)
  return st.LoadState == "masked" or MASKED[st.UnitFileState] == true
end

-- needs_reload returns why the configuration of systemd is to be reloaded
-- for the unit, nil when it is not.
local function needs_reload(rule, st)
  if not args.bool(rule.daemon_reload) then return nil end
  if st.LoadState == "not-found" then return "is not found, the systemd configuration not reloaded" end
  if st.NeedDaemonReload == "yes" then return "has a unit file changed on disk, the systemd configuration not reloaded" end
end

-- assess returns the deviations of the unit from the rule, in the order of
-- a fix: { msg, step, argv } for a deviation a step of the fix corrects,
-- { msg, why } for one it can't.
local function assess(rule, u, st)
  local l = {}
  local function add(d) l[#l + 1] = d end
  local reload = needs_reload(rule, st)
  if reload then
    add({ msg = reload, step = "reload", argv = { "systemctl", "daemon-reload" } })
  end
  if st.LoadState == "not-found" then
    add({ msg = "does not exist", why = "the fix can't create a unit" })
    return l
  end
  if not is_masked(st) and st.LoadState ~= "loaded" then
    add({ msg = "can't be loaded (" .. st.LoadState .. ")", why = "the unit file is to be corrected" })
    return l
  end
  local masked = is_masked(st)
  local want_masked = args.bool(rule.masked)
  local enabled = args.bool(rule.enabled)
  if masked and want_masked == false then
    local argv = { "systemctl", "unmask", u }
    if st.UnitFileState == "masked-runtime" then argv = { "systemctl", "unmask", "--runtime", u } end
    add({ msg = "is masked, target: unmasked", step = "unmask", argv = argv })
    -- the other states are known once unmasked
    return l
  end
  if masked and want_masked == nil and (enabled or rule.state == "started") then
    add({ msg = "is masked", why = "masked false unmasks it" })
  end
  if rule.state == "stopped" and not INACTIVE[st.ActiveState] then
    add({ msg = "is " .. st.ActiveState .. ", target: stopped", step = "stop", argv = { "systemctl", "stop", u } })
  end
  if enabled ~= nil and not masked then
    local f = st.UnitFileState
    if enabled then
      if DISABLED[f] or f == "enabled-runtime" then
        add({ msg = "is " .. f .. ", target: enabled", step = "enable", argv = { "systemctl", "enable", u } })
      elseif f == "bad" then
        add({ msg = "has a bad unit file", why = "the unit file is to be corrected" })
      end
    else
      if ENABLED[f] then
        add({ msg = "is " .. f .. ", target: disabled", step = "disable", argv = { "systemctl", "disable", u } })
      elseif f == "enabled-runtime" then
        add({ msg = "is " .. f .. ", target: disabled", step = "disable", argv = { "systemctl", "disable", "--runtime", u } })
      elseif STATIC[f] then
        add({ msg = "is " .. (f == "" and "static" or f) .. ", target: disabled",
          why = "systemctl can't disable a unit without install section: mask it" })
      elseif f == "bad" then
        add({ msg = "has a bad unit file", why = "the unit file is to be corrected" })
      end
    end
  end
  if rule.state == "started" and not masked and not ACTIVE[st.ActiveState] then
    add({ msg = "is " .. st.ActiveState .. ", target: started", step = "start", argv = { "systemctl", "start", u } })
  end
  if want_masked and not masked then
    add({ msg = "is not masked, target: masked", step = "mask", argv = { "systemctl", "mask", u } })
  end
  return l
end

-- summary returns the state of the unit, for the log of a unit on target.
local function summary(st)
  local f = st.UnitFileState
  if f == "" then f = "static" end
  return st.ActiveState .. ", " .. f
end

-- probe returns the unit and its properties, or nil once the error logged.
local function probe(rule)
  local u = unit(rule)
  local err = systemd()
  if err then
    log.err("unit %s: %s", u, err)
    return nil
  end
  local st
  st, err = read(u)
  if st == nil then
    log.err("unit %s: %s", u, err)
    return nil
  end
  return u, st
end

function obj.check(rule)
  local u, st = probe(rule)
  if u == nil then return NOK end
  local l = assess(rule, u, st)
  if #l == 0 then
    log.info("unit %s is %s, on target", u, summary(st))
    return OK
  end
  for _, d in ipairs(l) do log.err("unit %s %s", u, d.msg) end
  return NOK
end

function obj.fixable(rule)
  local u, st = probe(rule)
  if u == nil then return NOK end
  local ret = OK
  for _, d in ipairs(assess(rule, u, st)) do
    -- a unit not found may appear once the configuration reloaded
    if d.why and not (d.msg == "does not exist" and needs_reload(rule, st)) then
      log.err("unit %s %s: %s", u, d.msg, d.why)
      ret = NOK
    end
  end
  return ret
end

-- run runs a step of a fix: true when done.
local function run(u, d)
  local r = cmd.change(d.argv)
  if r.rc ~= 0 then
    log.err("unit %s %s: %s: %s", u, d.msg, table.concat(d.argv, " "), output(r))
    return false
  end
  log.info("unit %s %s: %s", u, d.msg, table.concat(d.argv, " "))
  return true
end

function obj.fix(rule)
  local u, st = probe(rule)
  if u == nil then return NOK end
  -- the reload and the unmask change what the other steps see: the
  -- properties are read again after them, each run once at most
  local done = {}
  while true do
    local first = assess(rule, u, st)[1]
    if first == nil or (first.step ~= "reload" and first.step ~= "unmask") or done[first.step] then break end
    done[first.step] = true
    if not run(u, first) then return NOK end
    local err
    st, err = read(u)
    if st == nil then
      log.err("unit %s: %s", u, err)
      return NOK
    end
  end
  local ret = OK
  for _, d in ipairs(assess(rule, u, st)) do
    if d.why then
      log.err("unit %s %s: %s", u, d.msg, d.why)
      ret = NOK
    elseif d.step == "reload" or d.step == "unmask" then
      log.err("unit %s %s, after %s", u, d.msg, table.concat(d.argv, " "))
      ret = NOK
    elseif not run(u, d) then
      -- a step failed: the next ones would act on a unit in an unknown state
      return NOK
    end
  end
  return ret
end

-- The tests.

local RUN = { ["/run/systemd/system"] = { type = "dir" } }

local function show(load, active, file, reload)
  return { stdout = string.format("LoadState=%s\nActiveState=%s\nUnitFileState=%s\nNeedDaemonReload=%s\n",
    load, active, file or "", reload or "no") }
end

local function key(u) return table.concat(SHOW, " ") .. " " .. u end

local function exec(t)
  local e = {}
  for k, v in pairs(t) do
    if k:find(" ") then e[k] = v else e[key(k)] = v end
  end
  return e
end

obj.tests = {
  {
    name = "started and enabled, on target",
    files = RUN,
    exec = exec({ ["cron.service"] = show("loaded", "active", "enabled") }),
    rule = { name = "cron", state = "started", enabled = true }, want = OK,
    want_out = "unit cron.service is active, enabled, on target",
  },
  {
    name = "stopped and disabled, on target",
    files = RUN,
    exec = exec({ ["cups.service"] = show("loaded", "inactive", "disabled") }),
    rule = { name = "cups.service", state = "stopped", enabled = "no" }, want = OK,
  },
  {
    name = "a failed unit is stopped",
    files = RUN,
    exec = exec({ ["foo.service"] = show("loaded", "failed", "disabled") }),
    rule = { name = "foo", state = "stopped" }, want = OK,
  },
  {
    name = "inactive, target started",
    files = RUN,
    exec = exec({ ["cron.service"] = show("loaded", "inactive", "enabled") }),
    rule = { name = "cron", state = "started" }, want = NOK,
    want_out = "unit cron.service is inactive, target: started",
  },
  {
    name = "activating is not started",
    files = RUN,
    exec = exec({ ["cron.service"] = show("loaded", "activating", "enabled") }),
    rule = { name = "cron", state = "started" }, want = NOK,
    want_out = "is activating, target: started",
  },
  {
    name = "active, target stopped",
    files = RUN,
    exec = exec({ ["avahi-daemon.service"] = show("loaded", "active", "enabled") }),
    rule = { name = "avahi-daemon", state = "stopped" }, want = NOK,
    want_out = "is active, target: stopped",
  },
  {
    name = "disabled, target enabled",
    files = RUN,
    exec = exec({ ["fstrim.timer"] = show("loaded", "active", "disabled") }),
    rule = { name = "fstrim.timer", enabled = true }, want = NOK,
    want_out = "unit fstrim.timer is disabled, target: enabled",
  },
  {
    name = "enabled until the reboot only, target enabled",
    files = RUN,
    exec = exec({ ["foo.service"] = show("loaded", "active", "enabled-runtime") }),
    rule = { name = "foo", enabled = true }, want = NOK,
    want_out = "is enabled-runtime, target: enabled",
  },
  {
    name = "a static unit counts as enabled",
    files = RUN,
    exec = exec({ ["systemd-journald.service"] = show("loaded", "active", "static") }),
    rule = { name = "systemd-journald", state = "started", enabled = true }, want = OK,
  },
  {
    name = "a static unit can't be disabled",
    files = RUN,
    exec = exec({ ["systemd-journald.service"] = show("loaded", "active", "static") }),
    rule = { name = "systemd-journald", enabled = false }, want = NOK,
    want_out = "is static, target: disabled",
  },
  {
    name = "masked, on target",
    files = RUN,
    exec = exec({ ["rpcbind.service"] = show("masked", "inactive", "masked") }),
    rule = { name = "rpcbind", masked = true, state = "stopped", enabled = false }, want = OK,
    want_out = "unit rpcbind.service is inactive, masked, on target",
  },
  {
    name = "masked counts as disabled",
    files = RUN,
    exec = exec({ ["rpcbind.service"] = show("masked", "inactive", "masked") }),
    rule = { name = "rpcbind", enabled = false }, want = OK,
  },
  {
    name = "masked, target started, masked not set",
    files = RUN,
    exec = exec({ ["rpcbind.service"] = show("masked", "inactive", "masked") }),
    rule = { name = "rpcbind", state = "started" }, want = NOK,
    want_out = "unit rpcbind.service is masked",
  },
  {
    name = "masked, target unmasked",
    files = RUN,
    exec = exec({ ["rpcbind.service"] = show("masked", "inactive", "masked") }),
    rule = { name = "rpcbind", masked = false }, want = NOK,
    want_out = "is masked, target: unmasked",
  },
  {
    name = "not masked, target masked",
    files = RUN,
    exec = exec({ ["rpcbind.service"] = show("loaded", "inactive", "disabled") }),
    rule = { name = "rpcbind", masked = true }, want = NOK,
    want_out = "is not masked, target: masked",
  },
  {
    name = "a masked unit still running is not stopped",
    files = RUN,
    exec = exec({ ["rpcbind.service"] = show("masked", "active", "masked") }),
    rule = { name = "rpcbind", masked = true, state = "stopped" }, want = NOK,
    want_out = "is active, target: stopped",
  },
  {
    name = "a unit not found",
    files = RUN,
    exec = exec({ ["nope.service"] = show("not-found", "inactive", "") }),
    rule = { name = "nope", state = "started" }, want = NOK,
    want_out = "unit nope.service does not exist",
  },
  {
    name = "a unit not found is not fixable",
    action = "fixable",
    files = RUN,
    exec = exec({ ["nope.service"] = show("not-found", "inactive", "") }),
    rule = { name = "nope", state = "started" }, want = NOK,
    want_out = "the fix can't create a unit",
  },
  {
    name = "a unit not found, with daemon_reload, is fixable",
    action = "fixable",
    files = RUN,
    exec = exec({ ["new.service"] = show("not-found", "inactive", "") }),
    rule = { name = "new", state = "started", daemon_reload = true }, want = OK,
  },
  {
    name = "a unit file changed on disk, with daemon_reload",
    files = RUN,
    exec = exec({ ["app.service"] = show("loaded", "active", "enabled", "yes") }),
    rule = { name = "app", state = "started", daemon_reload = true }, want = NOK,
    want_out = "has a unit file changed on disk",
  },
  {
    name = "a unit file changed on disk, without daemon_reload",
    files = RUN,
    exec = exec({ ["app.service"] = show("loaded", "active", "enabled", "yes") }),
    rule = { name = "app", state = "started" }, want = OK,
  },
  {
    name = "a unit that can't be loaded",
    files = RUN,
    exec = exec({ ["app.service"] = show("bad-setting", "inactive", "disabled") }),
    rule = { name = "app", state = "started" }, want = NOK,
    want_out = "can't be loaded (bad-setting)",
  },
  {
    name = "an instance of a template, and a socket",
    files = RUN,
    exec = exec({
      ["getty@tty1.service"] = show("loaded", "active", "enabled"),
      ["cups.socket"] = show("loaded", "inactive", "disabled"),
    }),
    rules = { { name = "getty@tty1", state = "started" }, { name = "cups.socket", state = "stopped", enabled = false } },
    want = OK,
  },
  {
    name = "a name with a dot and no unit suffix is a service",
    files = RUN,
    exec = exec({ ["php8.2-fpm.service"] = show("loaded", "active", "enabled") }),
    rule = { name = "php8.2-fpm", state = "started" }, want = OK,
  },
  {
    name = "systemctl not installed",
    rule = { name = "cron", state = "started" }, want = NOK,
    want_out = "systemctl is not installed: not a systemd host",
  },
  {
    name = "systemd not the init system",
    paths = { systemctl = "/usr/bin/systemctl" },
    rule = { name = "cron", state = "started" }, want = NOK,
    want_out = "systemd is not the init system",
  },
  {
    name = "systemctl show fails",
    files = RUN,
    exec = { [key("cron.service")] = { rc = 1, stderr = "Failed to connect to bus: No such file or directory\n" } },
    rule = { name = "cron", state = "started" }, want = NOK,
    want_out = "Failed to connect to bus",
  },
  -- invalid rules
  { name = "no name", rule = { state = "started" }, want = NOK, want_out = "name is mandatory" },
  { name = "an option as a name", rule = { name = "--now", state = "started" }, want = NOK, want_out = "invalid unit name" },
  { name = "a name with a space", rule = { name = "a b", state = "started" }, want = NOK, want_out = "invalid unit name" },
  {
    name = "a template without instance",
    rule = { name = "getty@.service", state = "started" }, want = NOK, want_out = "needs an instance",
  },
  {
    name = "restarted is an action",
    rule = { name = "cron", state = "restarted" }, want = NOK, want_out = "state restarted is an action, not a state",
  },
  {
    name = "reloaded is an action",
    rule = { name = "cron", state = "reloaded" }, want = NOK, want_out = "state reloaded is an action, not a state",
  },
  { name = "an invalid state", rule = { name = "cron", state = "running" }, want = NOK, want_out = "state must be started or stopped" },
  { name = "an invalid boolean", rule = { name = "cron", enabled = "maybe" }, want = NOK, want_out = "enabled must be a boolean" },
  { name = "the user scope", rule = { name = "cron", state = "started", scope = "user" }, want = NOK, want_out = "scope user is not supported" },
  { name = "the global scope", rule = { name = "cron", enabled = true, scope = "global" }, want = NOK, want_out = "scope global is not supported" },
  {
    name = "the system scope",
    files = RUN,
    exec = exec({ ["cron.service"] = show("loaded", "active", "enabled") }),
    rule = { name = "cron", state = "started", scope = "system" }, want = OK,
  },
  { name = "nothing to verify", rule = { name = "cron" }, want = NOK, want_out = "state, enabled, masked or daemon_reload is mandatory" },
  { name = "masked and enabled", rule = { name = "cron", masked = true, enabled = true }, want = NOK, want_out = "a masked unit can't be enabled" },
  { name = "masked and started", rule = { name = "cron", masked = true, state = "started" }, want = NOK, want_out = "a masked unit can't be started" },
  { name = "an unsupported argument", rule = { name = "cron", state = "started", no_block = true }, want = NOK, want_out = "no_block is not supported" },
  { name = "an unknown argument", rule = { name = "cron", state = "started", unit = "x" }, want = NOK, want_out = "unknown argument unit" },
  {
    name = "an invalid rule and none runs",
    files = RUN,
    exec = exec({ ["cron.service"] = show("loaded", "active", "enabled") }),
    rules = { { name = "cron", state = "started" }, { name = "cron", state = "restarted" } }, want = NOK,
    want_not_ran = "systemctl",
  },
  -- fixes
  {
    name = "fix enables then starts",
    action = "fix",
    files = RUN,
    exec = exec({
      ["cron.service"] = show("loaded", "inactive", "disabled"),
      ["systemctl enable cron.service"] = {},
      ["systemctl start cron.service"] = {},
    }),
    rule = { name = "cron", state = "started", enabled = true }, want = OK,
    want_ran = { "systemctl enable cron.service", "systemctl start cron.service" },
  },
  {
    name = "fix stops then disables",
    action = "fix",
    files = RUN,
    exec = exec({
      ["avahi-daemon.service"] = show("loaded", "active", "enabled"),
      ["systemctl stop avahi-daemon.service"] = {},
      ["systemctl disable avahi-daemon.service"] = {},
    }),
    rule = { name = "avahi-daemon", state = "stopped", enabled = false }, want = OK,
    want_ran = { "systemctl stop avahi-daemon.service", "systemctl disable avahi-daemon.service" },
  },
  {
    name = "fix stops, disables, then masks",
    action = "fix",
    files = RUN,
    exec = exec({
      ["rpcbind.service"] = show("loaded", "active", "enabled"),
      ["systemctl stop rpcbind.service"] = {},
      ["systemctl disable rpcbind.service"] = {},
      ["systemctl mask rpcbind.service"] = {},
    }),
    rule = { name = "rpcbind", state = "stopped", enabled = false, masked = true }, want = OK,
    want_ran = { "systemctl stop rpcbind.service", "systemctl disable rpcbind.service", "systemctl mask rpcbind.service" },
  },
  {
    name = "fix masks a static unit, stopped first",
    action = "fix",
    files = RUN,
    exec = exec({
      ["debug-shell.service"] = show("loaded", "active", "static"),
      ["systemctl stop debug-shell.service"] = {},
      ["systemctl mask debug-shell.service"] = {},
    }),
    rule = { name = "debug-shell", state = "stopped", masked = true }, want = OK,
    want_ran = { "systemctl stop debug-shell.service", "systemctl mask debug-shell.service" },
  },
  {
    name = "fix unmasks, then enables and starts",
    action = "fix",
    files = RUN,
    exec = exec({
      ["rpcbind.service"] = { show("masked", "inactive", "masked"), show("loaded", "inactive", "disabled") },
      ["systemctl unmask rpcbind.service"] = {},
      ["systemctl enable rpcbind.service"] = {},
      ["systemctl start rpcbind.service"] = {},
    }),
    rule = { name = "rpcbind", masked = false, enabled = true, state = "started" }, want = OK,
    want_ran = { "systemctl unmask rpcbind.service", "systemctl enable rpcbind.service", "systemctl start rpcbind.service" },
  },
  {
    name = "fix unmasks a unit masked until the reboot",
    action = "fix",
    files = RUN,
    exec = exec({
      ["rpcbind.service"] = { show("masked", "inactive", "masked-runtime"), show("loaded", "inactive", "enabled") },
      ["systemctl unmask --runtime rpcbind.service"] = {},
    }),
    rule = { name = "rpcbind", masked = false, enabled = true }, want = OK,
    want_ran = { "systemctl unmask --runtime rpcbind.service" },
    want_not_ran = { "systemctl enable" },
  },
  {
    name = "fix unmasks, the unit still masked",
    action = "fix",
    files = RUN,
    exec = exec({
      ["rpcbind.service"] = show("masked", "inactive", "masked"),
      ["systemctl unmask rpcbind.service"] = {},
    }),
    rule = { name = "rpcbind", masked = false }, want = NOK,
    want_out = "is masked, target: unmasked, after systemctl unmask rpcbind.service",
  },
  {
    name = "fix does not unmask unless asked",
    action = "fix",
    files = RUN,
    exec = exec({ ["rpcbind.service"] = show("masked", "inactive", "masked") }),
    rule = { name = "rpcbind", state = "started", enabled = true }, want = NOK,
    want_out = "masked false unmasks it",
    want_not_ran = { "systemctl unmask", "systemctl start", "systemctl enable" },
  },
  {
    name = "fix enables a unit enabled until the reboot only",
    action = "fix",
    files = RUN,
    exec = exec({
      ["foo.service"] = show("loaded", "active", "enabled-runtime"),
      ["systemctl enable foo.service"] = {},
    }),
    rule = { name = "foo", enabled = true }, want = OK,
    want_ran = { "systemctl enable foo.service" },
  },
  {
    name = "fix disables a unit enabled until the reboot",
    action = "fix",
    files = RUN,
    exec = exec({
      ["foo.service"] = show("loaded", "inactive", "enabled-runtime"),
      ["systemctl disable --runtime foo.service"] = {},
    }),
    rule = { name = "foo", enabled = false }, want = OK,
    want_ran = { "systemctl disable --runtime foo.service" },
  },
  {
    name = "fix can't disable a static unit, but stops it",
    action = "fix",
    files = RUN,
    exec = exec({
      ["systemd-journald.service"] = show("loaded", "active", "static"),
      ["systemctl stop systemd-journald.service"] = {},
    }),
    rule = { name = "systemd-journald", enabled = false, state = "stopped" }, want = NOK,
    want_ran = { "systemctl stop systemd-journald.service" },
    want_not_ran = { "systemctl disable" },
    want_out = "can't disable a unit without install section: mask it",
  },
  {
    name = "fix reloads the configuration for a new unit, then enables and starts it",
    action = "fix",
    files = RUN,
    exec = exec({
      ["app.service"] = { show("not-found", "inactive", ""), show("loaded", "inactive", "disabled") },
      ["systemctl daemon-reload"] = {},
      ["systemctl enable app.service"] = {},
      ["systemctl start app.service"] = {},
    }),
    rule = { name = "app", state = "started", enabled = true, daemon_reload = true }, want = OK,
    want_ran = { "systemctl daemon-reload", "systemctl enable app.service", "systemctl start app.service" },
  },
  {
    name = "fix reloads the configuration for a unit file changed",
    action = "fix",
    files = RUN,
    exec = exec({
      ["app.service"] = { show("loaded", "active", "enabled", "yes"), show("loaded", "active", "enabled", "no") },
      ["systemctl daemon-reload"] = {},
    }),
    rule = { name = "app", state = "started", daemon_reload = "yes" }, want = OK,
    want_ran = { "systemctl daemon-reload" },
    want_not_ran = { "systemctl start" },
  },
  {
    name = "fix reloads the configuration, the unit still not found",
    action = "fix",
    files = RUN,
    exec = exec({
      ["app.service"] = show("not-found", "inactive", ""),
      ["systemctl daemon-reload"] = {},
    }),
    rule = { name = "app", state = "started", daemon_reload = true }, want = NOK,
    want_out = "the fix can't create a unit",
    want_not_ran = { "systemctl start" },
  },
  {
    name = "fix: no reload without daemon_reload",
    action = "fix",
    files = RUN,
    exec = exec({ ["app.service"] = show("not-found", "inactive", "") }),
    rule = { name = "app", state = "started" }, want = NOK,
    want_not_ran = { "systemctl daemon-reload", "systemctl start" },
  },
  {
    name = "fix: daemon-reload fails",
    action = "fix",
    files = RUN,
    exec = exec({
      ["app.service"] = show("loaded", "active", "enabled", "yes"),
      ["systemctl daemon-reload"] = { rc = 1, stderr = "Access denied\n" },
    }),
    rule = { name = "app", state = "started", daemon_reload = true }, want = NOK,
    want_out = "Access denied",
  },
  {
    name = "fix: the start fails",
    action = "fix",
    files = RUN,
    exec = exec({
      ["app.service"] = show("loaded", "inactive", "disabled"),
      ["systemctl enable app.service"] = {},
      ["systemctl start app.service"] = { rc = 1, stderr = "Job for app.service failed because the control process exited with error code.\n" },
    }),
    rule = { name = "app", state = "started", enabled = true }, want = NOK,
    want_out = "Job for app.service failed",
  },
  {
    name = "fix: a failed step stops the fix",
    action = "fix",
    files = RUN,
    exec = exec({
      ["rpcbind.service"] = show("loaded", "active", "enabled"),
      ["systemctl stop rpcbind.service"] = { rc = 1, stderr = "Failed to stop rpcbind.service: Access denied\n" },
    }),
    rule = { name = "rpcbind", state = "stopped", masked = true }, want = NOK,
    want_not_ran = { "systemctl mask" },
  },
  {
    name = "fix on target changes nothing",
    action = "fix",
    files = RUN,
    exec = exec({ ["cron.service"] = show("loaded", "active", "enabled") }),
    rule = { name = "cron", state = "started", enabled = true, masked = false, daemon_reload = true }, want = OK,
    want_not_ran = { "systemctl enable", "systemctl start", "systemctl unmask", "systemctl daemon-reload" },
  },
  {
    name = "fix: a unit not found",
    action = "fix",
    files = RUN,
    exec = exec({ ["nope.service"] = show("not-found", "inactive", "") }),
    rule = { name = "nope", enabled = false }, want = NOK,
    want_out = "unit nope.service does not exist",
  },
  {
    name = "fix without systemd",
    action = "fix",
    rule = { name = "cron", state = "started" }, want = NOK,
    want_out = "not a systemd host",
  },
}

return obj
