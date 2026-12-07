-- cron: a cron job, or a variable of the environment of the jobs, present
-- or absent in the crontab of a user (crontab -l and crontab -) or in a
-- cron file (/etc/cron.d). The entry is found again by the marker comment
-- "# compliance: <name>" on the line before it, and updated in place; the
-- other lines are kept as they are, comments included.
local text = require("text")
local args = require("args")
local account = require("account")
local backup = require("backup")

local CRON_D = "/etc/cron.d"
local MARKER = "# compliance: "

local SPECIAL = { reboot = true, hourly = true, daily = true, weekly = true, monthly = true, yearly = true, annually = true }
local TIME_FIELDS = { "minute", "hour", "day", "month", "weekday" }

local KNOWN = {
  name = true, job = true, minute = true, hour = true, day = true, month = true, weekday = true,
  special_time = true, user = true, cron_file = true, state = true, disabled = true, env = true,
  backup = true,
}

local UNSUPPORTED = {
  insertafter = "a new variable goes before the first job, a new job at the end",
  insertbefore = "a new variable goes before the first job, a new job at the end",
}

local obj = {
  class = "cron",
  prefix = "OSVC_COMP_CRON_",
  description = [[
* Verify a cron job, or a variable of the environment of the jobs (env), present or absent
* The entry is found again by the marker comment "# compliance: <name>" on the line before it, and updated in place: a rule a name
* The crontab of a user (user, root by default) through crontab -l and crontab -, or a cron file (cron_file: a name in /etc/cron.d, or an absolute path) with the user field
* The time of a job: minute, hour, day, month, weekday ("*" by default), or special_time (reboot, hourly, daily, weekly, monthly, yearly, annually: "@daily"), not both
* A job disabled (disabled) is the job line commented
* A job line identical to the one of the rule, a variable of the same name, found without marker is taken over: the marker is added before it
* absent removes the marker and the entry of the name; a cron file left empty is removed, a crontab left empty too (crontab -r)
* The other lines of the crontab or the cron file are kept, comments included; a cron file created gets the mode 0644, owned by root
* The cron daemon ignores the files of /etc/cron.d whose name holds a dot or other characters than letters, digits, "_" and "-": such a name is refused
* busybox crond reads no /etc/cron.d: a cron_file rule fails where the directory does not exist (the directory is not created)
* An absent rule with a job also removes the identical enabled job lines found without marker
* A rule can also be the string "action:user:schedule:command:file" of the former cron form: add (present) or del (absent), the user, the 5 time fields, the command (it may hold ":"), and the cron file (a name in /etc/cron.d, or an absolute path; empty for the crontab of the user). Its name is "cron-" and a hash of the user, the schedule and the command, the same for an add and a del of the same job
]],
  example = { name = "logrotate-app", job = "/usr/sbin/logrotate /etc/app/logrotate.conf", minute = "15", hour = "3", user = "root", state = "present" },
  form = {
    desc = "A cron job, or a variable of the environment of the jobs, in the crontab of a user or in a cron file. The entry is marked by a comment holding its name, to be found again and updated in place.",
    inputs = {
      { id = "name", label = "Name", type = "string", mandatory = true,
        help = "The name of the entry, in the marker comment '# compliance: <name>' before it. For a variable (env), the name of the variable." },
      { id = "job", label = "Job", type = "string",
        help = "The command of the job, or the value of the variable (env). Mandatory for state present." },
      { id = "minute", label = "Minute", type = "string", default = "*", help = "The minute field of the job: 0-59, */5, 0,30..." },
      { id = "hour", label = "Hour", type = "string", default = "*", help = "The hour field of the job: 0-23." },
      { id = "day", label = "Day of month", type = "string", default = "*", help = "The day of month field of the job: 1-31." },
      { id = "month", label = "Month", type = "string", default = "*", help = "The month field of the job: 1-12 or jan-dec." },
      { id = "weekday", label = "Day of week", type = "string", default = "*", help = "The day of week field of the job: 0-7 or sun-sat." },
      { id = "special_time", label = "Special time", type = "string",
        candidates = { "reboot", "hourly", "daily", "weekly", "monthly", "yearly", "annually" },
        help = "The time of the job as @<special_time>, instead of the time fields." },
      { id = "user", label = "User", type = "string", default = "root",
        help = "The user whose crontab holds the entry, or the user field of the line of a cron file." },
      { id = "cron_file", label = "Cron file", type = "string",
        help = "A file of /etc/cron.d (a name of letters, digits, '_' and '-'), or an absolute path, instead of the crontab of the user." },
      { id = "state", label = "State", type = "string", default = "present", candidates = { "present", "absent" },
        help = "Whether the entry must be present or absent." },
      { id = "disabled", label = "Disabled", type = "boolean", default = false,
        help = "The job line is commented." },
      { id = "env", label = "Variable", type = "boolean", default = false,
        help = "The entry is a variable of the environment of the jobs, NAME=value, the value in job." },
      { id = "backup", label = "Backup", type = "boolean", default = false,
        help = "Copy the crontab or the cron file to the backup directory of the session before changing it." },
    },
  },
}

-- The targets and names of the rules, to refuse an entry given twice, and
-- the string rules seen, the same string given twice being one rule.
local seen, seen_strings = {}, {}

local function str(v)
  if type(v) == "number" then
    if v % 1 == 0 then return string.format("%d", v) end
    return tostring(v)
  end
  return v
end

-- norm returns the rule with its numbers of job and time fields as
-- strings.
local function norm(rule)
  for _, k in ipairs({ "job", "minute", "hour", "day", "month", "weekday" }) do
    rule[k] = str(rule[k])
  end
  return rule
end

-- hash returns 16 hex digits of s: two 32 bit string hashes, exact in the
-- doubles of Lua.
local function hash(s)
  local a, b = 5381, 0
  for i = 1, #s do
    local c = s:byte(i)
    a = (a * 33 + c) % 4294967296
    b = (b * 65599 + c) % 4294967296
  end
  return string.format("%08x%08x", a, b)
end

-- from_string returns the rule of the string of the former cron form,
-- "action:user:schedule:command:file": the command is all the fields
-- between the schedule and the last one, as it may hold ":". It returns nil
-- and why for a malformed string.
local function from_string(s)
  local f = text.split(s, ":")
  if #f < 5 then return nil, "a string rule is action:user:schedule:command:file" end
  local action, user, sched, file = f[1], text.trim(f[2]), f[3], text.trim(f[#f])
  local command = text.trim(table.concat(f, ":", 4, #f - 1))
  if action ~= "add" and action ~= "del" then return nil, "the action of a string rule must be add or del" end
  local t = text.split(sched)
  if #t ~= 5 then return nil, "the schedule of a string rule must have 5 fields: " .. sched end
  if command == "" then return nil, "the command of a string rule is empty" end
  local rule = {
    name = "cron-" .. hash(user .. "\0" .. table.concat(t, " ") .. "\0" .. command),
    job = command, user = user, minute = t[1], hour = t[2], day = t[3], month = t[4], weekday = t[5],
    state = action == "add" and "present" or "absent",
  }
  if user == "" then rule.user = nil end
  if file ~= "" then rule.cron_file = file end
  return rule
end

-- parse returns the rule as a dict, the string of the former cron form
-- converted.
local function parse(rule)
  if type(rule) == "string" then return from_string(rule) end
  return rule
end

local function valid_user(u)
  return type(u) == "string" and account.valid_name(u) == nil and not u:find("[%s#]")
end

-- cron_path returns the path of the cron file of the rule, nil for a
-- crontab.
local function cron_path(rule)
  if rule.cron_file == nil then return nil end
  if rule.cron_file:sub(1, 1) == "/" then return rule.cron_file end
  return CRON_D .. "/" .. rule.cron_file
end

local function user_of(rule)
  return rule.user or "root"
end

-- where returns the label of the crontab or the cron file of the rule.
local function where(rule)
  local p = cron_path(rule)
  if p ~= nil then return p end
  return "the crontab of " .. user_of(rule)
end

local function label(rule)
  if args.bool(rule.env) then
    return string.format("cron variable %s in %s", rule.name, where(rule))
  end
  return string.format("cron job %s in %s", rule.name, where(rule))
end

-- valid_field returns whether a time field holds the characters of the
-- fields: digits, names, "*", "/", "," and "-".
local function valid_field(s)
  return type(s) == "string" and s:find("^[%w%*/,%-]+$") ~= nil
end

function obj.validate(rule)
  if type(rule) == "string" then
    if seen_strings[rule] then return nil end
    seen_strings[rule] = true
    local err
    rule, err = from_string(rule)
    if rule == nil then return err end
  end
  if type(rule) ~= "table" then return "a rule is a dict" end
  local err = args.check_keys(rule, KNOWN, UNSUPPORTED)
  if err then return err end
  err = args.check_bools(rule, { "disabled", "env", "backup" })
  if err then return err end
  rule = norm(rule)
  if type(rule.name) ~= "string" or text.trim(rule.name) == "" then return "name is mandatory" end
  if rule.name:find("[%c]") then return "name holds a control character" end
  if text.trim(rule.name) ~= rule.name then return "name has leading or trailing spaces" end
  if rule.state ~= nil and rule.state ~= "present" and rule.state ~= "absent" then
    return "state must be present or absent"
  end
  local present = rule.state ~= "absent"
  if rule.job ~= nil and (type(rule.job) ~= "string" or rule.job:find("[\r\n%z]")) then
    return "job must be a string of one line"
  end
  if present and (rule.job == nil or (text.trim(rule.job) == "" and not args.bool(rule.env))) then
    return "job is mandatory for state present"
  end
  if rule.user ~= nil and not valid_user(rule.user) then return "invalid user " .. tostring(rule.user) end
  if rule.cron_file ~= nil then
    local f = rule.cron_file
    if type(f) ~= "string" or f == "" or f:find("[%c]") then return "invalid cron_file" end
    if f:sub(1, 1) == "/" then
      if f:sub(-1) == "/" then return "cron_file must name a file, not a directory" end
      local dir, base = f:match("^(.*)/([^/]+)$")
      if dir == CRON_D and not base:find("^[%w_%-]+$") then
        return "the cron daemon ignores the files of " .. CRON_D .. " whose name holds other characters than letters, digits, '_' and '-': " .. base
      end
    elseif not f:find("^[%w_%-]+$") then
      return "cron_file must be an absolute path, or a name of letters, digits, '_' and '-' in " .. CRON_D .. ": the cron daemon ignores the other names, as the ones holding a dot"
    end
  end
  if args.bool(rule.env) then
    if not rule.name:find("^[%a_][%w_]*$") then return "the name of a variable (env) is a word: letters, digits and '_'" end
    if rule.special_time ~= nil then return "special_time is for a job, not a variable (env)" end
    for _, k in ipairs(TIME_FIELDS) do
      if rule[k] ~= nil then return k .. " is for a job, not a variable (env)" end
    end
    if args.bool(rule.disabled) then return "disabled is for a job, not a variable (env)" end
  else
    if rule.special_time ~= nil then
      if not SPECIAL[rule.special_time] then
        return "special_time must be reboot, hourly, daily, weekly, monthly, yearly or annually"
      end
      for _, k in ipairs(TIME_FIELDS) do
        if rule[k] ~= nil then return "special_time and " .. k .. " are exclusive" end
      end
    end
    for _, k in ipairs(TIME_FIELDS) do
      if rule[k] ~= nil and not valid_field(rule[k]) then return "invalid " .. k .. " " .. tostring(rule[k]) end
    end
  end
  local id = (cron_path(rule) or ("crontab\0" .. user_of(rule))) .. "\0" .. rule.name
  if seen[id] then return string.format("the entry %s of %s is given by another rule", rule.name, where(rule)) end
  seen[id] = true
end

-- entry returns the line of the rule, without the leading "#" of a disabled
-- job.
local function entry(rule)
  if args.bool(rule.env) then return rule.name .. "=" .. rule.job end
  local l = {}
  if rule.special_time ~= nil then
    l[1] = "@" .. rule.special_time
  else
    for _, k in ipairs(TIME_FIELDS) do l[#l + 1] = rule[k] or "*" end
  end
  if rule.cron_file ~= nil then l[#l + 1] = user_of(rule) end
  l[#l + 1] = rule.job
  return table.concat(l, " ")
end

local function wanted(rule)
  local e = entry(rule)
  if args.bool(rule.disabled) then return "#" .. e end
  return e
end

local function marker_name(line)
  if line == nil then return nil end
  return line:match("^%s*#%s*compliance:%s*(.-)%s*$")
end

-- is_job tells a line of time fields, or a special time, and a command.
local function is_job(s)
  local first = s:match("^%s*(%S+)")
  if first == nil then return false end
  if first:sub(1, 1) == "@" then return SPECIAL[first:sub(2)] ~= nil or first == "@midnight" end
  local f = text.split(s)
  if #f < 6 then return false end
  for i = 1, 5 do
    if not f[i]:find("^[%d%*][%w%*/,%-]*$") and not f[i]:find("^%a%a%a$") then return false end
  end
  return true
end

local function is_env(s)
  return s:find("^%s*[%a_][%w_]*%s*=") ~= nil
end

-- is_entry tells the line following a marker: a job, a variable, or a
-- commented job; a blank line, a comment or another marker is none.
local function is_entry(line)
  if line == nil or text.trim(line) == "" or marker_name(line) ~= nil then return false end
  local rest = line:match("^%s*#(.*)$")
  if rest == nil then return true end
  return is_job(rest)
end

-- find returns the entries of the name in the lines: a list of {marker,
-- entry}, entry nil for a marker followed by none.
local function find(lines, name)
  local l = {}
  for i, line in ipairs(lines) do
    if marker_name(line) == name then
      local e = nil
      if is_entry(lines[i + 1]) then e = i + 1 end
      l[#l + 1] = { marker = i, entry = e }
    end
  end
  return l
end

-- unmarked returns the index of a line of the entry of the rule found
-- without marker: the same job, enabled or disabled, or a variable of the
-- name. For an absent rule, the same job enabled only.
local function unmarked(rule, lines)
  local e = entry(rule)
  for i, line in ipairs(lines) do
    if marker_name(lines[i - 1]) == nil then
      if args.bool(rule.env) then
        local n = line:match("^%s*([%a_][%w_]*)%s*=")
        if n == rule.name then return i end
      elseif text.trim(line) == e then
        return i
      elseif rule.state ~= "absent" and text.trim(line:match("^%s*#(.*)$") or "") == e then
        return i
      end
    end
  end
  return nil
end

-- load returns the lines of the crontab or the cron file of the rule, and
-- whether it exists; nil and why when it can't be read.
local function load(rule)
  local p = cron_path(rule)
  if p ~= nil then
    local st, err = fs.stat(p)
    if err ~= nil then return nil, nil, err end
    if st == nil then return {}, false end
    if st.type ~= "file" then return nil, nil, p .. " is not a regular file" end
    local content
    content, err = fs.read(p)
    if content == nil then return nil, nil, err end
    return text.lines(content), true
  end
  if not cmd.which("crontab") then return nil, nil, "crontab is not installed" end
  local r = cmd.read({ "crontab", "-u", user_of(rule), "-l" })
  if r.rc ~= 0 then
    -- "no crontab for <user>", or "can't open '<user>': No such file or
    -- directory" of busybox
    local msg = (r.stderr .. r.stdout):lower()
    if msg:find("no crontab", 1, true) or msg:find("no such file or directory", 1, true) then return {}, false end
    return nil, nil, string.format("crontab -u %s -l: %s", user_of(rule), text.trim(r.stderr))
  end
  return text.lines(r.stdout), true
end

-- user_exists returns whether the user of the crontab exists, nil and why
-- when it can't be told.
local function user_exists(rule)
  local u, err = account.user(user_of(rule))
  if u == nil and err ~= nil then return nil, err end
  return u ~= nil
end

-- state returns the state of the entry of the rule: {entries, unmarked,
-- current}, and the lines; nil and why on error.
local function inspect(rule)
  if rule.cron_file == nil then
    local ok, err = user_exists(rule)
    if ok == nil then return nil, nil, err end
    if not ok then return { nouser = true }, {} end
  end
  local lines, exists, err = load(rule)
  if lines == nil then return nil, nil, err end
  local s = { exists = exists, entries = find(lines, rule.name) }
  if #s.entries == 0 and (rule.state ~= "absent" or (rule.job ~= nil and not args.bool(rule.env))) then
    s.unmarked = unmarked(rule, lines)
  end
  return s, lines
end

-- diff returns why the entry is not as the rule wants, nil when it is.
local function diff(rule, s, lines)
  if rule.state == "absent" then
    if #s.entries == 0 and s.unmarked ~= nil then
      return string.format("%q found without marker, target: absent", lines[s.unmarked])
    end
    if #s.entries == 0 then return nil end
    return "present, target: absent"
  end
  if s.nouser then return "the user " .. user_of(rule) .. " does not exist" end
  local want = wanted(rule)
  if #s.entries == 0 then
    if s.unmarked ~= nil then return string.format("%q found without marker", lines[s.unmarked]) end
    return "absent, target: " .. want
  end
  if #s.entries > 1 then return string.format("%d entries of the name, target: one", #s.entries) end
  local e = s.entries[1].entry
  if e == nil then return "a marker without entry, target: " .. want end
  if lines[e] ~= want then return string.format("%q, target: %q", lines[e], want) end
  return nil
end

function obj.check(rule)
  rule = norm(parse(rule))
  local lbl = label(rule)
  local s, lines, err = inspect(rule)
  if s == nil then
    log.err("%s: %s", lbl, err)
    return NOK
  end
  if s.nouser and rule.state == "absent" then
    log.info("%s: absent, the user does not exist", lbl)
    return OK
  end
  local d = diff(rule, s, lines)
  if d ~= nil then
    log.err("%s: %s", lbl, d)
    return NOK
  end
  if rule.state == "absent" then
    log.info("%s: absent", lbl)
  else
    log.info("%s: %s", lbl, wanted(rule))
  end
  return OK
end

function obj.fixable(rule)
  return OK
end

-- first_job returns the index of the first job line, nil for none.
local function first_job(lines)
  for i, line in ipairs(lines) do
    if text.trim(line) ~= "" and not line:find("^%s*#") and not is_env(line) then return i end
  end
  return nil
end

-- apply returns the lines with the entry of the rule set or removed.
local function apply(rule, s, lines)
  local out = {}
  for i, l in ipairs(lines) do out[i] = l end
  -- remove the extra entries, the last first, the first one kept for a
  -- present rule
  local keep = rule.state ~= "absent" and 1 or 0
  for k = #s.entries, keep + 1, -1 do
    local e = s.entries[k]
    if e.entry ~= nil then table.remove(out, e.entry) end
    table.remove(out, e.marker)
  end
  if rule.state == "absent" then
    -- the job lines identical to the one of the rule, without marker
    if s.unmarked ~= nil then
      local e = entry(rule)
      for i = #out, 1, -1 do
        if text.trim(out[i]) == e and marker_name(out[i - 1]) == nil then table.remove(out, i) end
      end
    end
    return out
  end
  local want = wanted(rule)
  local marker = MARKER .. rule.name
  if #s.entries > 0 then
    local e = s.entries[1]
    if e.entry ~= nil then
      out[e.entry] = want
    else
      table.insert(out, e.marker + 1, want)
    end
    return out
  end
  if s.unmarked ~= nil then
    out[s.unmarked] = want
    table.insert(out, s.unmarked, marker)
    return out
  end
  local at = nil
  if args.bool(rule.env) then at = first_job(out) end
  if at ~= nil then
    table.insert(out, at, want)
    table.insert(out, at, marker)
  else
    out[#out + 1] = marker
    out[#out + 1] = want
  end
  return out
end

local function empty(lines)
  for _, l in ipairs(lines) do
    if text.trim(l) ~= "" then return false end
  end
  return true
end

-- backup_crontab copies the crontab of the user to the backup directory
-- of the session, once a session.
local function backup_crontab(user, lines)
  local b = backup.path("crontabs/" .. user)
  if b == nil or fs.exists(b) then return true end
  local dir = b:match("^(.*)/[^/]*$")
  if not fs.exists(dir) then
    local ok, err = pcall(fs.mkdir, dir, "0700")
    if not ok then return nil, string.format("create dir %s: %s", dir, err) end
  end
  local ok, err = pcall(fs.write, b, text.join(lines), { mode = "0600" })
  if not ok then return nil, string.format("backup copy of the crontab of %s => %s: %s", user, b, err) end
  log.info("backup of the crontab of %s in %s", user, b)
  return true
end

-- write_crontab installs the lines as the crontab of the user, or removes
-- the crontab when they are empty; it returns nil and why on error.
local function write_crontab(rule, s, lines, out)
  local user = user_of(rule)
  if args.bool(rule.backup) and s.exists then
    local ok, err = backup_crontab(user, lines)
    if not ok then return nil, err end
  end
  local r
  if empty(out) and rule.state == "absent" then
    r = cmd.change({ "crontab", "-u", user, "-r" })
    if r.rc ~= 0 then return nil, string.format("crontab -u %s -r: %s", user, text.trim(r.stderr)) end
    log.info("%s: the crontab of %s is empty, removed", label(rule), user)
    return true
  end
  r = cmd.change({ "crontab", "-u", user, "-" }, { stdin = text.join(out) })
  if r.rc ~= 0 then return nil, string.format("crontab -u %s -: %s", user, text.trim(r.stderr .. r.stdout)) end
  return true
end

-- write_file replaces the cron file with the lines, creates it mode 0644
-- owned by root in an existing directory, or removes it when they are
-- empty; it returns nil and why on error.
local function write_file(rule, s, out)
  local p = cron_path(rule)
  if args.bool(rule.backup) and s.exists then
    local ok, err = backup.save(p)
    if not ok then return nil, err end
  end
  if empty(out) and rule.state == "absent" then
    local ok, err = pcall(fs.remove, p)
    if not ok then return nil, tostring(err) end
    log.info("%s: %s is empty, removed", label(rule), p)
    return true
  end
  local opts = {}
  if not s.exists then
    local dir = p:match("^(.*)/[^/]*$")
    if dir == "" then dir = "/" end
    local st = fs.stat(dir)
    if st == nil or st.type ~= "dir" then
      if dir == CRON_D then
        return nil, CRON_D .. " does not exist: the cron daemon of the node reads no cron.d"
      end
      return nil, "the directory " .. dir .. " does not exist"
    end
    opts = { mode = "0644", uid = 0, gid = 0 }
  end
  local ok, err = pcall(fs.write, p, text.join(out), opts)
  if not ok then return nil, tostring(err) end
  return true
end

function obj.fix(rule)
  rule = norm(parse(rule))
  local lbl = label(rule)
  local s, lines, err = inspect(rule)
  if s == nil then
    log.err("%s: %s", lbl, err)
    return NOK
  end
  if s.nouser then
    if rule.state == "absent" then return OK end
    log.err("%s: the user %s does not exist", lbl, user_of(rule))
    return NOK
  end
  local d = diff(rule, s, lines)
  if d == nil then return OK end
  local out = apply(rule, s, lines)
  local ok
  if rule.cron_file ~= nil then
    ok, err = write_file(rule, s, out)
  else
    ok, err = write_crontab(rule, s, lines, out)
  end
  if not ok then
    log.err("%s: %s", lbl, err)
    return NOK
  end
  log.info("%s: %s, fixed", lbl, d)
  return OK
end

-- The tests.

local PASSWD = "root:x:0:0:root:/root:/bin/bash\nalice:x:1000:1000::/home/alice:/bin/sh\n"
local function sys_files(extra)
  local f = { ["/etc/passwd"] = PASSWD }
  for k, v in pairs(extra or {}) do f[k] = v end
  return f
end
local function crontab(user, out, extra)
  local e = { ["crontab -u " .. user .. " -l"] = out }
  for k, v in pairs(extra or {}) do e[k] = v end
  return e
end
local NOCRONTAB = { rc = 1, stderr = "no crontab for root\n" }
local NOCRONTAB_ALICE = { rc = 1, stderr = "no crontab for alice\n" }
local NOCRONTAB_BUSYBOX = { rc = 1, stderr = "crontab: can't open 'alice': No such file or directory\n" }
local INSTALLED = { stdout = "" }

local JOB = { name = "backup", job = "/usr/local/bin/backup.sh", minute = "15", hour = 3 }
local function with(t, extra)
  local r = {}
  for k, v in pairs(t) do r[k] = v end
  for k, v in pairs(extra or {}) do r[k] = v end
  return r
end

local CRONTAB = [[
# m h dom mon dow command
MAILTO=ops@example.com
*/5 * * * * /usr/bin/true
# compliance: backup
15 3 * * * /usr/local/bin/backup.sh
0 1 * * * /usr/bin/other
]]

obj.tests = {
  -- crontab of a user: check
  {
    name = "a job present in the crontab of root",
    files = sys_files(), exec = crontab("root", { stdout = CRONTAB }),
    rule = JOB, want = OK, want_ran = { "crontab -u root -l" },
    want_out = "cron job backup in the crontab of root: 15 3 * * * /usr/local/bin/backup.sh",
  },
  {
    name = "a job of another time",
    files = sys_files(), exec = crontab("root", { stdout = CRONTAB }),
    rule = with(JOB, { hour = "4" }), want = NOK,
    want_out = "\"15 3 * * * /usr/local/bin/backup.sh\", target: \"15 4 * * * /usr/local/bin/backup.sh\"",
  },
  {
    name = "a job absent: no crontab",
    files = sys_files(), exec = crontab("root", NOCRONTAB),
    rule = JOB, want = NOK,
    want_out = "absent, target: 15 3 * * * /usr/local/bin/backup.sh",
  },
  {
    name = "no crontab, as busybox says",
    files = sys_files(), exec = crontab("alice", NOCRONTAB_BUSYBOX),
    rule = with(JOB, { user = "alice" }), want = NOK,
    want_out = "absent, target: 15 3 * * * /usr/local/bin/backup.sh",
  },
  {
    name = "absent and no crontab",
    files = sys_files(), exec = crontab("root", NOCRONTAB),
    rule = { name = "backup", state = "absent" }, want = OK,
    want_out = "cron job backup in the crontab of root: absent",
  },
  {
    name = "absent but present",
    files = sys_files(), exec = crontab("root", { stdout = CRONTAB }),
    rule = { name = "backup", state = "absent" }, want = NOK,
    want_out = "present, target: absent",
  },
  {
    name = "a job of a user who does not exist",
    files = sys_files(), paths = { getent = "", crontab = "/usr/bin/crontab" },
    rule = with(JOB, { user = "bob" }), want = NOK,
    want_out = "the user bob does not exist", want_not_ran = "crontab",
  },
  {
    name = "absent for a user who does not exist",
    files = sys_files(), paths = { getent = "", crontab = "/usr/bin/crontab" },
    rule = { name = "backup", user = "bob", state = "absent" }, want = OK,
  },
  {
    name = "crontab not installed",
    files = sys_files(),
    rule = JOB, want = NOK, want_out = "crontab is not installed",
  },
  {
    name = "crontab -l fails",
    files = sys_files(), exec = crontab("root", { rc = 1, stderr = "crontab: permission denied\n" }),
    rule = JOB, want = NOK, want_out = "crontab -u root -l: crontab: permission denied",
  },
  {
    name = "a disabled job, enabled in the crontab",
    files = sys_files(), exec = crontab("root", { stdout = CRONTAB }),
    rule = with(JOB, { disabled = true }), want = NOK,
    want_out = "target: \"#15 3 * * * /usr/local/bin/backup.sh\"",
  },
  {
    name = "a disabled job, disabled in the crontab",
    files = sys_files(),
    exec = crontab("root", { stdout = "# compliance: backup\n#15 3 * * * /usr/local/bin/backup.sh\n" }),
    rule = with(JOB, { disabled = "yes" }), want = OK,
  },
  {
    name = "an enabled job, disabled in the crontab",
    files = sys_files(),
    exec = crontab("root", { stdout = "# compliance: backup\n#15 3 * * * /usr/local/bin/backup.sh\n" }),
    rule = JOB, want = NOK,
  },
  {
    name = "a job found without marker",
    files = sys_files(), exec = crontab("root", { stdout = "15 3 * * * /usr/local/bin/backup.sh\n" }),
    rule = JOB, want = NOK, want_out = "found without marker",
  },
  {
    name = "a marker twice",
    files = sys_files(),
    exec = crontab("root", { stdout = "# compliance: backup\n15 3 * * * /usr/local/bin/backup.sh\n# compliance: backup\n15 3 * * * /usr/local/bin/backup.sh\n" }),
    rule = JOB, want = NOK, want_out = "2 entries of the name, target: one",
  },
  {
    name = "a marker without entry",
    files = sys_files(), exec = crontab("root", { stdout = "# compliance: backup\n\n0 1 * * * /usr/bin/other\n" }),
    rule = JOB, want = NOK, want_out = "a marker without entry",
  },
  {
    name = "a special time",
    files = sys_files(),
    exec = crontab("alice", { stdout = "# compliance: clean\n@daily /home/alice/clean.sh\n" }),
    rule = { name = "clean", job = "/home/alice/clean.sh", special_time = "daily", user = "alice" }, want = OK,
  },
  {
    name = "a variable",
    files = sys_files(), exec = crontab("root", { stdout = "# compliance: MAILTO\nMAILTO=ops@example.com\n" }),
    rule = { name = "MAILTO", job = "ops@example.com", env = true }, want = OK,
    want_out = "cron variable MAILTO in the crontab of root: MAILTO=ops@example.com",
  },
  {
    name = "a variable found without marker",
    files = sys_files(), exec = crontab("root", { stdout = CRONTAB }),
    rule = { name = "MAILTO", job = "root", env = true }, want = NOK,
    want_out = "\"MAILTO=ops@example.com\" found without marker",
  },
  {
    name = "a check changes nothing",
    files = sys_files(), exec = crontab("root", NOCRONTAB, { ["crontab -u root -"] = INSTALLED }),
    rule = JOB, want = NOK, want_not_ran = "crontab -u root -",
  },

  -- crontab of a user: fix
  {
    name = "fix: a job added to the crontab, the other lines kept",
    action = "fix", files = sys_files(),
    exec = crontab("root", { stdout = "# my jobs\nMAILTO=root\n0 1 * * * /usr/bin/other\n" }, { ["crontab -u root -"] = INSTALLED }),
    rule = JOB, want = OK,
    want_ran = { "crontab -u root -l", "crontab -u root -" },
    want_stdin = { ["crontab -u root -"] = "# my jobs\nMAILTO=root\n0 1 * * * /usr/bin/other\n# compliance: backup\n15 3 * * * /usr/local/bin/backup.sh\n" },
    want_out = "absent, target: 15 3 * * * /usr/local/bin/backup.sh, fixed",
  },
  {
    name = "fix: a new crontab",
    action = "fix", files = sys_files(),
    exec = crontab("alice", NOCRONTAB_ALICE, { ["crontab -u alice -"] = INSTALLED }),
    rule = { name = "sync", job = "rsync -a /src /dst >/dev/null 2>&1", minute = "*/10", user = "alice" }, want = OK,
    want_stdin = { ["crontab -u alice -"] = "# compliance: sync\n*/10 * * * * rsync -a /src /dst >/dev/null 2>&1\n" },
  },
  {
    name = "fix: a job updated in place",
    action = "fix", files = sys_files(),
    exec = crontab("root", { stdout = CRONTAB }, { ["crontab -u root -"] = INSTALLED }),
    rule = with(JOB, { minute = 30, hour = "2", weekday = "1-5" }), want = OK,
    want_stdin = { ["crontab -u root -"] = "# m h dom mon dow command\nMAILTO=ops@example.com\n*/5 * * * * /usr/bin/true\n# compliance: backup\n30 2 * * 1-5 /usr/local/bin/backup.sh\n0 1 * * * /usr/bin/other\n" },
  },
  {
    name = "fix: a job disabled in place",
    action = "fix", files = sys_files(),
    exec = crontab("root", { stdout = CRONTAB }, { ["crontab -u root -"] = INSTALLED }),
    rule = with(JOB, { disabled = true }), want = OK,
    want_stdin = { ["crontab -u root -"] = "# m h dom mon dow command\nMAILTO=ops@example.com\n*/5 * * * * /usr/bin/true\n# compliance: backup\n#15 3 * * * /usr/local/bin/backup.sh\n0 1 * * * /usr/bin/other\n" },
  },
  {
    name = "fix: a disabled job enabled in place",
    action = "fix", files = sys_files(),
    exec = crontab("root", { stdout = "# compliance: backup\n#15 3 * * * /usr/local/bin/backup.sh\n" }, { ["crontab -u root -"] = INSTALLED }),
    rule = JOB, want = OK,
    want_stdin = { ["crontab -u root -"] = "# compliance: backup\n15 3 * * * /usr/local/bin/backup.sh\n" },
  },
  {
    name = "fix: the job taken over, the marker added",
    action = "fix", files = sys_files(),
    exec = crontab("root", { stdout = "0 1 * * * /usr/bin/other\n15 3 * * * /usr/local/bin/backup.sh\n" }, { ["crontab -u root -"] = INSTALLED }),
    rule = JOB, want = OK,
    want_stdin = { ["crontab -u root -"] = "0 1 * * * /usr/bin/other\n# compliance: backup\n15 3 * * * /usr/local/bin/backup.sh\n" },
  },
  {
    name = "fix: a disabled job taken over and enabled",
    action = "fix", files = sys_files(),
    exec = crontab("root", { stdout = "#15 3 * * * /usr/local/bin/backup.sh\n" }, { ["crontab -u root -"] = INSTALLED }),
    rule = JOB, want = OK,
    want_stdin = { ["crontab -u root -"] = "# compliance: backup\n15 3 * * * /usr/local/bin/backup.sh\n" },
  },
  {
    name = "fix: a marker without entry gets one, the blank line after kept",
    action = "fix", files = sys_files(),
    exec = crontab("root", { stdout = "# compliance: backup\n\n0 1 * * * /usr/bin/other\n" }, { ["crontab -u root -"] = INSTALLED }),
    rule = JOB, want = OK,
    want_stdin = { ["crontab -u root -"] = "# compliance: backup\n15 3 * * * /usr/local/bin/backup.sh\n\n0 1 * * * /usr/bin/other\n" },
  },
  {
    name = "fix: a marker twice, the second entry removed",
    action = "fix", files = sys_files(),
    exec = crontab("root", { stdout = "# compliance: backup\n15 3 * * * /usr/local/bin/backup.sh\n0 1 * * * /usr/bin/other\n# compliance: backup\n15 4 * * * /usr/local/bin/backup.sh\n" }, { ["crontab -u root -"] = INSTALLED }),
    rule = JOB, want = OK,
    want_stdin = { ["crontab -u root -"] = "# compliance: backup\n15 3 * * * /usr/local/bin/backup.sh\n0 1 * * * /usr/bin/other\n" },
  },
  {
    name = "fix: a job removed, the other lines kept",
    action = "fix", files = sys_files(),
    exec = crontab("root", { stdout = CRONTAB }, { ["crontab -u root -"] = INSTALLED }),
    rule = { name = "backup", state = "absent" }, want = OK,
    want_stdin = { ["crontab -u root -"] = "# m h dom mon dow command\nMAILTO=ops@example.com\n*/5 * * * * /usr/bin/true\n0 1 * * * /usr/bin/other\n" },
    want_not_ran = "crontab -u root -r",
  },
  {
    name = "fix: the last job removed, the crontab removed",
    action = "fix", files = sys_files(),
    exec = crontab("root", { stdout = "# compliance: backup\n15 3 * * * /usr/local/bin/backup.sh\n" }, { ["crontab -u root -r"] = INSTALLED }),
    rule = { name = "backup", state = "absent" }, want = OK,
    want_ran = { "crontab -u root -l", "crontab -u root -r" }, want_not_ran = "crontab -u root -",
  },
  {
    name = "fix: a variable added before the first job",
    action = "fix", files = sys_files(),
    exec = crontab("root", { stdout = "# header\nSHELL=/bin/sh\n\n0 1 * * * /usr/bin/other\n" }, { ["crontab -u root -"] = INSTALLED }),
    rule = { name = "PATH", job = "/usr/sbin:/usr/bin:/sbin:/bin", env = true }, want = OK,
    want_stdin = { ["crontab -u root -"] = "# header\nSHELL=/bin/sh\n\n# compliance: PATH\nPATH=/usr/sbin:/usr/bin:/sbin:/bin\n0 1 * * * /usr/bin/other\n" },
  },
  {
    name = "fix: a variable taken over and set",
    action = "fix", files = sys_files(),
    exec = crontab("root", { stdout = CRONTAB }, { ["crontab -u root -"] = INSTALLED }),
    rule = { name = "MAILTO", job = "", env = true }, want = OK,
    want_stdin = { ["crontab -u root -"] = "# m h dom mon dow command\n# compliance: MAILTO\nMAILTO=\n*/5 * * * * /usr/bin/true\n# compliance: backup\n15 3 * * * /usr/local/bin/backup.sh\n0 1 * * * /usr/bin/other\n" },
  },
  {
    name = "fix: nothing to do",
    action = "fix", files = sys_files(),
    exec = crontab("root", { stdout = CRONTAB }, { ["crontab -u root -"] = INSTALLED }),
    rule = JOB, want = OK, want_not_ran = "crontab -u root -",
  },
  {
    name = "fix: crontab refuses the new content",
    action = "fix", files = sys_files(),
    exec = crontab("root", NOCRONTAB, { ["crontab -u root -"] = { rc = 1, stderr = "\"-\":1: bad minute\nerrors in crontab file, can't install.\n" } }),
    rule = with(JOB, { minute = "99" }), want = NOK, want_out = "bad minute",
  },
  {
    name = "fix: the user does not exist",
    action = "fix", files = sys_files(), paths = { getent = "", crontab = "/usr/bin/crontab" },
    rule = with(JOB, { user = "bob" }), want = NOK, want_out = "the user bob does not exist",
  },
  {
    name = "fix: a backup of the crontab",
    action = "fix", files = sys_files(),
    env = { OSVC_SESSION_UUID = "s1", OSVC_PATH_VAR = "/var/lib/opensvc" },
    exec = crontab("root", { stdout = "0 1 * * * /usr/bin/other\n" }, { ["crontab -u root -"] = INSTALLED }),
    rule = with(JOB, { backup = true }), want = OK,
    want_files = { ["/var/lib/opensvc/compliance_backup/s1/crontabs/root"] = { content = "0 1 * * * /usr/bin/other\n", mode = "0600" } },
  },
  {
    name = "fix: no backup of a crontab that does not exist",
    action = "fix", files = sys_files(),
    env = { OSVC_SESSION_UUID = "s1", OSVC_PATH_VAR = "/var/lib/opensvc" },
    exec = crontab("root", NOCRONTAB, { ["crontab -u root -"] = INSTALLED }),
    rule = with(JOB, { backup = true }), want = OK,
    want_files = { ["/var/lib/opensvc/compliance_backup/s1/crontabs/root"] = false },
  },
  {
    name = "fix: two rules on the same crontab",
    action = "fix", files = sys_files(),
    exec = crontab("root", {
      { stdout = "0 1 * * * /usr/bin/other\n" },
      { stdout = "0 1 * * * /usr/bin/other\n# compliance: backup\n15 3 * * * /usr/local/bin/backup.sh\n" },
    }, { ["crontab -u root -"] = INSTALLED }),
    rules = { JOB, { name = "MAILTO", job = "ops@example.com", env = true } }, want = OK,
    want_ran = { "crontab -u root -l", "crontab -u root -", "crontab -u root -l", "crontab -u root -" },
    want_out = { "cron job backup in the crontab of root: absent", "cron variable MAILTO in the crontab of root: absent, target: MAILTO=ops@example.com, fixed" },
  },

  -- cron files
  {
    name = "a job of a cron file",
    files = { ["/etc/cron.d/app"] = "# app jobs\nSHELL=/bin/sh\n# compliance: purge\n0 4 * * * www-data /usr/bin/app-purge\n" },
    rule = { name = "purge", job = "/usr/bin/app-purge", minute = 0, hour = 4, cron_file = "app", user = "www-data" }, want = OK,
    want_out = "cron job purge in /etc/cron.d/app: 0 4 * * * www-data /usr/bin/app-purge",
    want_not_ran = "crontab",
  },
  {
    name = "a job of a cron file: the user field differs",
    files = { ["/etc/cron.d/app"] = "# compliance: purge\n0 4 * * * root /usr/bin/app-purge\n" },
    rule = { name = "purge", job = "/usr/bin/app-purge", minute = 0, hour = 4, cron_file = "app", user = "www-data" }, want = NOK,
  },
  {
    name = "a cron file that does not exist",
    files = { ["/etc/cron.d/x"] = "" },
    rule = { name = "purge", job = "/usr/bin/app-purge", cron_file = "app" }, want = NOK,
    want_out = "absent, target: * * * * * root /usr/bin/app-purge",
  },
  {
    name = "absent and no cron file",
    rule = { name = "purge", cron_file = "app", state = "absent" }, want = OK,
  },
  {
    name = "a cron file that is a directory",
    files = { ["/etc/cron.d/app"] = { type = "dir" } },
    rule = { name = "purge", job = "x", cron_file = "app" }, want = NOK, want_out = "is not a regular file",
  },
  {
    name = "fix: a cron file created mode 0644, owned by root",
    action = "fix", files = { ["/etc/cron.d"] = { type = "dir" } },
    rule = { name = "purge", job = "/usr/bin/app-purge", special_time = "hourly", cron_file = "app", user = "www-data" }, want = OK,
    want_files = { ["/etc/cron.d/app"] = { content = "# compliance: purge\n@hourly www-data /usr/bin/app-purge\n", mode = "0644", uid = 0, gid = 0 } },
  },
  {
    name = "fix: no /etc/cron.d",
    action = "fix",
    rule = { name = "purge", job = "/usr/bin/app-purge", cron_file = "app" }, want = NOK,
    want_out = "/etc/cron.d does not exist", want_files = { ["/etc/cron.d"] = false },
  },
  {
    name = "fix: a cron file of an absolute path, its directory missing",
    action = "fix",
    rule = { name = "purge", job = "/usr/bin/app-purge", cron_file = "/etc/crontabs.d/app" }, want = NOK,
    want_out = "the directory /etc/crontabs.d does not exist",
  },
  {
    name = "fix: a job of the system crontab updated, mode and owner kept",
    action = "fix",
    files = { ["/etc/crontab"] = { content = "SHELL=/bin/sh\n17 * * * * root cd / && run-parts --report /etc/cron.hourly\n# compliance: purge\n0 4 * * * root /usr/bin/app-purge\n", mode = "0600", uid = 0 } },
    rule = { name = "purge", job = "/usr/bin/app-purge --all", minute = 0, hour = 4, cron_file = "/etc/crontab" }, want = OK,
    want_files = { ["/etc/crontab"] = { content = "SHELL=/bin/sh\n17 * * * * root cd / && run-parts --report /etc/cron.hourly\n# compliance: purge\n0 4 * * * root /usr/bin/app-purge --all\n", mode = "0600" } },
  },
  {
    name = "fix: a job removed from a cron file",
    action = "fix",
    files = { ["/etc/cron.d/app"] = "# app\n# compliance: purge\n0 4 * * * root /usr/bin/app-purge\n0 5 * * * root /usr/bin/app-stats\n" },
    rule = { name = "purge", cron_file = "app", state = "absent" }, want = OK,
    want_files = { ["/etc/cron.d/app"] = "# app\n0 5 * * * root /usr/bin/app-stats\n" },
  },
  {
    name = "fix: the last job removed, the cron file removed",
    action = "fix",
    files = { ["/etc/cron.d/app"] = "# compliance: purge\n0 4 * * * root /usr/bin/app-purge\n" },
    rule = { name = "purge", cron_file = "app", state = "absent" }, want = OK,
    want_files = { ["/etc/cron.d/app"] = false },
  },
  {
    name = "fix: a cron file holding a comment is kept",
    action = "fix",
    files = { ["/etc/cron.d/app"] = "# keep me\n# compliance: purge\n0 4 * * * root /usr/bin/app-purge\n" },
    rule = { name = "purge", cron_file = "app", state = "absent" }, want = OK,
    want_files = { ["/etc/cron.d/app"] = "# keep me\n" },
  },
  {
    name = "fix: a backup of the cron file",
    action = "fix", env = { OSVC_SESSION_UUID = "s1", OSVC_PATH_VAR = "/var/lib/opensvc" },
    files = { ["/etc/cron.d/app"] = "0 5 * * * root /usr/bin/app-stats\n" },
    rule = { name = "purge", job = "/usr/bin/app-purge", hour = 4, minute = 0, cron_file = "app", backup = true }, want = OK,
    want_files = {
      ["/var/lib/opensvc/compliance_backup/s1/etc/cron.d/app"] = "0 5 * * * root /usr/bin/app-stats\n",
      ["/etc/cron.d/app"] = "0 5 * * * root /usr/bin/app-stats\n# compliance: purge\n0 4 * * * root /usr/bin/app-purge\n",
    },
  },
  {
    name = "fix: a cron file without last line break gets one",
    action = "fix",
    files = { ["/etc/cron.d/app"] = "0 5 * * * root /usr/bin/app-stats" },
    rule = { name = "MAILTO", job = "ops@example.com", cron_file = "app", env = true }, want = OK,
    want_files = { ["/etc/cron.d/app"] = "# compliance: MAILTO\nMAILTO=ops@example.com\n0 5 * * * root /usr/bin/app-stats\n" },
  },
  {
    name = "fix then check: idempotent",
    action = "fix",
    files = { ["/etc/cron.d/app"] = "# compliance: purge\n0 4 * * * root /usr/bin/app-purge --all\n" },
    rules = {
      { name = "purge", job = "/usr/bin/app-purge --all", minute = "0", hour = "4", cron_file = "app" },
      { name = "stats", job = "/usr/bin/app-stats", minute = "0", hour = "5", cron_file = "app", state = "absent" },
    },
    want = OK, want_files = { ["/etc/cron.d/app"] = "# compliance: purge\n0 4 * * * root /usr/bin/app-purge --all\n" },
  },

  -- invalid rules
  { name = "invalid: no name", rule = { job = "x" }, want = NOK, want_out = "name is mandatory" },
  { name = "invalid: no job", rule = { name = "x" }, want = NOK, want_out = "job is mandatory for state present" },
  { name = "invalid: absent needs no job", rule = { name = "x", state = "absent", cron_file = "app" }, want = OK },
  { name = "invalid: a state", rule = { name = "x", job = "y", state = "enabled" }, want = NOK, want_out = "state must be present or absent" },
  { name = "invalid: an unknown argument", rule = { name = "x", job = "y", hours = "1" }, want = NOK, want_out = "unknown argument hours" },
  { name = "invalid: insertafter", rule = { name = "x", job = "y", insertafter = "^#" }, want = NOK, want_out = "insertafter is not supported" },
  { name = "invalid: a job of two lines", rule = { name = "x", job = "a\nb" }, want = NOK, want_out = "job must be a string of one line" },
  { name = "invalid: special_time and hour", rule = { name = "x", job = "y", special_time = "daily", hour = "1" }, want = NOK, want_out = "special_time and hour are exclusive" },
  { name = "invalid: special_time", rule = { name = "x", job = "y", special_time = "midnight" }, want = NOK, want_out = "special_time must be" },
  { name = "invalid: a time field with a space", rule = { name = "x", job = "y", minute = "1 2" }, want = NOK, want_out = "invalid minute 1 2" },
  { name = "invalid: a cron file name with a dot", rule = { name = "x", job = "y", cron_file = "app.cron" }, want = NOK, want_out = "the cron daemon ignores the other names" },
  { name = "invalid: an absolute cron file name with a dot in /etc/cron.d", rule = { name = "x", job = "y", cron_file = "/etc/cron.d/app.cron" }, want = NOK, want_out = "the cron daemon ignores the files of /etc/cron.d" },
  { name = "invalid: a cron file of a sub directory", rule = { name = "x", job = "y", cron_file = "sub/app" }, want = NOK, want_out = "cron_file must be an absolute path" },
  { name = "invalid: a user", rule = { name = "x", job = "y", user = "-r" }, want = NOK, want_out = "invalid user -r" },
  { name = "invalid: a user with a space", rule = { name = "x", job = "y", user = "a b" }, want = NOK, want_out = "invalid user a b" },
  { name = "invalid: a variable name", rule = { name = "my var", job = "y", env = true }, want = NOK, want_out = "the name of a variable (env) is a word" },
  { name = "invalid: a variable with a time", rule = { name = "V", job = "y", env = true, hour = "1" }, want = NOK, want_out = "hour is for a job, not a variable" },
  { name = "invalid: a disabled variable", rule = { name = "V", job = "y", env = true, disabled = true }, want = NOK, want_out = "disabled is for a job" },
  { name = "invalid: a boolean", rule = { name = "x", job = "y", disabled = "maybe" }, want = NOK, want_out = "disabled must be a boolean" },
  { name = "invalid: a name with spaces around", rule = { name = " x", job = "y" }, want = NOK, want_out = "name has leading or trailing spaces" },
  {
    name = "invalid: the same entry twice",
    rules = { { name = "x", job = "y", cron_file = "app" }, { name = "x", job = "z", cron_file = "/etc/cron.d/app", state = "absent" } },
    want = NOK, want_out = "the entry x of /etc/cron.d/app is given by another rule",
  },
  {
    name = "the same name in two crontabs",
    files = sys_files(),
    exec = {
      ["crontab -u root -l"] = { stdout = "# compliance: x\n* * * * * y\n" },
      ["crontab -u alice -l"] = { stdout = "# compliance: x\n* * * * * y\n" },
    },
    rules = { { name = "x", job = "y" }, { name = "x", job = "y", user = "alice" } }, want = OK,
  },
  -- the string rules of the former cron form: action:user:schedule:command:file
  {
    name = "historical form: add, in the crontab of the user, found without marker",
    files = sys_files(), exec = crontab("root", { stdout = "15 3 * * * /usr/local/bin/backup.sh\n" }),
    env = { OSVC_COMP_CRON_1 = "add:root:15 3 * * *:/usr/local/bin/backup.sh:" },
    want = NOK, want_out = "cron job cron-bf48c5f9657503f8 in the crontab of root: \"15 3 * * * /usr/local/bin/backup.sh\" found without marker",
  },
  {
    name = "historical form: add, fix takes the line over",
    action = "fix",
    files = sys_files(),
    exec = crontab("root", { stdout = "MAILTO=root\n15 3 * * * /usr/local/bin/backup.sh\n" }, { ["crontab -u root -"] = INSTALLED }),
    env = { OSVC_COMP_CRON_1 = "add:root:15 3 * * *:/usr/local/bin/backup.sh:" },
    want = OK,
    want_stdin = { ["crontab -u root -"] = "MAILTO=root\n# compliance: cron-bf48c5f9657503f8\n15 3 * * * /usr/local/bin/backup.sh\n" },
  },
  {
    name = "historical form: add, marked, on target",
    files = sys_files(),
    exec = crontab("root", { stdout = "# compliance: cron-bf48c5f9657503f8\n15 3 * * * /usr/local/bin/backup.sh\n" }),
    env = { OSVC_COMP_CRON_1 = "add:root:15 3 * * *:/usr/local/bin/backup.sh:" },
    want = OK,
  },
  {
    name = "historical form: add, absent, fix appends it",
    action = "fix",
    files = sys_files(), exec = crontab("root", NOCRONTAB, { ["crontab -u root -"] = INSTALLED }),
    env = { OSVC_COMP_CRON_1 = "add:root:15 3 * * *:/usr/local/bin/backup.sh:" },
    want = OK,
    want_stdin = { ["crontab -u root -"] = "# compliance: cron-bf48c5f9657503f8\n15 3 * * * /usr/local/bin/backup.sh\n" },
  },
  {
    name = "historical form: a command holding a colon",
    files = sys_files(),
    exec = crontab("root", { stdout = "# compliance: cron-7582dd3426b1a53f\n0 * * * * /bin/echo a:b\n" }),
    env = { OSVC_COMP_CRON_1 = "add:root:0 * * * *:/bin/echo a:b:" },
    want = OK, want_out = "0 * * * * /bin/echo a:b",
  },
  {
    name = "historical form: del of a line without marker",
    files = sys_files(), exec = crontab("root", { stdout = "0 1 * * * /usr/bin/other\n15 3 * * * /usr/local/bin/backup.sh\n" }),
    env = { OSVC_COMP_CRON_1 = "del:root:15 3 * * *:/usr/local/bin/backup.sh:" },
    want = NOK, want_out = "found without marker, target: absent",
  },
  {
    name = "historical form: del, fix removes the lines without marker",
    action = "fix",
    files = sys_files(),
    exec = crontab("root", { stdout = "15 3 * * * /usr/local/bin/backup.sh\n0 1 * * * /usr/bin/other\n15 3 * * * /usr/local/bin/backup.sh\n#15 3 * * * /usr/local/bin/backup.sh\n" },
      { ["crontab -u root -"] = INSTALLED }),
    env = { OSVC_COMP_CRON_1 = "del:root:15 3 * * *:/usr/local/bin/backup.sh:" },
    want = OK,
    want_stdin = { ["crontab -u root -"] = "0 1 * * * /usr/bin/other\n#15 3 * * * /usr/local/bin/backup.sh\n" },
  },
  {
    name = "historical form: del, the last line removed, the crontab too",
    action = "fix",
    files = sys_files(),
    exec = crontab("root", { stdout = "15 3 * * * /usr/local/bin/backup.sh\n" }, { ["crontab -u root -r"] = INSTALLED }),
    env = { OSVC_COMP_CRON_1 = "del:root:15 3 * * *:/usr/local/bin/backup.sh:" },
    want = OK, want_ran = { "crontab -u root -l", "crontab -u root -r" },
  },
  {
    name = "historical form: del, marked by an add before",
    action = "fix",
    files = sys_files(),
    exec = crontab("root", { stdout = "# compliance: cron-bf48c5f9657503f8\n15 3 * * * /usr/local/bin/backup.sh\n0 1 * * * /usr/bin/other\n" },
      { ["crontab -u root -"] = INSTALLED }),
    env = { OSVC_COMP_CRON_1 = "del:root:15 3 * * *:/usr/local/bin/backup.sh:" },
    want = OK, want_stdin = { ["crontab -u root -"] = "0 1 * * * /usr/bin/other\n" },
  },
  {
    name = "historical form: del, absent",
    files = sys_files(), exec = crontab("root", { stdout = "0 1 * * * /usr/bin/other\n" }),
    env = { OSVC_COMP_CRON_1 = "del:root:15 3 * * *:/usr/local/bin/backup.sh:" },
    want = OK,
  },
  {
    name = "historical form: add in a cron file, the user field",
    action = "fix",
    files = sys_files({ [CRON_D] = { type = "dir" } }),
    env = { OSVC_COMP_CRON_1 = "add:alice:*/5 * * * *:/home/alice/x.sh:app" },
    want = OK,
    want_files = { [CRON_D .. "/app"] = { content = "# compliance: cron-c7b9108e19483a83\n*/5 * * * * alice /home/alice/x.sh\n", mode = "0644" } },
  },
  {
    name = "historical form: add in a cron file, a line without marker taken over",
    files = sys_files({ [CRON_D .. "/app"] = "*/5 * * * * alice /home/alice/x.sh\n" }),
    env = { OSVC_COMP_CRON_1 = "add:alice:*/5 * * * *:/home/alice/x.sh:/etc/cron.d/app" },
    want = NOK, want_out = "found without marker",
  },
  {
    name = "historical form: del in a cron file, the file left empty removed",
    action = "fix",
    files = sys_files({ [CRON_D .. "/app"] = "*/5 * * * * alice /home/alice/x.sh\n" }),
    env = { OSVC_COMP_CRON_1 = "del:alice:*/5 * * * *:/home/alice/x.sh:app" },
    want = OK, want_files = { [CRON_D .. "/app"] = false },
  },
  {
    name = "historical form: in a list, with a dict rule",
    files = sys_files(),
    exec = crontab("root", { stdout = "# compliance: cron-bf48c5f9657503f8\n15 3 * * * /usr/local/bin/backup.sh\n# compliance: x\n* * * * * y\n" }),
    rules = { "add:root:15 3 * * *:/usr/local/bin/backup.sh:", { name = "x", job = "y" } },
    want = OK,
  },
  {
    name = "historical form: the same string twice is one rule",
    files = sys_files(),
    exec = crontab("root", { stdout = "# compliance: cron-bf48c5f9657503f8\n15 3 * * * /usr/local/bin/backup.sh\n" }),
    env = { OSVC_COMP_CRON_1 = "add:root:15 3 * * *:/usr/local/bin/backup.sh:", OSVC_COMP_CRON_2 = "add:root:15 3 * * *:/usr/local/bin/backup.sh:" },
    want = OK,
  },
  {
    name = "historical form: add and del of the same job conflict",
    env = { OSVC_COMP_CRON_1 = "add:root:15 3 * * *:/usr/local/bin/backup.sh:", OSVC_COMP_CRON_2 = "del:root:15 3 * * *:/usr/local/bin/backup.sh:" },
    want = NOK, want_out = "is given by another rule",
  },
  { name = "historical form: invalid, no file field", rule = "add:root:15 3 * * *:/bin/true", want = NOK, want_out = "a string rule is action:user:schedule:command:file" },
  { name = "historical form: invalid action", rule = "set:root:15 3 * * *:/bin/true:", want = NOK, want_out = "must be add or del" },
  { name = "historical form: invalid schedule", rule = "add:root:15 3 * *:/bin/true:", want = NOK, want_out = "must have 5 fields" },
  { name = "historical form: invalid, empty command", rule = "add:root:15 3 * * *::", want = NOK, want_out = "the command of a string rule is empty" },
  { name = "historical form: invalid user", rule = "add:a b:15 3 * * *:/bin/true:", want = NOK, want_out = "invalid user a b" },
  { name = "historical form: invalid cron file name", rule = "add:root:15 3 * * *:/bin/true:app.cron", want = NOK, want_out = "the cron daemon ignores the other names" },
}

return obj
