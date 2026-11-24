-- cert: an X.509 certificate, of a file or presented by a TLS server,
-- verified: its validity period, names, key and signature. Check only: a
-- certificate is renewed by its issuer, not by a fix.
local text = require("text")
local args = require("args")

-- The openssl command printing what the class reads of a certificate,
-- given on its stdin. The names are printed in the RFC 2253 form, the
-- UTF-8 characters kept.
local X509 = { "openssl", "x509", "-noout", "-nameopt", "RFC2253,-esc_msb", "-subject", "-issuer", "-startdate",
  "-enddate", "-text" }

-- The protocols s_client negotiates TLS in, through -starttls.
local STARTTLS = {
  smtp = true, lmtp = true, pop3 = true, imap = true, ftp = true, xmpp = true, ["xmpp-server"] = true,
  nntp = true, sieve = true, ldap = true, postgres = true, mysql = true, irc = true,
}

local KEY_TYPES = { rsa = true, ec = true, ed25519 = true, ed448 = true, dsa = true }

-- The key types of the Public Key Algorithm lines of openssl.
local KEY_ALGOS = {
  rsaencryption = "rsa", rsassapss = "rsa", ["rsassa-pss"] = "rsa", ["id-ecpublickey"] = "ec",
  ed25519 = "ed25519", ed448 = "ed448", dsaencryption = "dsa",
}

-- The sizes of the keys whose line has no bit count.
local KEY_BITS = { ed25519 = 256, ed448 = 448 }

local MONTHS = { Jan = 1, Feb = 2, Mar = 3, Apr = 4, May = 5, Jun = 6, Jul = 7, Aug = 8, Sep = 9, Oct = 10, Nov = 11,
  Dec = 12 }

local DAY = 86400

-- The timeout of a connection to a TLS server, seconds.
local CONNECT_TIMEOUT = 30

local KNOWN = {
  path = true, chain = true, host = true, port = true, servername = true, starttls = true, verify = true,
  valid_days = true, min_days_left = true, issuer = true, issuer_regex = true, subject = true, subject_regex = true,
  san = true, key_type = true, min_key_bits = true, forbidden_signature_algorithms = true, self_signed = true,
}

local UNSUPPORTED = {
  cafile = "the trust of a server certificate (verify) is checked against the trust store of the system",
  capath = "the trust of a server certificate (verify) is checked against the trust store of the system",
  password = "a PKCS#12 bundle is not read: verify the PEM or DER certificate it was made of",
  pkcs12 = "a PKCS#12 bundle is not read: verify the PEM or DER certificate it was made of",
  renew = "a certificate is renewed by its issuer: the class verifies only",
}

-- The arguments verifying the certificate, one at least a rule.
local CHECKS = { "valid_days", "min_days_left", "issuer", "issuer_regex", "subject", "subject_regex", "san", "key_type",
  "min_key_bits", "forbidden_signature_algorithms", "self_signed", "verify" }

local obj = {
  class = "cert",
  prefix = "OSVC_COMP_CERT_",
  description = [[
* Verify an X.509 certificate: of a file (path), PEM or DER, or presented by a TLS server (host and port)
* A server is reached through openssl s_client, with SNI (servername, the host by default), or through a STARTTLS negotiation (starttls: smtp, imap, pop3, ftp, xmpp, ldap, postgres, mysql...)
* A certificate expired or not yet valid is NOK; its expiry date and the days left are logged
* valid_days (or min_days_left): NOK when the certificate expires in less than this number of days
* issuer, subject: a substring of the distinguished name, in the RFC 2253 form (CN=www.example.com,O=Example,C=FR); issuer_regex, subject_regex: a regular expression of it
* san: the names the subjectAltName must hold, DNS names compared without case; an entry may name its type: DNS:, IP:, email:, URI:
* key_type (rsa, ec, ed25519, ed448, dsa), min_key_bits (a number of bits, or one by key type as {rsa: 2048, ec: 256})
* forbidden_signature_algorithms: the signature algorithms refused, matched without case as substrings (sha1 refuses sha1WithRSAEncryption and ecdsa-with-SHA1)
* self_signed: true requires a self-signed certificate, false refuses one
* verify: the server certificate chain is trusted by the trust store of the system and names the server (host only)
* chain: the validity period, the key size and the signature of every certificate of the file, or sent by the server, are verified, the other arguments on the first certificate only; the signature of a self-signed certificate after the first is not verified
* Check only: the certificate is not changed, a fix is NOK (not fixable)
* Needs the openssl command
]],
  example = { path = "/etc/pki/tls/certs/server.pem", valid_days = 30, san = { "www.example.com" }, min_key_bits = 2048,
    forbidden_signature_algorithms = { "sha1", "md5" } },
  form = {
    desc = "A rule verifying an X.509 certificate, of a file or of a TLS server. Set path, or host and port.",
    inputs = {
      { id = "path", label = "Path", type = "string",
        help = "The certificate file, PEM (its first certificate, or all with chain) or DER." },
      { id = "host", label = "Host", type = "string",
        help = "The TLS server presenting the certificate, a name or an address." },
      { id = "port", label = "Port", type = "integer", default = 443, help = "The TCP port of the TLS server." },
      { id = "servername", label = "Server name", type = "string",
        help = "The name sent by SNI, the host by default for a host name." },
      { id = "starttls", label = "STARTTLS", type = "string",
        candidates = { "smtp", "lmtp", "pop3", "imap", "ftp", "xmpp", "xmpp-server", "nntp", "sieve", "ldap",
          "postgres", "mysql", "irc" },
        help = "The protocol negotiating TLS on a clear connection. Empty: TLS from the start." },
      { id = "verify", label = "Verify", type = "boolean", default = false,
        help = "The server certificate chain is trusted by the trust store of the system, and names the server." },
      { id = "chain", label = "Chain", type = "boolean", default = false,
        help = "Verify the validity period, the key size and the signature of every certificate of the file, or sent by the server." },
      { id = "valid_days", label = "Valid days", type = "integer",
        help = "The minimum number of days before the expiry of the certificate." },
      { id = "issuer", label = "Issuer", type = "string",
        help = "A substring of the issuer DN, as O=Let's Encrypt." },
      { id = "issuer_regex", label = "Issuer regex", type = "string",
        help = "A regular expression of the issuer DN, as ^CN=R[0-9]+,." },
      { id = "subject", label = "Subject", type = "string",
        help = "A substring of the subject DN, as CN=www.example.com." },
      { id = "subject_regex", label = "Subject regex", type = "string",
        help = "A regular expression of the subject DN." },
      { id = "san", label = "Subject alternative names", type = "list",
        help = "The names the subjectAltName must hold, as www.example.com or IP:192.0.2.10." },
      { id = "key_type", label = "Key type", type = "string", candidates = { "rsa", "ec", "ed25519", "ed448", "dsa" },
        help = "The type of the public key." },
      { id = "min_key_bits", label = "Minimum key bits", type = "integer",
        help = "The minimum size of the public key, as 2048 for rsa, 256 for ec." },
      { id = "forbidden_signature_algorithms", label = "Forbidden signature algorithms", type = "list",
        help = "The signature algorithms refused, substrings matched without case, as sha1, md5." },
      { id = "self_signed", label = "Self-signed", type = "boolean",
        help = "true: the certificate must be self-signed. false: it must not. Empty: not verified." },
    },
  },
}

-- list returns the strings of a list or of a comma-separated string, nil
-- for another value.
local function list(v)
  if type(v) == "string" then v = text.split(v, ",") end
  if type(v) ~= "table" then return nil end
  local l = {}
  for _, s in ipairs(v) do
    if type(s) ~= "string" then return nil end
    s = text.trim(s)
    if s ~= "" then l[#l + 1] = s end
  end
  return l
end

-- integer returns the non-negative integer of a number or of a string of
-- digits, nil for another value.
local function integer(v)
  if type(v) == "string" and v:match("^%s*%d+%s*$") then v = tonumber(v) end
  if type(v) ~= "number" or v < 0 or v ~= math.floor(v) then return nil end
  return v
end

-- min_bits returns the minimum key size of the rule by key type, a table
-- whose "*" entry applies to all, nil and why for an invalid value.
local function min_bits(v)
  if v == nil then return {} end
  local n = integer(v)
  if n ~= nil then
    if n == 0 then return nil, "min_key_bits must be a positive integer" end
    return { ["*"] = n }
  end
  if type(v) ~= "table" or #v > 0 then
    return nil, "min_key_bits must be a positive integer, or a dict of key types and integers"
  end
  local t = {}
  for k, b in pairs(v) do
    if not KEY_TYPES[k] then return nil, "min_key_bits: unknown key type " .. tostring(k) end
    n = integer(b)
    if n == nil or n == 0 then return nil, "min_key_bits." .. k .. " must be a positive integer" end
    t[k] = n
  end
  return t
end

local function is_ip(host) return host:find(":", 1, true) ~= nil or host:match("^[%d.]+$") ~= nil end

local function check_regex(rule, key)
  if rule[key] == nil then return end
  if type(rule[key]) ~= "string" or rule[key] == "" then return key .. " must be a regular expression" end
  local _, err = re.compile(rule[key])
  if err then return "invalid " .. key .. ": " .. tostring(err) end
end

function obj.validate(rule)
  if type(rule) ~= "table" then return "a rule is a dict" end
  local err = args.check_keys(rule, KNOWN, UNSUPPORTED)
  if err then return err end
  err = args.check_bools(rule, { "chain", "verify", "self_signed" })
  if err then return err end
  if (rule.path == nil) == (rule.host == nil) then return "set path, or host and port" end
  if rule.path ~= nil then
    if type(rule.path) ~= "string" or rule.path:sub(1, 1) ~= "/" or rule.path:find("%c") then
      return "path must be an absolute path"
    end
    for _, k in ipairs({ "port", "servername", "starttls", "verify" }) do
      if rule[k] ~= nil then return k .. " applies to a host, not to a path" end
    end
  else
    if not args.is_word(rule.host, "%w.:_-") then return "invalid host " .. tostring(rule.host) end
    if rule.port ~= nil then
      local port = integer(rule.port)
      if port == nil or port < 1 or port > 65535 then return "port must be an integer from 1 to 65535" end
    end
    if rule.servername ~= nil and not args.is_word(rule.servername, "%w._-") then
      return "invalid servername " .. tostring(rule.servername)
    end
    if rule.starttls ~= nil and not STARTTLS[rule.starttls] then
      return "unsupported starttls " .. tostring(rule.starttls) ..
          ": smtp, lmtp, pop3, imap, ftp, xmpp, xmpp-server, nntp, sieve, ldap, postgres, mysql or irc"
    end
  end
  local n = 0
  for _, k in ipairs(CHECKS) do
    if rule[k] ~= nil then n = n + 1 end
  end
  if n == 0 then
    return "nothing to verify: set valid_days, issuer, subject, san, key_type, min_key_bits, " ..
        "forbidden_signature_algorithms, self_signed or verify"
  end
  if rule.valid_days ~= nil and rule.min_days_left ~= nil then
    return "valid_days and min_days_left are the same argument: set one"
  end
  local days = rule.valid_days or rule.min_days_left
  if days ~= nil and integer(days) == nil then
    return (rule.valid_days ~= nil and "valid_days" or "min_days_left") .. " must be a non-negative integer"
  end
  for _, k in ipairs({ "issuer", "subject" }) do
    if rule[k] ~= nil and (type(rule[k]) ~= "string" or rule[k] == "") then return k .. " must be a string" end
  end
  err = check_regex(rule, "issuer_regex") or check_regex(rule, "subject_regex")
  if err then return err end
  if rule.san ~= nil then
    local l = list(rule.san)
    if l == nil or #l == 0 then return "san must be a list of names" end
    for _, s in ipairs(l) do
      if s:find("%c") then return "invalid san " .. s end
    end
  end
  if rule.key_type ~= nil and not KEY_TYPES[rule.key_type] then
    return "key_type must be rsa, ec, ed25519, ed448 or dsa"
  end
  _, err = min_bits(rule.min_key_bits)
  if err then return err end
  if rule.forbidden_signature_algorithms ~= nil then
    local l = list(rule.forbidden_signature_algorithms)
    if l == nil or #l == 0 then return "forbidden_signature_algorithms must be a list of algorithms" end
    for _, s in ipairs(l) do
      if not args.is_word(s, "%w_-") then return "invalid signature algorithm " .. s end
    end
  end
end

-- days_from_civil returns the days since 1970-01-01 of a date of the
-- proleptic Gregorian calendar.
local function days_from_civil(y, m, d)
  if m <= 2 then y = y - 1 end
  local era = math.floor(y / 400)
  local yoe = y - era * 400
  local doy = math.floor((153 * ((m + 9) % 12) + 2) / 5) + d - 1
  local doe = yoe * 365 + math.floor(yoe / 4) - math.floor(yoe / 100) + doy
  return era * 146097 + doe - 719468
end

-- parse_date returns the unix seconds and the ISO form of a date of
-- openssl: "Nov  4 12:00:00 2027 GMT", or "2027-11-04 12:00:00Z" of
-- -dateopt iso_8601. nil for another form.
local function parse_date(s)
  local mon, d, hh, mm, ss, y = s:match("^(%a%a%a)%s+(%d+)%s+(%d+):(%d+):(%d+)%s+(%d%d%d%d)")
  local m = MONTHS[mon or ""]
  if m == nil then
    y, m, d, hh, mm, ss = s:match("^(%d%d%d%d)%-(%d%d)%-(%d%d)[ T](%d%d):(%d%d):(%d%d)")
    if y == nil then return nil end
    m = tonumber(m)
  end
  y, d, hh, mm, ss = tonumber(y), tonumber(d), tonumber(hh), tonumber(mm), tonumber(ss)
  local t = days_from_civil(y, m, d) * DAY + hh * 3600 + mm * 60 + ss
  return t, string.format("%04d-%02d-%02d %02d:%02d:%02d UTC", y, m, d, hh, mm, ss)
end

-- parse returns the certificate of the output of X509: subject, issuer,
-- not_before, not_after (unix seconds, and their ISO forms), key_type,
-- key_bits, curve, sigalg, san (a list of {type, value}), skid, akid. nil
-- and why when the output lacks the validity period.
local function parse(out)
  local c = { san = {} }
  local lines = text.lines(out)
  for i, line in ipairs(lines) do
    local k, v = line:match("^(%a+)=%s*(.-)%s*$")
    if k == "subject" and c.subject == nil then
      c.subject = v
    elseif k == "issuer" and c.issuer == nil then
      c.issuer = v
    elseif k == "notBefore" then
      c.not_before, c.not_before_s = parse_date(v)
    elseif k == "notAfter" then
      c.not_after, c.not_after_s = parse_date(v)
    end
    local s = text.trim(line)
    local algo = s:match("^Public Key Algorithm:%s*(%S+)")
    if algo and c.key_algo == nil then
      c.key_algo = algo
      c.key_type = KEY_ALGOS[algo:lower()] or algo:lower()
    end
    local bits = s:match("Public%-Key:%s*%((%d+) bit%)")
    if bits and c.key_bits == nil then c.key_bits = tonumber(bits) end
    local nist = s:match("^NIST CURVE:%s*(%S+)")
    if nist then c.curve = nist end
    local oid = s:match("^ASN1 OID:%s*(%S+)")
    if oid and c.curve == nil then c.curve = oid end
    local sig = s:match("^Signature Algorithm:%s*(%S+)")
    if sig and c.sigalg == nil then c.sigalg = sig end
    local next = text.trim(lines[i + 1] or "")
    if s:match("^X509v3 Subject Alternative Name:") then
      for _, e in ipairs(text.split(next, ",")) do
        local t, val = text.trim(e):match("^([^:]+):(.*)$")
        if t then c.san[#c.san + 1] = { type = t, value = val } end
      end
    elseif s:match("^X509v3 Subject Key Identifier:") then
      c.skid = next
    elseif s:match("^X509v3 Authority Key Identifier:") then
      c.akid = (next:gsub("^keyid:", ""))
    end
  end
  if c.key_bits == nil then c.key_bits = KEY_BITS[c.key_type or ""] end
  if c.not_before == nil or c.not_after == nil then return nil, "no validity period in the openssl output" end
  return c
end

-- self_signed returns whether the certificate is issued by itself: the
-- same issuer and subject, and the same key identifiers when it has both.
local function self_signed(c)
  if c.subject == nil or c.subject ~= c.issuer then return false end
  if c.skid and c.akid and c.skid ~= "" and c.akid ~= "" then return c.skid == c.akid end
  return true
end

local function output(r)
  local l = {}
  for _, line in ipairs(text.lines(text.trim(r.stderr .. "\n" .. r.stdout))) do
    if line ~= "" and not line:match("^depth=") and not line:match("^verify ") then l[#l + 1] = line end
    if #l == 3 then break end
  end
  return table.concat(l, "; ")
end

-- pem_blocks returns the PEM certificate blocks of s, in their order.
local function pem_blocks(s)
  local l, pos = {}, 1
  while true do
    local i, j, label = s:find("%-%-%-%-%-BEGIN ([%u ]-CERTIFICATE)%-%-%-%-%-", pos)
    if i == nil then return l end
    local _, e = s:find("-----END " .. label .. "-----", j + 1, true)
    if e == nil then return l end
    l[#l + 1] = s:sub(i, e) .. "\n"
    pos = e + 1
  end
end

local function has_openssl()
  if cmd.which("openssl") ~= nil then return true end
  log.err("openssl is not installed: install the openssl package")
  return false
end

-- decode returns the certificate of the PEM or DER data, nil on failure.
local function decode(data, der, label)
  local argv = {}
  for _, a in ipairs(X509) do argv[#argv + 1] = a end
  if der then
    argv[#argv + 1] = "-inform"
    argv[#argv + 1] = "DER"
  end
  local r = cmd.read(argv, { stdin = data })
  if r.rc ~= 0 then
    log.err("can't read %s: %s", label, output(r))
    return nil
  end
  local c, err = parse(r.stdout)
  if c == nil then log.err("can't read %s: %s", label, err) end
  return c
end

-- target returns the name of the certificate source, for the logs.
local function target(rule)
  if rule.path then return rule.path end
  local port = integer(rule.port) or 443
  if rule.host:find(":", 1, true) then return "[" .. rule.host .. "]:" .. port end
  return rule.host .. ":" .. port
end

-- from_file returns the PEM blocks, or the DER data, of the file, and
-- whether it is DER; nil when the file holds no certificate.
local function from_file(rule)
  local data, err = fs.read(rule.path)
  if data == nil then
    log.err("can't read %s: %s", rule.path, tostring(err))
    return nil
  end
  local blocks = pem_blocks(data)
  if #blocks > 0 then return blocks, false end
  if data:byte(1) == 0x30 then return { data }, true end
  log.err("%s holds no certificate, PEM nor DER", rule.path)
  return nil
end

-- from_server returns the PEM blocks the server sends, and the s_client
-- output; nil when none.
local function from_server(rule)
  local hostport = target(rule)
  local name = rule.servername
  if name == nil and not is_ip(rule.host) then name = rule.host end
  local argv = { "openssl", "s_client", "-connect", hostport }
  if name then
    argv[#argv + 1] = "-servername"
    argv[#argv + 1] = name
  end
  if rule.starttls then
    argv[#argv + 1] = "-starttls"
    argv[#argv + 1] = rule.starttls
  end
  if args.bool(rule.verify) then
    if name then
      argv[#argv + 1] = "-verify_hostname"
      argv[#argv + 1] = name
    else
      argv[#argv + 1] = "-verify_ip"
      argv[#argv + 1] = rule.host
    end
  end
  argv[#argv + 1] = "-showcerts"
  local r = cmd.read(argv, { stdin = "", timeout = CONNECT_TIMEOUT })
  local blocks = pem_blocks(r.stdout)
  if #blocks == 0 then
    log.err("can't get the certificate of %s: %s", hostport, output(r))
    return nil
  end
  return blocks, r.stdout
end

-- check_period verifies the validity period of the certificate, the
-- minimum days left of the rule.
local function check_period(rule, c, label)
  local now = sys.time()
  local left = c.not_after - now
  local days = math.floor(left / DAY)
  if now < c.not_before then
    log.err("%s is not valid before %s", label, c.not_before_s)
    return NOK
  end
  if left <= 0 then
    log.err("%s expired on %s, %d days ago", label, c.not_after_s, math.floor(-left / DAY))
    return NOK
  end
  local min = integer(rule.valid_days or rule.min_days_left)
  if min ~= nil and left < min * DAY then
    log.err("%s expires on %s, in %d days, less than %d", label, c.not_after_s, days, min)
    return NOK
  end
  log.info("%s expires on %s, in %d days", label, c.not_after_s, days)
  return OK
end

local function check_key(rule, c, label, mins)
  local ret = OK
  local kt = c.key_type or "unknown"
  local desc = kt .. (c.key_bits and (" " .. c.key_bits .. " bits") or "") .. (c.curve and (" " .. c.curve) or "")
  local min = mins[kt] or mins["*"]
  if min ~= nil then
    if c.key_bits == nil then
      log.err("%s: the size of its %s key is unknown, minimum %d bits", label, kt, min)
      ret = NOK
    elseif c.key_bits < min then
      log.err("%s has a %s key, less than %d bits", label, desc, min)
      ret = NOK
    else
      log.info("%s has a %s key, %d bits at least", label, desc, min)
    end
  end
  return ret, desc
end

local function check_signature(c, label, forbidden)
  if forbidden == nil then return OK end
  local sig = (c.sigalg or ""):lower()
  for _, f in ipairs(forbidden) do
    if sig:find(f:lower(), 1, true) then
      log.err("%s is signed with %s, forbidden", label, c.sigalg)
      return NOK
    end
  end
  log.info("%s is signed with %s, allowed", label, tostring(c.sigalg))
  return OK
end

local function dn_match(rule, c, key, label)
  local dn = c[key]
  local ret = OK
  if rule[key] ~= nil then
    if dn ~= nil and dn:find(rule[key], 1, true) then
      log.info("%s %s %s holds %s", label, key, dn, rule[key])
    else
      log.err("%s %s %s does not hold %s", label, key, tostring(dn), rule[key])
      ret = NOK
    end
  end
  local pattern = rule[key .. "_regex"]
  if pattern ~= nil then
    if dn ~= nil and re.match(pattern, dn) then
      log.info("%s %s %s matches %s", label, key, dn, pattern)
    else
      log.err("%s %s %s does not match %s", label, key, tostring(dn), pattern)
      ret = NOK
    end
  end
  return ret
end

-- The types of the subjectAltName entries, as a rule names them, and as
-- openssl prints them.
local SAN_TYPES = { dns = "DNS", ip = "IP Address", ["ip address"] = "IP Address", email = "email", uri = "URI" }

-- san_has returns whether the subjectAltName holds the name of the rule:
-- "www.example.com" any entry, "DNS:www.example.com" a DNS entry.
local function san_has(san, want)
  local typ, value = want:match("^(%a[%a ]*):(.+)$")
  typ = typ and SAN_TYPES[typ:lower()]
  if typ == nil then value = want end
  for _, e in ipairs(san) do
    if (typ == nil or e.type == typ) and e.value:lower() == value:lower() then return true end
  end
  return false
end

local function check_san(rule, c, label)
  if rule.san == nil then return OK end
  local have = {}
  for _, e in ipairs(c.san) do have[#have + 1] = e.type .. ":" .. e.value end
  local ret = OK
  for _, want in ipairs(list(rule.san)) do
    if san_has(c.san, want) then
      log.info("%s subjectAltName holds %s", label, want)
    else
      log.err("%s subjectAltName does not hold %s (%s)", label, want,
        #have > 0 and table.concat(have, ", ") or "no subjectAltName")
      ret = NOK
    end
  end
  return ret
end

local function check_verify(rule, out, label)
  if not args.bool(rule.verify) then return OK end
  local code, msg = out:match("Verify return code: (%d+) %(([^)]*)%)")
  if code == nil then
    log.err("%s: no verification result in the openssl output", label)
    return NOK
  end
  if code ~= "0" then
    log.err("%s is not trusted: %s (%s)", label, msg, code)
    return NOK
  end
  log.info("%s is trusted and names the server", label)
  return OK
end

function obj.check(rule)
  if not has_openssl() then return NOK end
  local blocks, der, out
  if rule.path then
    blocks, der = from_file(rule)
  else
    blocks, out = from_server(rule)
  end
  if blocks == nil then return NOK end
  local name = target(rule)
  local chain = args.bool(rule.chain) == true
  local mins = min_bits(rule.min_key_bits)
  local forbidden = rule.forbidden_signature_algorithms and list(rule.forbidden_signature_algorithms)
  local n = chain and #blocks or 1
  local ret = OK
  for i = 1, n do
    local label = i == 1 and ("the certificate of " .. name) or string.format("certificate %d of %s", i, name)
    local c = decode(blocks[i], der, label)
    if c == nil then return NOK end
    if i > 1 then label = label .. " (" .. tostring(c.subject) .. ")" end
    if i == 1 then log.info("%s: subject %s, issuer %s", label, tostring(c.subject), tostring(c.issuer)) end
    local function merge(r) if r == NOK then ret = NOK end end
    merge(check_period(rule, c, label))
    local r, desc = check_key(rule, c, label, mins)
    merge(r)
    local ss = self_signed(c)
    if i == 1 or not ss then merge(check_signature(c, label, forbidden)) end
    if i == 1 then
      merge(dn_match(rule, c, "subject", label))
      merge(dn_match(rule, c, "issuer", label))
      merge(check_san(rule, c, label))
      if rule.key_type ~= nil then
        if c.key_type == rule.key_type then
          log.info("%s has a %s key", label, desc)
        else
          log.err("%s has a %s key, not %s", label, desc, rule.key_type)
          ret = NOK
        end
      end
      local want_ss = args.bool(rule.self_signed)
      if want_ss ~= nil then
        if ss == want_ss then
          log.info("%s is %sself-signed, on target", label, ss and "" or "not ")
        else
          log.err("%s is %sself-signed", label, ss and "" or "not ")
          ret = NOK
        end
      end
      if out then merge(check_verify(rule, out, label)) end
    end
  end
  return ret
end

-- The tests. The x509 outputs are those of openssl 3.x, the public key and
-- signature dumps cut; some of openssl 1.1.1.

local CMD = table.concat(X509, " ")
local CMD_DER = CMD .. " -inform DER"
local NOW = 1767268800 -- 2026-01-01 12:00:00 UTC

local function pem(body) return "-----BEGIN CERTIFICATE-----\n" .. body .. "\n-----END CERTIFICATE-----\n" end

local LEAF_PEM = pem("MIICLEAFwww")
local CA_PEM = pem("MIIDROOTca")
local OLD_PEM = pem("MIIBOLDsha1")
local ED_PEM = pem("MIIBED25519")

-- x509 returns an output of openssl 3.x for a certificate.
local function x509(c)
  local l = {
    "subject=" .. c.subject,
    "issuer=" .. (c.issuer or c.subject),
    "notBefore=" .. c.nb,
    "notAfter=" .. c.na,
    "Certificate:",
    "    Data:",
    "        Version: 3 (0x2)",
    "        Serial Number:",
    "            02:23:47:f3:26:ba:8b:9f:a9:e6:e1:e6:39:6c:3e:4e:0c:bb:f7:89",
    "        Signature Algorithm: " .. (c.sig or "sha256WithRSAEncryption"),
    "        Issuer: " .. (c.issuer or c.subject),
    "        Validity",
    "            Not Before: " .. c.nb,
    "            Not After : " .. c.na,
    "        Subject: " .. c.subject,
    "        Subject Public Key Info:",
  }
  for _, s in ipairs(c.key) do l[#l + 1] = s end
  l[#l + 1] = "        X509v3 extensions:"
  if c.san then
    l[#l + 1] = "            X509v3 Subject Alternative Name: "
    l[#l + 1] = "                " .. c.san
  end
  l[#l + 1] = "            X509v3 Subject Key Identifier: "
  l[#l + 1] = "                " .. (c.skid or "8C:70:65:E0:60:2D:D6:27:71:CC:D2:44:71:AD:C5:4B:8C:B2:CA:49")
  l[#l + 1] = "            X509v3 Authority Key Identifier: "
  l[#l + 1] = "                " .. (c.akid or "D0:04:8C:DA:7D:D4:BB:D3:3C:F8:43:96:E0:95:1E:32:88:C1:5E:7A")
  l[#l + 1] = "    Signature Algorithm: " .. (c.sig or "sha256WithRSAEncryption")
  l[#l + 1] = "    Signature Value:"
  l[#l + 1] = "        9e:6e:52:1d:46:77:8b:fa:a1:14:3d:b9:b5:09:79:38:a7:fe:"
  return table.concat(l, "\n") .. "\n"
end

local KEY_EC = {
  "            Public Key Algorithm: id-ecPublicKey",
  "                Public-Key: (256 bit)",
  "                pub:",
  "                    04:e5:7c:15:54:39:73:54:14:02:ec:dc:93:ee:a5:",
  "                ASN1 OID: prime256v1",
  "                NIST CURVE: P-256",
}
local function key_rsa(bits)
  return {
    "            Public Key Algorithm: rsaEncryption",
    "                Public-Key: (" .. bits .. " bit)",
    "                Modulus:",
    "                    00:c5:6c:26:a3:69:ee:1b:9c:e1:7b:4c:04:82:88:",
    "                Exponent: 65537 (0x10001)",
  }
end
local KEY_ED = {
  "            Public Key Algorithm: ED25519",
  "                ED25519 Public-Key:",
  "                pub:",
  "                    6f:6b:10:7f:92:ba:78:ab:ac:22:fc:a3:c5:42:29:",
}

-- The leaf of a private CA: EC P-256, expires 2026-01-31 12:00, 30 days
-- after NOW.
local LEAF = x509({
  subject = "CN=www.example.com,O=Example,C=FR", issuer = "CN=Example Root CA,O=Example CA,C=FR",
  nb = "Jan  1 00:00:00 2026 GMT", na = "Jan 31 12:00:00 2026 GMT", key = KEY_EC,
  san = "DNS:www.example.com, DNS:example.com, IP Address:192.0.2.10",
})
-- The self-signed root of the private CA: RSA 2048, expires in 2036.
local CA = x509({
  subject = "CN=Example Root CA,O=Example CA,C=FR", nb = "Jan  1 00:00:00 2026 GMT", na = "Jan  1 00:00:00 2036 GMT",
  key = key_rsa(2048), skid = "D0:04:8C:DA:7D:D4:BB:D3:3C:F8:43:96:E0:95:1E:32:88:C1:5E:7A",
})
-- A self-signed RSA 1024 SHA1 certificate, expired in 2021.
local OLD = x509({
  subject = "CN=old.example.com", nb = "Jan  1 00:00:00 2020 GMT", na = "Jan  1 00:00:00 2021 GMT",
  key = key_rsa(1024), sig = "sha1WithRSAEncryption",
  skid = "15:D8:69:E6:3B:7A:2D:DB:14:DF:9E:1E:BA:20:9C:DA:99:BB:45:94",
  akid = "15:D8:69:E6:3B:7A:2D:DB:14:DF:9E:1E:BA:20:9C:DA:99:BB:45:94",
})
-- A self-signed ED25519 certificate, valid from 2027.
local ED = x509({
  subject = "CN=ed.example.com", nb = "Jan  1 00:00:00 2027 GMT", na = "Jan  1 00:00:00 2028 GMT", key = KEY_ED,
  sig = "ED25519", skid = "5B:0B:EC:FC:80:A9:62:2C:02:D8:08:20:71:55:E3:74:08:A7:06:4E",
  akid = "5B:0B:EC:FC:80:A9:62:2C:02:D8:08:20:71:55:E3:74:08:A7:06:4E",
})
-- An output of openssl 1.1.1: "RSA Public-Key", keyid: of the authority
-- key identifier, no "Signature Value:".
local V111 = [[
subject=CN=mail.example.org
issuer=C=US,O=Let's Encrypt,CN=R3
notBefore=Dec  2 08:15:03 2025 GMT
notAfter=Mar  2 08:15:02 2026 GMT
Certificate:
    Data:
        Version: 3 (0x2)
        Serial Number:
            04:1b:7e:6a:2c:55:1f:a0:3c:8d:11:9e:52:aa:41:07:c8:93
        Signature Algorithm: sha256WithRSAEncryption
        Issuer: C=US,O=Let's Encrypt,CN=R3
        Validity
            Not Before: Dec  2 08:15:03 2025 GMT
            Not After : Mar  2 08:15:02 2026 GMT
        Subject: CN=mail.example.org
        Subject Public Key Info:
            Public Key Algorithm: rsaEncryption
                RSA Public-Key: (4096 bit)
                Modulus:
                    00:b3:21:9c:5d:0e:7a:43:61:9f:2e:88:c0:15:7d:
                Exponent: 65537 (0x10001)
        X509v3 extensions:
            X509v3 Key Usage: critical
                Digital Signature, Key Encipherment
            X509v3 Subject Key Identifier:
                3A:91:7C:05:61:B2:2E:9D:04:F7:6E:A8:13:5C:20:47:0B:91:EE:D4
            X509v3 Authority Key Identifier:
                keyid:14:2E:B3:17:B7:58:56:CB:AE:50:09:40:E6:1F:AF:9D:8B:14:C2:C6

            X509v3 Subject Alternative Name: critical
                DNS:mail.example.org, DNS:smtp.example.org
    Signature Algorithm: sha256WithRSAEncryption
         5a:0f:22:a1:7c:3d:91:4e:b0:66:18:2f:d3:7a:90:c4:21:5e:
]]

-- An s_client output of openssl 3.x: the leaf, then the root.
local function sclient(certs, verify)
  return "CONNECTED(00000003)\n---\nCertificate chain\n" ..
      " 0 s:CN=www.example.com, O=Example, C=FR\n   i:C=FR, O=Example CA, CN=Example Root CA\n" ..
      "   a:PKEY: EC, (prime256v1); sigalg: sha256WithRSAEncryption\n" ..
      "   v:NotBefore: Jan  1 00:00:00 2026 GMT; NotAfter: Jan 31 12:00:00 2026 GMT\n" .. certs ..
      "---\nServer certificate\nsubject=CN=www.example.com, O=Example, C=FR\n" ..
      "issuer=C=FR, O=Example CA, CN=Example Root CA\n---\nNo client certificate CA names sent\n" ..
      "Peer signing digest: SHA256\nPeer signature type: ecdsa_secp256r1_sha256\n---\n" ..
      "SSL handshake has read 2310 bytes and written 393 bytes\nVerification: OK\n---\n" ..
      "New, TLSv1.3, Cipher is TLS_AES_256_GCM_SHA384\nProtocol: TLSv1.3\n" ..
      "Verify return code: " .. (verify or "0 (ok)") .. "\n---\n"
end

local SC = "openssl s_client -connect www.example.com:443 -servername www.example.com -showcerts"

obj.tests = {
  -- a file
  {
    name = "a PEM file, 30 days left, more than 20 wanted",
    now = NOW, files = { ["/etc/ssl/www.pem"] = LEAF_PEM }, exec = { [CMD] = { stdout = LEAF } },
    rule = { path = "/etc/ssl/www.pem", valid_days = 20 }, want = OK,
    want_out = { "subject CN=www.example.com,O=Example,C=FR, issuer CN=Example Root CA",
      "expires on 2026-01-31 12:00:00 UTC, in 30 days" },
    want_stdin = { [CMD] = LEAF_PEM },
  },
  {
    name = "expires in less than the days wanted",
    now = NOW, files = { ["/etc/ssl/www.pem"] = LEAF_PEM }, exec = { [CMD] = { stdout = LEAF } },
    rule = { path = "/etc/ssl/www.pem", valid_days = 31 }, want = NOK,
    want_out = "expires on 2026-01-31 12:00:00 UTC, in 30 days, less than 31",
  },
  {
    name = "min_days_left, the alias of valid_days, as a string",
    now = NOW, files = { ["/etc/ssl/www.pem"] = LEAF_PEM }, exec = { [CMD] = { stdout = LEAF } },
    rule = { path = "/etc/ssl/www.pem", min_days_left = "45" }, want = NOK, want_out = "less than 45",
  },
  {
    name = "expires within the day: 0 days left, valid",
    now = 1769860800 - 3600, files = { ["/etc/ssl/www.pem"] = LEAF_PEM }, exec = { [CMD] = { stdout = LEAF } },
    rule = { path = "/etc/ssl/www.pem", valid_days = 0 }, want = OK, want_out = "in 0 days",
  },
  {
    name = "expired",
    now = NOW, files = { ["/etc/ssl/old.pem"] = OLD_PEM }, exec = { [CMD] = { stdout = OLD } },
    rule = { path = "/etc/ssl/old.pem", self_signed = true }, want = NOK,
    want_out = "expired on 2021-01-01 00:00:00 UTC, 1826 days ago",
  },
  {
    name = "expired at the second",
    now = 1769860800, files = { ["/etc/ssl/www.pem"] = LEAF_PEM }, exec = { [CMD] = { stdout = LEAF } },
    rule = { path = "/etc/ssl/www.pem", subject = "CN=www" }, want = NOK, want_out = "expired on 2026-01-31",
  },
  {
    name = "not yet valid",
    now = NOW, files = { ["/etc/ssl/ed.pem"] = ED_PEM }, exec = { [CMD] = { stdout = ED } },
    rule = { path = "/etc/ssl/ed.pem", key_type = "ed25519" }, want = NOK,
    want_out = { "is not valid before 2027-01-01 00:00:00 UTC", "has a ed25519 256 bits key" },
  },
  {
    name = "ed25519, valid in 2027, 256 bits",
    now = 1798761600 + DAY, files = { ["/etc/ssl/ed.pem"] = ED_PEM }, exec = { [CMD] = { stdout = ED } },
    rule = { path = "/etc/ssl/ed.pem", key_type = "ed25519", min_key_bits = 256, self_signed = true }, want = OK,
    want_out = "expires on 2028-01-01 00:00:00 UTC, in 364 days",
  },
  {
    name = "an openssl 1.1.1 output",
    now = NOW, files = { ["/etc/ssl/mail.pem"] = pem("MIIGmail") }, exec = { [CMD] = { stdout = V111 } },
    rule = { path = "/etc/ssl/mail.pem", valid_days = 30, issuer = "O=Let's Encrypt", key_type = "rsa",
      min_key_bits = 4096, san = "mail.example.org, DNS:smtp.example.org", self_signed = false },
    want = OK, want_out = { "expires on 2026-03-02 08:15:02 UTC, in 59 days", "has a rsa 4096 bits key" },
  },
  {
    name = "an ISO 8601 date of -dateopt iso_8601",
    now = NOW, files = { ["/etc/ssl/www.pem"] = LEAF_PEM },
    exec = { [CMD] = { stdout = LEAF:gsub("notAfter=Jan 31 12:00:00 2026 GMT", "notAfter=2026-01-31 12:00:00Z") } },
    rule = { path = "/etc/ssl/www.pem", valid_days = 30 }, want = OK, want_out = "in 30 days",
  },
  {
    name = "a leap year date: 2028-02-29",
    now = NOW, files = { ["/etc/ssl/www.pem"] = LEAF_PEM },
    exec = { [CMD] = { stdout = LEAF:gsub("notAfter=Jan 31 12:00:00 2026 GMT", "notAfter=Feb 29 12:00:00 2028 GMT") } },
    rule = { path = "/etc/ssl/www.pem", valid_days = 789 }, want = OK,
    want_out = "expires on 2028-02-29 12:00:00 UTC, in 789 days",
  },
  {
    name = "the subject and the issuer, substrings and regular expressions",
    now = NOW, files = { ["/etc/ssl/www.pem"] = LEAF_PEM }, exec = { [CMD] = { stdout = LEAF } },
    rule = { path = "/etc/ssl/www.pem", subject = "CN=www.example.com", subject_regex = "^CN=www\\.example\\.com,",
      issuer = "O=Example CA", issuer_regex = "CN=Example Root CA" }, want = OK,
    want_out = { "subject CN=www.example.com,O=Example,C=FR holds CN=www.example.com", "matches ^CN=www" },
  },
  {
    name = "another issuer",
    now = NOW, files = { ["/etc/ssl/www.pem"] = LEAF_PEM }, exec = { [CMD] = { stdout = LEAF } },
    rule = { path = "/etc/ssl/www.pem", issuer = "O=Let's Encrypt" }, want = NOK,
    want_out = "issuer CN=Example Root CA,O=Example CA,C=FR does not hold O=Let's Encrypt",
  },
  {
    name = "the subject does not match the regular expression",
    now = NOW, files = { ["/etc/ssl/www.pem"] = LEAF_PEM }, exec = { [CMD] = { stdout = LEAF } },
    rule = { path = "/etc/ssl/www.pem", subject_regex = "^CN=mail\\." }, want = NOK,
    want_out = "does not match ^CN=mail",
  },
  {
    name = "the subjectAltName holds the names, without case, typed or not",
    now = NOW, files = { ["/etc/ssl/www.pem"] = LEAF_PEM }, exec = { [CMD] = { stdout = LEAF } },
    rule = { path = "/etc/ssl/www.pem", san = { "WWW.example.com", "DNS:example.com", "IP:192.0.2.10", "192.0.2.10" } },
    want = OK, want_out = "subjectAltName holds IP:192.0.2.10",
  },
  {
    name = "a name missing of the subjectAltName",
    now = NOW, files = { ["/etc/ssl/www.pem"] = LEAF_PEM }, exec = { [CMD] = { stdout = LEAF } },
    rule = { path = "/etc/ssl/www.pem", san = { "www.example.com", "api.example.com" } }, want = NOK,
    want_out = "subjectAltName does not hold api.example.com (DNS:www.example.com, DNS:example.com, IP Address:192.0.2.10)",
  },
  {
    name = "an address is not a DNS entry",
    now = NOW, files = { ["/etc/ssl/www.pem"] = LEAF_PEM }, exec = { [CMD] = { stdout = LEAF } },
    rule = { path = "/etc/ssl/www.pem", san = "DNS:192.0.2.10" }, want = NOK, want_out = "does not hold DNS:192.0.2.10",
  },
  {
    name = "no subjectAltName",
    now = NOW, files = { ["/etc/ssl/old.pem"] = OLD_PEM },
    exec = { [CMD] = { stdout = OLD:gsub("Jan  1 00:00:00 2021", "Jan  1 00:00:00 2031") } },
    rule = { path = "/etc/ssl/old.pem", san = "old.example.com" }, want = NOK, want_out = "(no subjectAltName)",
  },
  {
    name = "an EC key, rsa wanted",
    now = NOW, files = { ["/etc/ssl/www.pem"] = LEAF_PEM }, exec = { [CMD] = { stdout = LEAF } },
    rule = { path = "/etc/ssl/www.pem", key_type = "rsa" }, want = NOK,
    want_out = "has a ec 256 bits P-256 key, not rsa",
  },
  {
    name = "an EC key, ec 256 bits wanted",
    now = NOW, files = { ["/etc/ssl/www.pem"] = LEAF_PEM }, exec = { [CMD] = { stdout = LEAF } },
    rule = { path = "/etc/ssl/www.pem", key_type = "ec", min_key_bits = 256 }, want = OK,
    want_out = "has a ec 256 bits P-256 key, 256 bits at least",
  },
  {
    name = "min_key_bits 2048 for all: an EC 256 key is NOK",
    now = NOW, files = { ["/etc/ssl/www.pem"] = LEAF_PEM }, exec = { [CMD] = { stdout = LEAF } },
    rule = { path = "/etc/ssl/www.pem", min_key_bits = 2048 }, want = NOK, want_out = "less than 2048 bits",
  },
  {
    name = "min_key_bits by key type",
    now = NOW, files = { ["/etc/ssl/www.pem"] = LEAF_PEM }, exec = { [CMD] = { stdout = LEAF } },
    rule = { path = "/etc/ssl/www.pem", min_key_bits = { rsa = 2048, ec = 256 } }, want = OK,
  },
  {
    name = "an RSA 1024 key, 2048 wanted, and a SHA1 signature",
    now = 1590000000, files = { ["/etc/ssl/old.pem"] = OLD_PEM }, exec = { [CMD] = { stdout = OLD } },
    rule = { path = "/etc/ssl/old.pem", key_type = "rsa", min_key_bits = { rsa = 2048 },
      forbidden_signature_algorithms = { "sha1", "md5" } }, want = NOK,
    want_out = { "has a rsa 1024 bits key, less than 2048 bits", "is signed with sha1WithRSAEncryption, forbidden" },
  },
  {
    name = "a SHA256 signature allowed, the forbidden list as a string",
    now = NOW, files = { ["/etc/ssl/www.pem"] = LEAF_PEM }, exec = { [CMD] = { stdout = LEAF } },
    rule = { path = "/etc/ssl/www.pem", forbidden_signature_algorithms = "SHA1, md5WithRSAEncryption" }, want = OK,
    want_out = "is signed with sha256WithRSAEncryption, allowed",
  },
  {
    name = "self-signed refused",
    now = 1590000000, files = { ["/etc/ssl/old.pem"] = OLD_PEM }, exec = { [CMD] = { stdout = OLD } },
    rule = { path = "/etc/ssl/old.pem", self_signed = "no" }, want = NOK,
    want_out = "the certificate of /etc/ssl/old.pem is self-signed",
  },
  {
    name = "self-signed required, a leaf is not",
    now = NOW, files = { ["/etc/ssl/www.pem"] = LEAF_PEM }, exec = { [CMD] = { stdout = LEAF } },
    rule = { path = "/etc/ssl/www.pem", self_signed = true }, want = NOK, want_out = "is not self-signed",
  },
  {
    name = "the same names, other key identifiers: not self-signed",
    now = NOW, files = { ["/etc/ssl/x.pem"] = OLD_PEM },
    exec = { [CMD] = { stdout = x509({ subject = "CN=x", nb = "Jan  1 00:00:00 2025 GMT", na = "Jan  1 00:00:00 2027 GMT",
      key = key_rsa(2048) }) } },
    rule = { path = "/etc/ssl/x.pem", self_signed = false }, want = OK, want_out = "is not self-signed, on target",
  },
  {
    name = "the first certificate of a PEM file only, by default",
    now = NOW, files = { ["/etc/ssl/full.pem"] = LEAF_PEM .. CA_PEM }, exec = { [CMD] = { stdout = LEAF } },
    rule = { path = "/etc/ssl/full.pem", valid_days = 7 }, want = OK,
    want_stdin = { [CMD] = LEAF_PEM }, want_out = "in 30 days",
  },
  {
    name = "chain: every certificate of the file",
    now = NOW,
    files = { ["/etc/ssl/full.pem"] = "-----BEGIN PRIVATE KEY-----\nMIGk\n-----END PRIVATE KEY-----\n" .. LEAF_PEM ..
        "subject=CN=Example Root CA\n" .. CA_PEM },
    exec = { [CMD] = { { stdout = LEAF }, { stdout = CA } } },
    rule = { path = "/etc/ssl/full.pem", chain = true, valid_days = 7, min_key_bits = { rsa = 2048, ec = 256 } },
    want = OK, want_ran = { CMD, CMD },
    want_out = { "certificate 2 of /etc/ssl/full.pem (CN=Example Root CA,O=Example CA,C=FR) expires on 2036-01-01" },
  },
  {
    name = "chain: a certificate of the chain expires soon",
    now = NOW, files = { ["/etc/ssl/full.pem"] = CA_PEM .. LEAF_PEM },
    exec = { [CMD] = { { stdout = CA }, { stdout = LEAF } } },
    rule = { path = "/etc/ssl/full.pem", chain = true, valid_days = 60, subject = "CN=Example Root CA" },
    want = NOK, want_out = "certificate 2 of /etc/ssl/full.pem (CN=www.example.com,O=Example,C=FR) expires on 2026-01-31",
  },
  {
    name = "chain: the signature of a self-signed root is not verified",
    now = 1578500000, files = { ["/etc/ssl/full.pem"] = LEAF_PEM .. OLD_PEM },
    exec = { [CMD] = { { stdout = LEAF:gsub("2026", "2020") }, { stdout = OLD } } },
    rule = { path = "/etc/ssl/full.pem", chain = true, forbidden_signature_algorithms = "sha1" }, want = OK,
  },
  {
    name = "a TRUSTED CERTIFICATE block",
    now = NOW,
    files = { ["/etc/ssl/t.pem"] = "-----BEGIN TRUSTED CERTIFICATE-----\nMIIx\n-----END TRUSTED CERTIFICATE-----\n" },
    exec = { [CMD] = { stdout = CA } },
    rule = { path = "/etc/ssl/t.pem", self_signed = true }, want = OK,
    want_stdin = { [CMD] = "-----BEGIN TRUSTED CERTIFICATE-----\nMIIx\n-----END TRUSTED CERTIFICATE-----\n" },
  },
  {
    name = "a DER file",
    now = NOW, files = { ["/etc/ssl/www.der"] = "\48\130\2\44\48\130" }, exec = { [CMD_DER] = { stdout = LEAF } },
    rule = { path = "/etc/ssl/www.der", key_type = "ec" }, want = OK,
    want_stdin = { [CMD_DER] = "\48\130\2\44\48\130" }, want_ran = { CMD_DER },
  },
  {
    name = "a file holding no certificate",
    now = NOW, files = { ["/etc/ssl/key.pem"] = "-----BEGIN PRIVATE KEY-----\nMIGk\n-----END PRIVATE KEY-----\n" },
    exec = { [CMD] = { stdout = LEAF } },
    rule = { path = "/etc/ssl/key.pem", valid_days = 1 }, want = NOK,
    want_out = "/etc/ssl/key.pem holds no certificate, PEM nor DER", want_not_ran = { "openssl" },
  },
  {
    name = "a missing file",
    exec = { [CMD] = { stdout = LEAF } },
    rule = { path = "/etc/ssl/none.pem", valid_days = 1 }, want = NOK, want_out = "can't read /etc/ssl/none.pem",
  },
  {
    name = "a corrupted certificate",
    files = { ["/etc/ssl/bad.pem"] = pem("garbage") },
    exec = { [CMD] = { rc = 1, stderr = "Could not read certificate from <stdin>\n" ..
        "40F7A2B1E37F0000:error:1608010C:STORE routines:ossl_store_handle_load_result:unsupported:../crypto/store/store_result.c:151:\n" ..
        "Unable to load certificate\n" } },
    rule = { path = "/etc/ssl/bad.pem", valid_days = 1 }, want = NOK,
    want_out = "can't read the certificate of /etc/ssl/bad.pem: Could not read certificate from <stdin>",
  },
  {
    name = "an output without validity period",
    files = { ["/etc/ssl/www.pem"] = LEAF_PEM }, exec = { [CMD] = { stdout = "subject=CN=x\n" } },
    rule = { path = "/etc/ssl/www.pem", valid_days = 1 }, want = NOK, want_out = "no validity period",
  },
  {
    name = "openssl is not installed",
    files = { ["/etc/ssl/www.pem"] = LEAF_PEM }, paths = { openssl = "" },
    rule = { path = "/etc/ssl/www.pem", valid_days = 1 }, want = NOK,
    want_out = "openssl is not installed: install the openssl package", want_not_ran = { "openssl" },
  },
  -- a server
  {
    name = "a server, its leaf certificate",
    now = NOW, exec = { [SC] = { stdout = sclient(LEAF_PEM .. CA_PEM) }, [CMD] = { stdout = LEAF } },
    rule = { host = "www.example.com", valid_days = 14, san = "www.example.com" }, want = OK,
    want_ran = { SC, CMD }, want_stdin = { [SC] = "", [CMD] = LEAF_PEM },
    want_out = "the certificate of www.example.com:443 expires on 2026-01-31 12:00:00 UTC, in 30 days",
  },
  {
    name = "a server, its chain",
    now = NOW, exec = { [SC] = { stdout = sclient(LEAF_PEM .. CA_PEM) }, [CMD] = { { stdout = LEAF }, { stdout = CA } } },
    rule = { host = "www.example.com", port = 443, chain = true, valid_days = 60 }, want = NOK,
    want_out = { "the certificate of www.example.com:443 expires on 2026-01-31 12:00:00 UTC, in 30 days, less than 60",
      "certificate 2 of www.example.com:443 (CN=Example Root CA,O=Example CA,C=FR) expires on 2036" },
  },
  {
    name = "a server by address, another port, SNI given, STARTTLS",
    now = NOW,
    exec = {
      ["openssl s_client -connect 192.0.2.25:587 -servername mail.example.org -starttls smtp -showcerts"] = {
        stdout = sclient(pem("MIIGmail")) },
      [CMD] = { stdout = V111 },
    },
    rule = { host = "192.0.2.25", port = "587", servername = "mail.example.org", starttls = "smtp",
      san = "mail.example.org" }, want = OK, want_out = "the certificate of 192.0.2.25:587",
  },
  {
    name = "a server by address, no SNI",
    now = NOW,
    exec = { ["openssl s_client -connect 192.0.2.25:443 -showcerts"] = { stdout = sclient(LEAF_PEM) },
      [CMD] = { stdout = LEAF } },
    rule = { host = "192.0.2.25", valid_days = 1 }, want = OK,
  },
  {
    name = "an IPv6 server, verified by address",
    now = NOW,
    exec = { ["openssl s_client -connect [2001:db8::1]:8443 -verify_ip 2001:db8::1 -showcerts"] = {
      stdout = sclient(LEAF_PEM, "62 (hostname mismatch)") }, [CMD] = { stdout = LEAF } },
    rule = { host = "2001:db8::1", port = 8443, verify = true }, want = NOK,
    want_out = "the certificate of [2001:db8::1]:8443 is not trusted: hostname mismatch (62)",
  },
  {
    name = "a trusted server",
    now = NOW,
    exec = { [SC:gsub(" %-showcerts", " -verify_hostname www.example.com -showcerts")] = { stdout = sclient(LEAF_PEM) },
      [CMD] = { stdout = LEAF } },
    rule = { host = "www.example.com", verify = "yes" }, want = OK, want_out = "is trusted and names the server",
  },
  {
    name = "an untrusted server",
    now = NOW,
    exec = { [SC:gsub(" %-showcerts", " -verify_hostname www.example.com -showcerts")] = {
      stdout = sclient(LEAF_PEM, "19 (self-signed certificate in certificate chain)") }, [CMD] = { stdout = LEAF } },
    rule = { host = "www.example.com", verify = true }, want = NOK,
    want_out = "is not trusted: self-signed certificate in certificate chain (19)",
  },
  {
    name = "connection refused",
    now = NOW,
    exec = { [SC] = { rc = 1, stdout = "", stderr =
        "40D7463113730000:error:8000006F:system library:BIO_connect:Connection refused:../crypto/bio/bio_sock2.c:183:calling connect()\n" ..
        "40D7463113730000:error:10000067:BIO routines:BIO_connect:connect error:../crypto/bio/bio_sock2.c:185:\n" ..
        "connect:errno=111\n" } },
    rule = { host = "www.example.com", valid_days = 1 }, want = NOK,
    want_out = "can't get the certificate of www.example.com:443: 40D7463113730000:error:8000006F:system library:BIO_connect:Connection refused",
    want_not_ran = { CMD },
  },
  {
    name = "a server not speaking TLS",
    now = NOW,
    exec = { [SC] = { rc = 1, stdout = "CONNECTED(00000003)\n---\nno peer certificate available\n---\n",
      stderr = "40C7B8D1F07F0000:error:0A00010B:SSL routines:ssl3_get_record:wrong version number:../ssl/record/ssl3_record.c:354:\n" } },
    rule = { host = "www.example.com", valid_days = 1 }, want = NOK, want_out = "wrong version number",
  },
  {
    name = "openssl is not installed, a server",
    paths = { openssl = "" },
    rule = { host = "www.example.com", valid_days = 1 }, want = NOK, want_out = "openssl is not installed",
    want_not_ran = { "openssl" },
  },
  -- not fixable
  {
    name = "fixable: not fixable",
    action = "fixable", now = NOW, files = { ["/etc/ssl/www.pem"] = LEAF_PEM }, exec = { [CMD] = { stdout = LEAF } },
    rule = { path = "/etc/ssl/www.pem", valid_days = 60 }, want = NOK, want_out = "cert is not fixable",
  },
  {
    name = "fix: not fixable, nothing run",
    action = "fix", now = NOW, files = { ["/etc/ssl/www.pem"] = LEAF_PEM }, exec = { [CMD] = { stdout = LEAF } },
    rule = { path = "/etc/ssl/www.pem", valid_days = 60 }, want = NOK, want_out = "cert is not fixable",
    want_not_ran = { "openssl" }, want_files = { ["/etc/ssl/www.pem"] = LEAF_PEM },
  },
  -- invalid rules
  { name = "neither path nor host", rule = { valid_days = 1 }, want = NOK, want_out = "set path, or host and port" },
  { name = "both path and host", rule = { path = "/a.pem", host = "a", valid_days = 1 }, want = NOK,
    want_out = "set path, or host and port" },
  { name = "a relative path", rule = { path = "a.pem", valid_days = 1 }, want = NOK, want_out = "path must be an absolute path" },
  { name = "nothing to verify", rule = { path = "/a.pem" }, want = NOK, want_out = "nothing to verify" },
  { name = "nothing to verify, chain alone", rule = { path = "/a.pem", chain = true }, want = NOK,
    want_out = "nothing to verify" },
  { name = "an unknown argument", rule = { path = "/a.pem", valid_day = 1 }, want = NOK, want_out = "unknown argument valid_day" },
  { name = "an unsupported argument", rule = { host = "a", cafile = "/ca.pem", verify = true }, want = NOK,
    want_out = "cafile is not supported" },
  { name = "port with a path", rule = { path = "/a.pem", port = 443, valid_days = 1 }, want = NOK,
    want_out = "port applies to a host, not to a path" },
  { name = "verify with a path", rule = { path = "/a.pem", verify = true }, want = NOK,
    want_out = "verify applies to a host" },
  { name = "an invalid port", rule = { host = "a", port = 70000, valid_days = 1 }, want = NOK, want_out = "port must be" },
  { name = "an invalid host", rule = { host = "-oProxy", valid_days = 1 }, want = NOK, want_out = "invalid host" },
  { name = "an unsupported starttls", rule = { host = "a", starttls = "http", valid_days = 1 }, want = NOK,
    want_out = "unsupported starttls http" },
  { name = "valid_days and min_days_left", rule = { path = "/a.pem", valid_days = 1, min_days_left = 2 }, want = NOK,
    want_out = "the same argument" },
  { name = "a negative valid_days", rule = { path = "/a.pem", valid_days = -1 }, want = NOK,
    want_out = "valid_days must be a non-negative integer" },
  { name = "an invalid regular expression", rule = { path = "/a.pem", issuer_regex = "CN=(" }, want = NOK,
    want_out = "invalid issuer_regex" },
  { name = "an empty san", rule = { path = "/a.pem", san = {} }, want = NOK, want_out = "san must be a list of names" },
  { name = "an unknown key type", rule = { path = "/a.pem", key_type = "dh" }, want = NOK, want_out = "key_type must be" },
  { name = "min_key_bits of an unknown key type", rule = { path = "/a.pem", min_key_bits = { rsa = 2048, x = 1 } },
    want = NOK, want_out = "min_key_bits: unknown key type x" },
  { name = "a zero min_key_bits", rule = { path = "/a.pem", min_key_bits = 0 }, want = NOK,
    want_out = "min_key_bits must be a positive integer" },
  { name = "an invalid signature algorithm", rule = { path = "/a.pem", forbidden_signature_algorithms = { "sha 1" } },
    want = NOK, want_out = "invalid signature algorithm sha 1" },
  { name = "self_signed not a boolean", rule = { path = "/a.pem", self_signed = "maybe" }, want = NOK,
    want_out = "self_signed must be a boolean" },
}

return obj
