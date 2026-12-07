-- cert: an X.509 certificate, of a file or presented by a TLS server,
-- verified: its validity period, names, key and signature. Check only: a
-- certificate is renewed by its issuer, not by a fix.
local text = require("text")
local args = require("args")

-- The protocols TLS is negotiated in, through STARTTLS: by the engine, or
-- by openssl s_client for those the engine does not speak.
local STARTTLS = {
  smtp = true, lmtp = true, pop3 = true, imap = true, ftp = true, xmpp = true, ["xmpp-server"] = true,
  nntp = true, sieve = true, ldap = true, postgres = true, mysql = "openssl", irc = "openssl",
}

local KEY_TYPES = { rsa = true, ec = true, ed25519 = true, ed448 = true, dsa = true }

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
  api = 2,
  prefix = "OSVC_COMP_CERT_",
  description = [[
* Verify an X.509 certificate: of a file (path), PEM or DER, or presented by a TLS server (host and port)
* A server is reached with SNI (servername, the host by default), or through a STARTTLS negotiation (starttls: smtp, lmtp, imap, pop3, ftp, nntp, sieve, ldap, postgres, xmpp, xmpp-server; mysql and irc through openssl s_client)
* A certificate expired or not yet valid is NOK; its expiry date and the days left are logged
* valid_days (or min_days_left): NOK when the certificate expires in less than this number of days
* issuer, subject: a substring of the distinguished name, in the RFC 2253 form (CN=www.example.com,O=Example,C=FR); issuer_regex, subject_regex: a regular expression of it
* san: the names the subjectAltName must hold, compared without case; an entry may name its type: DNS:, IP:, email:, URI:; an IPv6 address in its compressed form
* key_type (rsa, ec, ed25519, ed448, dsa), min_key_bits (a number of bits, or one by key type as {rsa: 2048, ec: 256})
* forbidden_signature_algorithms: the signature algorithms refused, matched as substrings without case nor punctuation, of the openssl name (sha1WithRSAEncryption, ecdsa-with-SHA1) or of the Go name (SHA1-RSA, ECDSA-SHA1): sha1 refuses both
* self_signed: true requires a self-signed certificate (issued and signed by itself), false refuses one
* verify: the server certificate chain is trusted by the trust store of the system and names the server (host only)
* chain: the validity period, the key size and the signature of every certificate of the file, or sent by the server, are verified, the other arguments on the first certificate only; the signature of a self-signed certificate after the first is not verified
* Check only: the certificate is not changed, a fix is NOK (not fixable)
* The certificates are read by the engine; openssl is needed for starttls mysql and irc only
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


-- target returns the name of the certificate source, for the logs.
local function target(rule)
  if rule.path then return rule.path end
  local port = integer(rule.port) or 443
  if rule.host:find(":", 1, true) then return "[" .. rule.host .. "]:" .. port end
  return rule.host .. ":" .. port
end

-- server_name returns the name sent by SNI and verified: the servername,
-- or the host when a name.
local function server_name(rule)
  if rule.servername then return rule.servername end
  if not is_ip(rule.host) then return rule.host end
end

-- from_file returns the certificates of the file: the first, or all.
local function from_file(rule)
  local certs, err = tls.cert_file(rule.path, { all = args.bool(rule.chain) == true })
  if certs == nil then
    log.err("can't read the certificate of %s: %s", rule.path, tostring(err))
    return nil
  end
  return certs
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

-- from_openssl returns what from_server does, through openssl s_client,
-- for the STARTTLS protocols the engine does not speak.
local function from_openssl(rule, name)
  if cmd.which("openssl") == nil then
    log.err("openssl is not installed: install the openssl package (needed for starttls %s)", rule.starttls)
    return nil
  end
  local hostport = target(rule)
  local argv = { "openssl", "s_client", "-connect", hostport }
  if name then
    argv[#argv + 1] = "-servername"
    argv[#argv + 1] = name
  end
  argv[#argv + 1] = "-starttls"
  argv[#argv + 1] = rule.starttls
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
  local certs, err = tls.cert_data(table.concat(blocks), { all = true })
  if certs == nil then
    log.err("can't read the certificate of %s: %s", hostport, tostring(err))
    return nil
  end
  local res = { certs = certs }
  if args.bool(rule.verify) then
    local code, msg = r.stdout:match("Verify return code: (%d+) %(([^)]*)%)")
    res.verified = code == "0"
    res.verify_error = code and string.format("%s (%s)", msg, code) or "no verification result in the openssl output"
  end
  return res
end

-- from_server returns the certificates the server presents, the leaf
-- first, and the verification: {certs, verified, verify_error}.
local function from_server(rule)
  local name = server_name(rule)
  if STARTTLS[rule.starttls] == "openssl" then return from_openssl(rule, name) end
  local res, err = tls.cert_server(rule.host, integer(rule.port) or 443, {
    servername = name, starttls = rule.starttls, timeout = CONNECT_TIMEOUT, verify = args.bool(rule.verify) == true,
  })
  if res == nil then
    log.err("can't get the certificate of %s: %s", target(rule), tostring(err))
    return nil
  end
  if #res.certs == 0 then
    log.err("can't get the certificate of %s: none presented", target(rule))
    return nil
  end
  return res
end

-- check_period verifies the validity period of the certificate, the
-- minimum days left of the rule.
local function check_period(rule, c, label)
  local now = sys.time()
  local left = c.not_after - now
  local days = math.floor(left / DAY)
  if now < c.not_before then
    log.err("%s is not valid before %s", label, c.not_before_date)
    return NOK
  end
  if left <= 0 then
    log.err("%s expired on %s, %d days ago", label, c.not_after_date, math.floor(-left / DAY))
    return NOK
  end
  local min = integer(rule.valid_days or rule.min_days_left)
  if min ~= nil and left < min * DAY then
    log.err("%s expires on %s, in %d days, less than %d", label, c.not_after_date, days, min)
    return NOK
  end
  log.info("%s expires on %s, in %d days", label, c.not_after_date, days)
  return OK
end

local function key_desc(c)
  local kt = c.key_type or "unknown"
  return kt .. (c.key_bits and (" " .. c.key_bits .. " bits") or "") .. (c.curve and (" " .. c.curve) or "")
end

local function check_key_bits(c, label, mins)
  local kt = c.key_type or "unknown"
  local min = mins[kt] or mins["*"]
  if min == nil then return OK end
  if c.key_bits == nil then
    log.err("%s: the size of its %s key is unknown, minimum %d bits", label, kt, min)
    return NOK
  end
  if c.key_bits < min then
    log.err("%s has a %s key, less than %d bits", label, key_desc(c), min)
    return NOK
  end
  log.info("%s has a %s key, %d bits at least", label, key_desc(c), min)
  return OK
end

-- norm returns the name of an algorithm without case nor punctuation, so
-- that sha1WithRSAEncryption, SHA1-RSA and sha1 compare.
local function norm(s) return (tostring(s or ""):lower():gsub("[^%w]", "")) end

local function check_signature(c, label, forbidden)
  if forbidden == nil then return OK end
  local names = { norm(c.signature_algorithm), norm(c.signature_algorithm_go) }
  for _, f in ipairs(forbidden) do
    local nf = norm(f)
    for _, n in ipairs(names) do
      if nf ~= "" and n:find(nf, 1, true) then
        log.err("%s is signed with %s, forbidden", label, c.signature_algorithm)
        return NOK
      end
    end
  end
  log.info("%s is signed with %s, allowed", label, tostring(c.signature_algorithm))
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

-- The subjectAltName entries of a certificate table, by type: the type a
-- rule names, and the label of the logs.
local SAN_FIELDS = {
  { key = "dns_names", types = { dns = true }, label = "DNS" },
  { key = "ip_addresses", types = { ip = true, ["ip address"] = true }, label = "IP Address" },
  { key = "emails", types = { email = true }, label = "email" },
  { key = "uris", types = { uri = true }, label = "URI" },
}

-- san_has returns whether the subjectAltName holds the name of the rule:
-- "www.example.com" any entry, "DNS:www.example.com" a DNS entry.
local function san_has(c, want)
  local typ, value = want:match("^(%a[%a ]*):(.+)$")
  local field
  if typ then
    for _, f in ipairs(SAN_FIELDS) do
      if f.types[typ:lower()] then field = f end
    end
  end
  if field == nil then value = want end
  for _, f in ipairs(SAN_FIELDS) do
    if field == nil or f == field then
      for _, v in ipairs(c[f.key] or {}) do
        if v:lower() == value:lower() then return true end
      end
    end
  end
  return false
end

local function check_san(rule, c, label)
  if rule.san == nil then return OK end
  local have = {}
  for _, f in ipairs(SAN_FIELDS) do
    for _, v in ipairs(c[f.key] or {}) do have[#have + 1] = f.label .. ":" .. v end
  end
  local ret = OK
  for _, want in ipairs(list(rule.san)) do
    if san_has(c, want) then
      log.info("%s subjectAltName holds %s", label, want)
    else
      log.err("%s subjectAltName does not hold %s (%s)", label, want,
        #have > 0 and table.concat(have, ", ") or "no subjectAltName")
      ret = NOK
    end
  end
  return ret
end

local function check_verify(rule, res, label)
  if not args.bool(rule.verify) then return OK end
  if not res.verified then
    log.err("%s is not trusted: %s", label, tostring(res.verify_error))
    return NOK
  end
  log.info("%s is trusted and names the server", label)
  return OK
end

function obj.check(rule)
  local certs, res
  if rule.path then
    certs = from_file(rule)
  else
    res = from_server(rule)
    certs = res and res.certs
  end
  if certs == nil then return NOK end
  local name = target(rule)
  local chain = args.bool(rule.chain) == true
  local mins = min_bits(rule.min_key_bits)
  local forbidden = rule.forbidden_signature_algorithms and list(rule.forbidden_signature_algorithms)
  local n = chain and #certs or 1
  local ret = OK
  local function merge(r) if r == NOK then ret = NOK end end
  for i = 1, n do
    local c = certs[i]
    local label = i == 1 and ("the certificate of " .. name) or
        string.format("certificate %d of %s (%s)", i, name, tostring(c.subject))
    if i == 1 then log.info("%s: subject %s, issuer %s", label, tostring(c.subject), tostring(c.issuer)) end
    merge(check_period(rule, c, label))
    merge(check_key_bits(c, label, mins))
    if i == 1 or not c.self_signed then merge(check_signature(c, label, forbidden)) end
    if i == 1 then
      merge(dn_match(rule, c, "subject", label))
      merge(dn_match(rule, c, "issuer", label))
      merge(check_san(rule, c, label))
      if rule.key_type ~= nil then
        if c.key_type == rule.key_type then
          log.info("%s has a %s key", label, key_desc(c))
        else
          log.err("%s has a %s key, not %s", label, key_desc(c), rule.key_type)
          ret = NOK
        end
      end
      local want_ss = args.bool(rule.self_signed)
      if want_ss ~= nil then
        if c.self_signed == want_ss then
          log.info("%s is %sself-signed, on target", label, c.self_signed and "" or "not ")
        else
          log.err("%s is %sself-signed", label, c.self_signed and "" or "not ")
          ret = NOK
        end
      end
      if res then merge(check_verify(rule, res, label)) end
    end
  end
  return ret
end

-- The tests. The certificates are real ones, made by openssl: their
-- validity periods are in the comments, the tests set the clock.

local NOW = 1767268800 -- 2026-01-01 12:00:00 UTC

-- A self-signed root, RSA 2048, SHA256, CN=Example Root CA,O=Example
-- CA,C=FR, 2026-01-01 to 2036-01-01, CA:TRUE.
local CA = [[
-----BEGIN CERTIFICATE-----
MIIDWTCCAkGgAwIBAgIUMQUtrOMy+pl+2AmXDXrslqLxjAowDQYJKoZIhvcNAQEL
BQAwPDELMAkGA1UEBhMCRlIxEzARBgNVBAoMCkV4YW1wbGUgQ0ExGDAWBgNVBAMM
D0V4YW1wbGUgUm9vdCBDQTAeFw0yNjAxMDEwMDAwMDBaFw0zNjAxMDEwMDAwMDBa
MDwxCzAJBgNVBAYTAkZSMRMwEQYDVQQKDApFeGFtcGxlIENBMRgwFgYDVQQDDA9F
eGFtcGxlIFJvb3QgQ0EwggEiMA0GCSqGSIb3DQEBAQUAA4IBDwAwggEKAoIBAQDF
bCajae4bnOF7TASCiFQFW+aFwp2j7+a62ANjlizwfaxOh4J2TSD6H7ISjjNt1fSi
PCNIOT1pewVCiyVtrIRBV8bpI/5V3RH+M24kQYU1mwNcv/iTNI73roZbLPltjBzu
oedDhZNuciJgELQMFDBu0c+JwP4Bm38teS7JN0J+n1wYkjIU1xfpJNmj9XVb8QwL
GaG6kEI0UxAmsdeb/kvkLSVA8/SwXKslCt/bxL1M6AeonhA+x+Dg+oIe1271QTsj
YgTxYEQ5xQseO969oe4KvOP/murjtA+1PDPwhs6O3PlRJ6u9lIFcVGgTrgpxvKJ9
cZhCKUhhMPFiMzxmkuqBAgMBAAGjUzBRMB0GA1UdDgQWBBTQBIzafdS70zz4Q5bg
lR4yiMFeejAfBgNVHSMEGDAWgBTQBIzafdS70zz4Q5bglR4yiMFeejAPBgNVHRMB
Af8EBTADAQH/MA0GCSqGSIb3DQEBCwUAA4IBAQBwmreRZ3Jz5hGLvKO7Nl1xYUbN
zBlo953kHvsAYYfE0u7xwii48nShAQ3xPe+MGrT/tejxRXs8hlG6jjfuwUpdQP7b
flPir7IfMZBVCsd3qcrVaq0sckYre8Y4HJEwDnsv+Gl2xZaCrSBTle0mF61T5Eb8
2p4zD+m7iJ5HLY0/VBKgMXReqjL2bftBLPEcJbo3JLX5RbOvQKvj94Hc8xuUHpZZ
q8Ojpk/i8VCPTVF2kwJHC5DOPAMjAXR5vYD1m8SaszDukveyycgj836hihOeywMn
46EeiDOFtQ+Pz/KE/lEQzVIbWw637s5AuF0Y0GQE8iVBFoO8K+xQwbKXTTry
-----END CERTIFICATE-----
]]
-- A leaf of the root, EC P-256, CN=www.example.com,O=Example,C=FR,
-- 2026-01-01 00:00 to 2026-01-31 12:00 (30 days after NOW), SAN
-- DNS:www.example.com, DNS:example.com, IP:192.0.2.10.
local LEAF = [[
-----BEGIN CERTIFICATE-----
MIICtDCCAZygAwIBAgIUAiNH8ya6i5+p5uHmOWw+Tgy794kwDQYJKoZIhvcNAQEL
BQAwPDELMAkGA1UEBhMCRlIxEzARBgNVBAoMCkV4YW1wbGUgQ0ExGDAWBgNVBAMM
D0V4YW1wbGUgUm9vdCBDQTAeFw0yNjAxMDEwMDAwMDBaFw0yNjAxMzExMjAwMDBa
MDkxCzAJBgNVBAYTAkZSMRAwDgYDVQQKDAdFeGFtcGxlMRgwFgYDVQQDDA93d3cu
ZXhhbXBsZS5jb20wWTATBgcqhkjOPQIBBggqhkjOPQMBBwNCAATlfBVUOXNUFALs
3JPupd9Ab52Na0HOD60S5K9gdxkRuYdGKUNEfbc3Hd9e/LUuAOmiK/o/4XaWPC8v
aqk44vloo3wwejAtBgNVHREEJjAkgg93d3cuZXhhbXBsZS5jb22CC2V4YW1wbGUu
Y29thwTAAAIKMAkGA1UdEwQCMAAwHQYDVR0OBBYEFIxwZeBgLdYncczSRHGtxUuM
sspJMB8GA1UdIwQYMBaAFNAEjNp91LvTPPhDluCVHjKIwV56MA0GCSqGSIb3DQEB
CwUAA4IBAQCeblIdRneL+qEUPbm1CXk4p/4QGbWZh0AhRbcRbDtEmWqXUQa1Xa6m
c3Ozh4m00TCBF28kRg0GQV7jJPWQ2xn0MDm5vn2ZvnbWBJ8gKn5NACJLzDDalUa+
s9A4Pbpf0ODU2DEzB1P0/r1Qry86Rq+23VxiKnJoMqE3CrmGBvuy05ujQedVgf5n
zj/xlPIwDr52N7LORdxRveJBrEJVDS5MNjf2fYY2lfeCf2foFg++h/hKCiKkp/dU
uqWSo1CvQP9T/ykTsFArB2oe/FzYz76ZICmpYtbTIafSf6WU8VwH7cFCHEdoygp3
o4vbR2jHVDD5C91Rfta5qHpVKZN4bUL+
-----END CERTIFICATE-----
]]
-- The leaf, DER.
local LEAF_DER = "\48\130\2\180\48\130\1\156\160\3\2\1\2\2\20\2\35\71\243\38\186\139\159\169\230\225\230\57\108\62\78\12\187\247\137\48\13\6\9\42\134\72\134\247\13\1\1\11\5\0\48\60\49\11\48\9\6\3\85\4\6\19\2\70\82\49\19\48\17\6\3\85\4\10\12\10\69\120\97\109\112\108\101\32\67\65\49\24\48\22\6\3\85\4\3\12\15\69\120\97\109\112\108\101\32\82\111\111\116\32\67\65\48\30\23\13\50\54\48\49\48\49\48\48\48\48\48\48\90\23\13\50\54\48\49\51\49\49\50\48\48\48\48\90\48\57\49\11\48\9\6\3\85\4\6\19\2\70\82\49\16\48\14\6\3\85\4\10\12\7\69\120\97\109\112\108\101\49\24\48\22\6\3\85\4\3\12\15\119\119\119\46\101\120\97\109\112\108\101\46\99\111\109\48\89\48\19\6\7\42\134\72\206\61\2\1\6\8\42\134\72\206\61\3\1\7\3\66\0\4\229\124\21\84\57\115\84\20\2\236\220\147\238\165\223\64\111\157\141\107\65\206\15\173\18\228\175\96\119\25\17\185\135\70\41\67\68\125\183\55\29\223\94\252\181\46\0\233\162\43\250\63\225\118\150\60\47\47\106\169\56\226\249\104\163\124\48\122\48\45\6\3\85\29\17\4\38\48\36\130\15\119\119\119\46\101\120\97\109\112\108\101\46\99\111\109\130\11\101\120\97\109\112\108\101\46\99\111\109\135\4\192\0\2\10\48\9\6\3\85\29\19\4\2\48\0\48\29\6\3\85\29\14\4\22\4\20\140\112\101\224\96\45\214\39\113\204\210\68\113\173\197\75\140\178\202\73\48\31\6\3\85\29\35\4\24\48\22\128\20\208\4\140\218\125\212\187\211\60\248\67\150\224\149\30\50\136\193\94\122\48\13\6\9\42\134\72\134\247\13\1\1\11\5\0\3\130\1\1\0\158\110\82\29\70\119\139\250\161\20\61\185\181\9\121\56\167\254\16\25\181\153\135\64\33\69\183\17\108\59\68\153\106\151\81\6\181\93\174\166\115\115\179\135\137\180\209\48\129\23\111\36\70\13\6\65\94\227\36\245\144\219\25\244\48\57\185\190\125\153\190\118\214\4\159\32\42\126\77\0\34\75\204\48\218\149\70\190\179\208\56\61\186\95\208\224\212\216\49\51\7\83\244\254\189\80\175\47\58\70\175\182\221\92\98\42\114\104\50\161\55\10\185\134\6\251\178\211\155\163\65\231\85\129\254\103\206\63\241\148\242\48\14\190\118\55\178\206\69\220\81\189\226\65\172\66\85\13\46\76\54\55\246\125\134\54\149\247\130\127\103\232\22\15\190\135\248\74\10\34\164\167\247\84\186\165\146\163\80\175\64\255\83\255\41\19\176\80\43\7\106\30\252\92\216\207\190\153\32\41\169\98\214\211\33\167\210\127\165\148\241\92\7\237\193\66\28\71\104\202\10\119\163\139\219\71\104\199\84\48\249\11\221\81\126\214\185\168\122\85\41\147\120\109\66\254"
-- A self-signed RSA 1024 SHA1 certificate, CN=old.example.com, 2020-01-01
-- to 2021-01-01.
local OLD = [[
-----BEGIN CERTIFICATE-----
MIICEDCCAXmgAwIBAgIULHPLpn6tx0j+PHAJOsZQRSeT1SUwDQYJKoZIhvcNAQEF
BQAwGjEYMBYGA1UEAwwPb2xkLmV4YW1wbGUuY29tMB4XDTIwMDEwMTAwMDAwMFoX
DTIxMDEwMTAwMDAwMFowGjEYMBYGA1UEAwwPb2xkLmV4YW1wbGUuY29tMIGfMA0G
CSqGSIb3DQEBAQUAA4GNADCBiQKBgQCX6H2euTZjgqh2+1e3t8/c9TGlwgY9QPuH
EDbxZvrCfQ8fHl7qTzk9kwC2d3DQZAtCafIZNaE+MGTqIituLikRcO3rh/R+Tc3E
CqobCRBJuLtPFRuhwPmR5l5IWorTIX06Qso03fQxzFZa82cNI/B41fq4msUqG59E
sq+g+Y1MGQIDAQABo1MwUTAdBgNVHQ4EFgQUFdhp5jt6LdsU354euiCc2pm7RZQw
HwYDVR0jBBgwFoAUFdhp5jt6LdsU354euiCc2pm7RZQwDwYDVR0TAQH/BAUwAwEB
/zANBgkqhkiG9w0BAQUFAAOBgQAhVQabs9pCtzl5BgjmYfL9gTr3z9owOIZrXR5l
HGZyYHfIrq5BrGAxFqOUp4BvQgK2V63F6Bq4G+moJx6hiavymzkvLBazjLrCJWVQ
dZrAkuFKzmcsaTN+HiE1dmw8D4qcYMIqmfZpkt7XzmNycHv7k+f5t7iNYUB99J3y
SzHLWg==
-----END CERTIFICATE-----
]]
-- A self-signed root, RSA 2048, SHA1, CN=Legacy Root, 2025-01-01 to
-- 2030-01-01.
local SHA1ROOT = [[
-----BEGIN CERTIFICATE-----
MIIDDTCCAfWgAwIBAgIUETvdqu1e9L6WvMt5X/S+vpNZhs0wDQYJKoZIhvcNAQEF
BQAwFjEUMBIGA1UEAwwLTGVnYWN5IFJvb3QwHhcNMjUwMTAxMDAwMDAwWhcNMzAw
MTAxMDAwMDAwWjAWMRQwEgYDVQQDDAtMZWdhY3kgUm9vdDCCASIwDQYJKoZIhvcN
AQEBBQADggEPADCCAQoCggEBAKM3zYlhw1w3Rm0Kz8o3xdRwQHXXkhYukbu0wBKY
7HLPH2BvUZNUhZvh/8J+Cdl4JRwwDHa1LmVg9S4qaGMaPIjneV8TC5q7soR8oeDa
Cv2tu1uxmOTLEG2xmoE7/d1LxLwmLlaC7aSbZJpSWXoZHj2OU/qr4DKCeh4fRS56
MzD5E1mX/49K8vyp9+hpi9MAAfaV/uSb8lfrrI5sJNcliMBAiea8wEyfMsMYkTUG
DZlIz/GAY3fqRejDHDh/gBHq4W6YOjn0BHzhOwqQs0zYv0tWwf3/vCrT6e038W7E
xzmpKa2QkGXf8cywVLX85/f7LHa5CsXe5MAbd3/HZrS1JckCAwEAAaNTMFEwHQYD
VR0OBBYEFGNOGSedUlQJO9unYdTnHHZ6QOM1MB8GA1UdIwQYMBaAFGNOGSedUlQJ
O9unYdTnHHZ6QOM1MA8GA1UdEwEB/wQFMAMBAf8wDQYJKoZIhvcNAQEFBQADggEB
AI7a2r5WLCssYdPq/McfgJFsTyyGc1nQ5PVV3EJ4swDVOtnihCPn7VuZRaVF6Sv5
uA5KXwekMh5jzbELH4x6f5gsxi56jyu+lhT/0RZem6pdAsofwHcOqA8CxeiIxsZz
kBJv44lMTu7qvQOkneQPPpLZGVaeQfxLB8FQ655/XlW0FUZA1wbi6AclxKkYGDRB
2itZOuWEvjll9Pd2bdLZoyQulVmlhZnx8Z2RrvorjNmEknvOc1jkX4HJpf9bhHdd
yajE4qRl9LoVALzBxPIo4IGMlCqINlgkTRMdzqAY0rsCl/igk/OXN07+Ah/Mv0WS
JwwYJHwD+qvEUyH5wLlU+jg=
-----END CERTIFICATE-----
]]
-- A self-signed ED25519 certificate, CN=ed.example.com, 2027-01-01 to
-- 2028-01-01.
local ED = [[
-----BEGIN CERTIFICATE-----
MIIBRjCB+aADAgECAhRg5lZ/PacU45ykoC6eMJEUzVSQyjAFBgMrZXAwGTEXMBUG
A1UEAwwOZWQuZXhhbXBsZS5jb20wHhcNMjcwMTAxMDAwMDAwWhcNMjgwMTAxMDAw
MDAwWjAZMRcwFQYDVQQDDA5lZC5leGFtcGxlLmNvbTAqMAUGAytlcAMhAG9rEH+S
unirrCL8o8VCKRXwC7ozAq8sfiZBGnin2QA9o1MwUTAdBgNVHQ4EFgQUWwvs/ICp
YiwC2AggcVXjdAinBk4wHwYDVR0jBBgwFoAUWwvs/ICpYiwC2AggcVXjdAinBk4w
DwYDVR0TAQH/BAUwAwEB/zAFBgMrZXADQQBxalEGGP1gCnrBwrjHc//kx7JF7a0B
l8fdwmdVUHfbfpFyQHorZysu+1KJF6nr0NWAlcCMf1Kef/TfJ/TKuqsA
-----END CERTIFICATE-----
]]
-- A self-signed ED448 certificate, CN=ed448.example.com, 2026-01-01 to
-- 2027-01-01.
local ED448 = [[
-----BEGIN CERTIFICATE-----
MIIBmDCCARigAwIBAgIUH3elyIPtw+oXpjEKKycpAP5fL48wBQYDK2VxMBwxGjAY
BgNVBAMMEWVkNDQ4LmV4YW1wbGUuY29tMB4XDTI2MDEwMTAwMDAwMFoXDTI3MDEw
MTAwMDAwMFowHDEaMBgGA1UEAwwRZWQ0NDguZXhhbXBsZS5jb20wQzAFBgMrZXED
OgD56tO7m8vOssOaP6/1n/ilhr3O/z4H6KQ59PVARSVMavbxthYWUm8dIvvRsIP1
erHTy1aaMze5RICjUzBRMB0GA1UdDgQWBBSosMLbRGQp0y5vAiL0WA962po11jAf
BgNVHSMEGDAWgBSosMLbRGQp0y5vAiL0WA962po11jAPBgNVHRMBAf8EBTADAQH/
MAUGAytlcQNzAJKyHmkBZeBFi36RB83/STruaWhUPEyeWVPogcF4y40nDZOZjSFe
Wtc+P87GAO18ZOdAYTQrZGrGgA5KFissyu/fBhFe7bdpG8W1UDCQnnRXHWF/fP2Z
/NI5e1JyIcsvqiegUoaA6dK5McnowEO2/vkKAA==
-----END CERTIFICATE-----
]]
-- A self-signed EC certificate, no CA basic constraints nor authority key
-- identifier, CN=self.example.com, 2026-01-01 to 2027-01-01.
local SELFLEAF = [[
-----BEGIN CERTIFICATE-----
MIIBdjCCARygAwIBAgIUSlNBwEkMmV7qkwbTdypaAZMvJvUwCgYIKoZIzj0EAwIw
GzEZMBcGA1UEAwwQc2VsZi5leGFtcGxlLmNvbTAeFw0yNjAxMDEwMDAwMDBaFw0y
NzAxMDEwMDAwMDBaMBsxGTAXBgNVBAMMEHNlbGYuZXhhbXBsZS5jb20wWTATBgcq
hkjOPQIBBggqhkjOPQMBBwNCAARjI2zMmebFauRZ8+vrWob0vmWekQAo1gxV97zz
hNzytmPGLFqt4aG5rTvdcSll9wCX/dHjRyTfO6v6P6i8jlaYoz4wPDAbBgNVHREE
FDASghBzZWxmLmV4YW1wbGUuY29tMB0GA1UdDgQWBBR4XG4gMvD1rXtgKsZdGUo+
NvjYAjAKBggqhkjOPQQDAgNIADBFAiAPLFA/iyzDKt0sQ7v86f9Gb9mrzXL9phq8
D2/pJGbpMQIhAK2g7M4AgYtjmvpFXNpvE0aa/Ruiqj4lgu63w3aAo7gu
-----END CERTIFICATE-----
]]
-- CN=x.example.com, issued by another key of the same name.
local SAMENAME = [[
-----BEGIN CERTIFICATE-----
MIIBazCCARKgAwIBAgIBBzAKBggqhkjOPQQDAjAYMRYwFAYDVQQDDA14LmV4YW1w
bGUuY29tMB4XDTI2MDEwMTAwMDAwMFoXDTI3MDEwMTAwMDAwMFowGDEWMBQGA1UE
AwwNeC5leGFtcGxlLmNvbTBZMBMGByqGSM49AgEGCCqGSM49AwEHA0IABAyslRv/
1R5YG/nh3ZXBbVvDApL7dkte7ebkMllv4sAsCt7wscwztJ3hfmicM3wC8pEugLXn
by6+xUiPr45ph3WjTTBLMAkGA1UdEwQCMAAwHQYDVR0OBBYEFIOwioXx6PwB0YrR
8Q6A33a6fMfqMB8GA1UdIwQYMBaAFHAHe84hoYG4tmUDxirei9n/PHZuMAoGCCqG
SM49BAMCA0cAMEQCIAq85RTTwXJFdcrXbTaXdT0I55lsvy1mtSzRoi/Sf26XAiBb
mTgozUSUOaYt/K3nUCcoipKGwkYqWN24bLJRBYj+5w==
-----END CERTIFICATE-----
]]
-- A leaf of the root, RSA 3072, SHA384, CN=mail.example.org, 2025-12-02
-- 08:15:03 to 2026-03-02 08:15:02, SAN DNS:mail.example.org,
-- DNS:smtp.example.org, email:postmaster@example.org,
-- URI:https://mail.example.org/.
local MAIL = [[
-----BEGIN CERTIFICATE-----
MIID+DCCAuCgAwIBAgIBCTANBgkqhkiG9w0BAQwFADA8MQswCQYDVQQGEwJGUjET
MBEGA1UECgwKRXhhbXBsZSBDQTEYMBYGA1UEAwwPRXhhbXBsZSBSb290IENBMB4X
DTI1MTIwMjA4MTUwM1oXDTI2MDMwMjA4MTUwMlowGzEZMBcGA1UEAwwQbWFpbC5l
eGFtcGxlLm9yZzCCAaIwDQYJKoZIhvcNAQEBBQADggGPADCCAYoCggGBAM6mU6gF
UIj0asdijiwZ/x/l3K1Nuck/ohyLYn9ZsoOmUaTTblvthXR2cXD3UfthDQDkMHZX
/yS5DFvsppME0ER7QrC4fWgCHqCun4nQIFgC+/EnNUGDPnnFmOLS0b+FAsDHZiMT
0ozgzJ2z+HkrKn1ZtpcQAg1zFGsm0U/mg782hG3qfSYMyzTano5QlkRavbChaIO3
0+/6MHWj2yQrxO9UotIYmQMwj547OLQbaBcRkWjkP14KD/TT7ho7kqdApcpdSy9V
7e9BuY2ZlKUZLcobW43Oda7Ym5fxWZ6BmAHXpu6KjQQa7fU9oeB1AFdj3wBaKM4P
XfJ9HEst1f+mMa7IkjBrFR0FO6r4P2u8QPojLaD2vjjsUJypnepyN6qSyyAmPuST
vtVH/jQ9BxeObfwn5elvHn4nV/wDp/rNSYwoSqfhk3rmGDC0X0kRI9awdKYM/G58
s/3Ar47pkc3t4YmIfjV4WVYaYewG2XTTLJOPiJzzzVL984xshPLcKrpgBwIDAQAB
o4GlMIGiMGAGA1UdEQRZMFeCEG1haWwuZXhhbXBsZS5vcmeCEHNtdHAuZXhhbXBs
ZS5vcmeBFnBvc3RtYXN0ZXJAZXhhbXBsZS5vcmeGGWh0dHBzOi8vbWFpbC5leGFt
cGxlLm9yZy8wHQYDVR0OBBYEFHzxHCv7H4qn07NmZi38vG1o8gofMB8GA1UdIwQY
MBaAFNAEjNp91LvTPPhDluCVHjKIwV56MA0GCSqGSIb3DQEBDAUAA4IBAQBUVSUo
7PRYMSi/vn53mmd1677wuZbtiC8OqUonllFdTsRHn+2N1wjyOSNU3EVKGDmZgdZV
aq+PaHq61LDxU8xYs788Lz7lVHVTwyaT4k6BppQSPqoDxMLZQdO1YbQxkKnrCWMK
0HIUwlvra24yKPfESgB2tFj+0Gw0O6lhLAA5Hu1czUqW0iSR3W1OUzIausgZFfhU
j2mXy77tBCz8b536bpjV80ZihyEsc3wLTZ8N00VeKO/1Z94PF1Y1pGoPF+aTJU7H
RsSPJbFGX0SEO43MwEZDtZpyBE4QTpsaLGeGZG3rPKOQ07qOUPAoMSV+QZ0Jk+Tv
APDv+CJaPCTl5BNp
-----END CERTIFICATE-----
]]
-- The root as a TRUSTED CERTIFICATE, trusted for serverAuth.
local TRUSTED = [[
-----BEGIN TRUSTED CERTIFICATE-----
MIIDWTCCAkGgAwIBAgIUMQUtrOMy+pl+2AmXDXrslqLxjAowDQYJKoZIhvcNAQEL
BQAwPDELMAkGA1UEBhMCRlIxEzARBgNVBAoMCkV4YW1wbGUgQ0ExGDAWBgNVBAMM
D0V4YW1wbGUgUm9vdCBDQTAeFw0yNjAxMDEwMDAwMDBaFw0zNjAxMDEwMDAwMDBa
MDwxCzAJBgNVBAYTAkZSMRMwEQYDVQQKDApFeGFtcGxlIENBMRgwFgYDVQQDDA9F
eGFtcGxlIFJvb3QgQ0EwggEiMA0GCSqGSIb3DQEBAQUAA4IBDwAwggEKAoIBAQDF
bCajae4bnOF7TASCiFQFW+aFwp2j7+a62ANjlizwfaxOh4J2TSD6H7ISjjNt1fSi
PCNIOT1pewVCiyVtrIRBV8bpI/5V3RH+M24kQYU1mwNcv/iTNI73roZbLPltjBzu
oedDhZNuciJgELQMFDBu0c+JwP4Bm38teS7JN0J+n1wYkjIU1xfpJNmj9XVb8QwL
GaG6kEI0UxAmsdeb/kvkLSVA8/SwXKslCt/bxL1M6AeonhA+x+Dg+oIe1271QTsj
YgTxYEQ5xQseO969oe4KvOP/murjtA+1PDPwhs6O3PlRJ6u9lIFcVGgTrgpxvKJ9
cZhCKUhhMPFiMzxmkuqBAgMBAAGjUzBRMB0GA1UdDgQWBBTQBIzafdS70zz4Q5bg
lR4yiMFeejAfBgNVHSMEGDAWgBTQBIzafdS70zz4Q5bglR4yiMFeejAPBgNVHRMB
Af8EBTADAQH/MA0GCSqGSIb3DQEBCwUAA4IBAQBwmreRZ3Jz5hGLvKO7Nl1xYUbN
zBlo953kHvsAYYfE0u7xwii48nShAQ3xPe+MGrT/tejxRXs8hlG6jjfuwUpdQP7b
flPir7IfMZBVCsd3qcrVaq0sckYre8Y4HJEwDnsv+Gl2xZaCrSBTle0mF61T5Eb8
2p4zD+m7iJ5HLY0/VBKgMXReqjL2bftBLPEcJbo3JLX5RbOvQKvj94Hc8xuUHpZZ
q8Ojpk/i8VCPTVF2kwJHC5DOPAMjAXR5vYD1m8SaszDukveyycgj836hihOeywMn
46EeiDOFtQ+Pz/KE/lEQzVIbWw637s5AuF0Y0GQE8iVBFoO8K+xQwbKXTTryMAww
CgYIKwYBBQUHAwE=
-----END TRUSTED CERTIFICATE-----
]]

-- An s_client output of openssl 3.x, the certificates sent.
local function sclient(certs, verify)
  return "CONNECTED(00000003)\n---\nCertificate chain\n" ..
      " 0 s:CN=www.example.com, O=Example, C=FR\n   i:C=FR, O=Example CA, CN=Example Root CA\n" .. certs ..
      "---\nServer certificate\nsubject=CN=www.example.com, O=Example, C=FR\n---\n" ..
      "Verify return code: " .. (verify or "0 (ok)") .. "\n---\n"
end

local SC_MYSQL = "openssl s_client -connect db.example.com:3306 -servername db.example.com -starttls mysql -showcerts"

obj.tests = {
  -- a file
  {
    name = "a PEM file, 30 days left, more than 20 wanted",
    now = NOW, files = { ["/etc/ssl/www.pem"] = LEAF },
    rule = { path = "/etc/ssl/www.pem", valid_days = 20 }, want = OK,
    want_out = { "subject CN=www.example.com,O=Example,C=FR, issuer CN=Example Root CA,O=Example CA,C=FR",
      "expires on 2026-01-31 12:00:00 UTC, in 30 days" },
  },
  {
    name = "openssl is not needed",
    now = NOW, files = { ["/etc/ssl/www.pem"] = LEAF }, paths = { openssl = "" },
    rule = { path = "/etc/ssl/www.pem", valid_days = 20 }, want = OK, want_not_ran = { "openssl" },
  },
  {
    name = "expires in less than the days wanted",
    now = NOW, files = { ["/etc/ssl/www.pem"] = LEAF },
    rule = { path = "/etc/ssl/www.pem", valid_days = 31 }, want = NOK,
    want_out = "expires on 2026-01-31 12:00:00 UTC, in 30 days, less than 31",
  },
  {
    name = "min_days_left, the alias of valid_days, as a string",
    now = NOW, files = { ["/etc/ssl/www.pem"] = LEAF },
    rule = { path = "/etc/ssl/www.pem", min_days_left = "45" }, want = NOK, want_out = "less than 45",
  },
  {
    name = "expires within the day: 0 days left, valid",
    now = 1769860800 - 3600, files = { ["/etc/ssl/www.pem"] = LEAF },
    rule = { path = "/etc/ssl/www.pem", valid_days = 0 }, want = OK, want_out = "in 0 days",
  },
  {
    name = "expired",
    now = NOW, files = { ["/etc/ssl/old.pem"] = OLD },
    rule = { path = "/etc/ssl/old.pem", self_signed = true }, want = NOK,
    want_out = "expired on 2021-01-01 00:00:00 UTC, 1826 days ago",
  },
  {
    name = "expired at the second",
    now = 1769860800, files = { ["/etc/ssl/www.pem"] = LEAF },
    rule = { path = "/etc/ssl/www.pem", subject = "CN=www" }, want = NOK, want_out = "expired on 2026-01-31",
  },
  {
    name = "not yet valid",
    now = NOW, files = { ["/etc/ssl/ed.pem"] = ED },
    rule = { path = "/etc/ssl/ed.pem", key_type = "ed25519" }, want = NOK,
    want_out = { "is not valid before 2027-01-01 00:00:00 UTC", "has a ed25519 256 bits key" },
  },
  {
    name = "ed25519, valid in 2027, 256 bits, self-signed",
    now = 1798761600 + DAY, files = { ["/etc/ssl/ed.pem"] = ED },
    rule = { path = "/etc/ssl/ed.pem", key_type = "ed25519", min_key_bits = 256, self_signed = true,
      forbidden_signature_algorithms = "sha1" }, want = OK,
    want_out = { "expires on 2028-01-01 00:00:00 UTC, in 364 days", "is signed with ED25519, allowed" },
  },
  {
    name = "ed448, a key Go does not parse",
    now = NOW, files = { ["/etc/ssl/ed448.pem"] = ED448 },
    rule = { path = "/etc/ssl/ed448.pem", key_type = "ed448", min_key_bits = { ed448 = 448 }, self_signed = true },
    want = OK, want_out = "has a ed448 448 bits key",
  },
  {
    name = "an RSA 3072 SHA384 leaf, its subjectAltName of all types",
    now = NOW, files = { ["/etc/ssl/mail.pem"] = MAIL },
    rule = { path = "/etc/ssl/mail.pem", valid_days = 30, issuer = "O=Example CA", key_type = "rsa",
      min_key_bits = 3072, san = "mail.example.org, DNS:smtp.example.org, email:postmaster@example.org, URI:https://mail.example.org/",
      self_signed = false, forbidden_signature_algorithms = { "sha1", "md5" } },
    want = OK, want_out = { "expires on 2026-03-02 08:15:02 UTC, in 59 days", "has a rsa 3072 bits key",
      "is signed with sha384WithRSAEncryption, allowed" },
  },
  {
    name = "the subject and the issuer, substrings and regular expressions",
    now = NOW, files = { ["/etc/ssl/www.pem"] = LEAF },
    rule = { path = "/etc/ssl/www.pem", subject = "CN=www.example.com", subject_regex = "^CN=www\\.example\\.com,",
      issuer = "O=Example CA", issuer_regex = "CN=Example Root CA" }, want = OK,
    want_out = { "subject CN=www.example.com,O=Example,C=FR holds CN=www.example.com", "matches ^CN=www" },
  },
  {
    name = "another issuer",
    now = NOW, files = { ["/etc/ssl/www.pem"] = LEAF },
    rule = { path = "/etc/ssl/www.pem", issuer = "O=Let's Encrypt" }, want = NOK,
    want_out = "issuer CN=Example Root CA,O=Example CA,C=FR does not hold O=Let's Encrypt",
  },
  {
    name = "the subject does not match the regular expression",
    now = NOW, files = { ["/etc/ssl/www.pem"] = LEAF },
    rule = { path = "/etc/ssl/www.pem", subject_regex = "^CN=mail\\." }, want = NOK,
    want_out = "does not match ^CN=mail",
  },
  {
    name = "the subjectAltName holds the names, without case, typed or not",
    now = NOW, files = { ["/etc/ssl/www.pem"] = LEAF },
    rule = { path = "/etc/ssl/www.pem", san = { "WWW.example.com", "DNS:example.com", "IP:192.0.2.10", "192.0.2.10" } },
    want = OK, want_out = "subjectAltName holds IP:192.0.2.10",
  },
  {
    name = "a name missing of the subjectAltName",
    now = NOW, files = { ["/etc/ssl/www.pem"] = LEAF },
    rule = { path = "/etc/ssl/www.pem", san = { "www.example.com", "api.example.com" } }, want = NOK,
    want_out = "subjectAltName does not hold api.example.com (DNS:www.example.com, DNS:example.com, IP Address:192.0.2.10)",
  },
  {
    name = "an address is not a DNS entry",
    now = NOW, files = { ["/etc/ssl/www.pem"] = LEAF },
    rule = { path = "/etc/ssl/www.pem", san = "DNS:192.0.2.10" }, want = NOK, want_out = "does not hold DNS:192.0.2.10",
  },
  {
    name = "no subjectAltName",
    now = NOW, files = { ["/etc/ssl/ca.pem"] = CA },
    rule = { path = "/etc/ssl/ca.pem", san = "Example Root CA" }, want = NOK, want_out = "(no subjectAltName)",
  },
  {
    name = "an EC key, rsa wanted",
    now = NOW, files = { ["/etc/ssl/www.pem"] = LEAF },
    rule = { path = "/etc/ssl/www.pem", key_type = "rsa" }, want = NOK,
    want_out = "has a ec 256 bits P-256 key, not rsa",
  },
  {
    name = "an EC key, ec 256 bits wanted",
    now = NOW, files = { ["/etc/ssl/www.pem"] = LEAF },
    rule = { path = "/etc/ssl/www.pem", key_type = "ec", min_key_bits = 256 }, want = OK,
    want_out = "has a ec 256 bits P-256 key, 256 bits at least",
  },
  {
    name = "min_key_bits 2048 for all: an EC 256 key is NOK",
    now = NOW, files = { ["/etc/ssl/www.pem"] = LEAF },
    rule = { path = "/etc/ssl/www.pem", min_key_bits = 2048 }, want = NOK, want_out = "less than 2048 bits",
  },
  {
    name = "min_key_bits by key type",
    now = NOW, files = { ["/etc/ssl/www.pem"] = LEAF },
    rule = { path = "/etc/ssl/www.pem", min_key_bits = { rsa = 2048, ec = 256 } }, want = OK,
  },
  {
    name = "an RSA 1024 key, 2048 wanted, and a SHA1 signature",
    now = 1590000000, files = { ["/etc/ssl/old.pem"] = OLD },
    rule = { path = "/etc/ssl/old.pem", key_type = "rsa", min_key_bits = { rsa = 2048 },
      forbidden_signature_algorithms = { "sha1", "md5" } }, want = NOK,
    want_out = { "has a rsa 1024 bits key, less than 2048 bits", "is signed with sha1WithRSAEncryption, forbidden" },
  },
  {
    name = "a forbidden signature written as Go names it",
    now = 1590000000, files = { ["/etc/ssl/old.pem"] = OLD },
    rule = { path = "/etc/ssl/old.pem", forbidden_signature_algorithms = { "SHA1-RSA" } }, want = NOK,
    want_out = "is signed with sha1WithRSAEncryption, forbidden",
  },
  {
    name = "a forbidden signature written as openssl names it",
    now = 1590000000, files = { ["/etc/ssl/old.pem"] = OLD },
    rule = { path = "/etc/ssl/old.pem", forbidden_signature_algorithms = "sha1WithRSAEncryption" }, want = NOK,
    want_out = "forbidden",
  },
  {
    name = "a SHA256 signature allowed, the forbidden list as a string",
    now = NOW, files = { ["/etc/ssl/www.pem"] = LEAF },
    rule = { path = "/etc/ssl/www.pem", forbidden_signature_algorithms = "SHA1, md5WithRSAEncryption, ECDSA-SHA1" },
    want = OK, want_out = "is signed with sha256WithRSAEncryption, allowed",
  },
  {
    name = "self-signed refused, a SHA1 signature verified",
    now = 1590000000, files = { ["/etc/ssl/old.pem"] = OLD },
    rule = { path = "/etc/ssl/old.pem", self_signed = "no" }, want = NOK,
    want_out = "the certificate of /etc/ssl/old.pem is self-signed",
  },
  {
    name = "self-signed required, a leaf is not",
    now = NOW, files = { ["/etc/ssl/www.pem"] = LEAF },
    rule = { path = "/etc/ssl/www.pem", self_signed = true }, want = NOK, want_out = "is not self-signed",
  },
  {
    name = "self-signed without CA constraints nor key identifiers",
    now = NOW, files = { ["/etc/ssl/self.pem"] = SELFLEAF },
    rule = { path = "/etc/ssl/self.pem", self_signed = true, san = "self.example.com" }, want = OK,
    want_out = "is self-signed, on target",
  },
  {
    name = "the same names, signed by another key: not self-signed",
    now = NOW, files = { ["/etc/ssl/x.pem"] = SAMENAME },
    rule = { path = "/etc/ssl/x.pem", self_signed = false }, want = OK, want_out = "is not self-signed, on target",
  },
  {
    name = "the first certificate of a PEM file only, by default",
    now = NOW, files = { ["/etc/ssl/full.pem"] = CA .. LEAF },
    rule = { path = "/etc/ssl/full.pem", valid_days = 60 }, want = OK, want_out = "expires on 2036-01-01",
  },
  {
    name = "chain: every certificate of the file, other blocks skipped",
    now = NOW,
    files = { ["/etc/ssl/full.pem"] = "-----BEGIN PRIVATE KEY-----\nMIGk\n-----END PRIVATE KEY-----\n" .. LEAF ..
        "subject=CN=Example Root CA\n" .. CA },
    rule = { path = "/etc/ssl/full.pem", chain = true, valid_days = 7, min_key_bits = { rsa = 2048, ec = 256 } },
    want = OK,
    want_out = { "certificate 2 of /etc/ssl/full.pem (CN=Example Root CA,O=Example CA,C=FR) expires on 2036-01-01" },
  },
  {
    name = "chain: a certificate of the chain expires soon",
    now = NOW, files = { ["/etc/ssl/full.pem"] = CA .. LEAF },
    rule = { path = "/etc/ssl/full.pem", chain = true, valid_days = 60, subject = "CN=Example Root CA" },
    want = NOK, want_out = "certificate 2 of /etc/ssl/full.pem (CN=www.example.com,O=Example,C=FR) expires on 2026-01-31",
  },
  {
    name = "chain: the signature of a self-signed root is not verified",
    now = NOW, files = { ["/etc/ssl/full.pem"] = LEAF .. SHA1ROOT },
    rule = { path = "/etc/ssl/full.pem", chain = true, forbidden_signature_algorithms = "sha1" }, want = OK,
  },
  {
    name = "chain: the SHA1 root first is verified",
    now = NOW, files = { ["/etc/ssl/full.pem"] = SHA1ROOT .. LEAF },
    rule = { path = "/etc/ssl/full.pem", chain = true, forbidden_signature_algorithms = "sha1" }, want = NOK,
    want_out = "the certificate of /etc/ssl/full.pem is signed with sha1WithRSAEncryption, forbidden",
  },
  {
    name = "a TRUSTED CERTIFICATE block",
    now = NOW, files = { ["/etc/ssl/t.pem"] = TRUSTED },
    rule = { path = "/etc/ssl/t.pem", self_signed = true, subject = "CN=Example Root CA" }, want = OK,
  },
  {
    name = "a DER file",
    now = NOW, files = { ["/etc/ssl/www.der"] = LEAF_DER },
    rule = { path = "/etc/ssl/www.der", key_type = "ec", san = "www.example.com" }, want = OK,
  },
  {
    name = "a file holding no certificate",
    now = NOW, files = { ["/etc/ssl/key.pem"] = "-----BEGIN PRIVATE KEY-----\nMIGk\n-----END PRIVATE KEY-----\n" },
    rule = { path = "/etc/ssl/key.pem", valid_days = 1 }, want = NOK,
    want_out = "can't read the certificate of /etc/ssl/key.pem: no certificate",
  },
  {
    name = "a text file",
    now = NOW, files = { ["/etc/ssl/x.txt"] = "hello\n" },
    rule = { path = "/etc/ssl/x.txt", valid_days = 1 }, want = NOK, want_out = "no certificate, PEM nor DER",
  },
  {
    name = "a missing file",
    rule = { path = "/etc/ssl/none.pem", valid_days = 1 }, want = NOK,
    want_out = "can't read the certificate of /etc/ssl/none.pem",
  },
  {
    name = "a corrupted certificate",
    files = { ["/etc/ssl/bad.pem"] = "-----BEGIN CERTIFICATE-----\nMIIBCgKCAQEAu1SU1LfVLPHCozMxH2Mo\n-----END CERTIFICATE-----\n" },
    rule = { path = "/etc/ssl/bad.pem", valid_days = 1 }, want = NOK,
    want_out = "can't read the certificate of /etc/ssl/bad.pem: certificate 1",
  },
  -- a server
  {
    name = "a server, its leaf certificate",
    now = NOW, certs = { ["www.example.com:443"] = LEAF .. CA },
    rule = { host = "www.example.com", valid_days = 14, san = "www.example.com" }, want = OK,
    want_dials = { "www.example.com:443 servername=www.example.com" },
    want_out = "the certificate of www.example.com:443 expires on 2026-01-31 12:00:00 UTC, in 30 days",
  },
  {
    name = "a server, its chain",
    now = NOW, certs = { ["www.example.com:443"] = LEAF .. CA },
    rule = { host = "www.example.com", port = 443, chain = true, valid_days = 60 }, want = NOK,
    want_out = { "the certificate of www.example.com:443 expires on 2026-01-31 12:00:00 UTC, in 30 days, less than 60",
      "certificate 2 of www.example.com:443 (CN=Example Root CA,O=Example CA,C=FR) expires on 2036" },
  },
  {
    name = "a server by address, another port, SNI given, STARTTLS",
    now = NOW, certs = { ["192.0.2.25:587"] = MAIL },
    rule = { host = "192.0.2.25", port = "587", servername = "mail.example.org", starttls = "smtp",
      san = "mail.example.org" }, want = OK, want_out = "the certificate of 192.0.2.25:587",
    want_dials = { "192.0.2.25:587 servername=mail.example.org starttls=smtp" },
  },
  {
    name = "a server by address, no SNI",
    now = NOW, certs = { ["192.0.2.25:443"] = LEAF },
    rule = { host = "192.0.2.25", valid_days = 1 }, want = OK, want_dials = { "192.0.2.25:443" },
  },
  {
    name = "an IPv6 server, verified",
    now = NOW,
    certs = { ["[2001:db8::1]:8443"] = { pem = LEAF,
      verify_error = "x509: certificate is valid for www.example.com, example.com, 192.0.2.10, not 2001:db8::1" } },
    rule = { host = "2001:db8::1", port = 8443, verify = true }, want = NOK,
    want_out = "the certificate of [2001:db8::1]:8443 is not trusted: x509: certificate is valid for",
  },
  {
    name = "a trusted server",
    now = NOW, certs = { ["www.example.com:443"] = LEAF .. CA },
    rule = { host = "www.example.com", verify = "yes" }, want = OK, want_out = "is trusted and names the server",
  },
  {
    name = "an untrusted server",
    now = NOW,
    certs = { ["www.example.com:443"] = { pem = LEAF, verify_error = "x509: certificate signed by unknown authority" } },
    rule = { host = "www.example.com", verify = true }, want = NOK,
    want_out = "is not trusted: x509: certificate signed by unknown authority",
  },
  {
    name = "connection refused",
    now = NOW,
    rule = { host = "www.example.com", valid_days = 1 }, want = NOK,
    want_out = "can't get the certificate of www.example.com:443: dial tcp www.example.com:443: connect: connection refused",
  },
  {
    name = "a handshake failure",
    now = NOW, certs = { ["www.example.com:443"] = { error = "remote error: tls: handshake failure" } },
    rule = { host = "www.example.com", valid_days = 1 }, want = NOK, want_out = "remote error: tls: handshake failure",
  },
  {
    name = "STARTTLS mysql, through openssl",
    now = NOW, exec = { [SC_MYSQL] = { stdout = sclient(LEAF .. CA) } },
    rule = { host = "db.example.com", port = 3306, starttls = "mysql", chain = true, valid_days = 7 }, want = OK,
    want_ran = { SC_MYSQL }, want_stdin = { [SC_MYSQL] = "" },
    want_out = "certificate 2 of db.example.com:3306 (CN=Example Root CA,O=Example CA,C=FR) expires on 2036",
  },
  {
    name = "STARTTLS mysql, verified through openssl",
    now = NOW,
    exec = { [SC_MYSQL:gsub(" %-showcerts", " -verify_hostname db.example.com -showcerts")] = {
      stdout = sclient(LEAF, "62 (hostname mismatch)") } },
    rule = { host = "db.example.com", port = 3306, starttls = "mysql", verify = true }, want = NOK,
    want_out = "is not trusted: hostname mismatch (62)",
  },
  {
    name = "STARTTLS mysql, refused",
    now = NOW, exec = { [SC_MYSQL] = { rc = 1, stdout = "CONNECTED(00000003)\n",
      stderr = "MySQL server does not support SSL.\n" } },
    rule = { host = "db.example.com", port = 3306, starttls = "mysql", valid_days = 1 }, want = NOK,
    want_out = "can't get the certificate of db.example.com:3306: MySQL server does not support SSL.",
  },
  {
    name = "STARTTLS irc, openssl not installed",
    paths = { openssl = "" },
    rule = { host = "irc.example.com", port = 6667, starttls = "irc", valid_days = 1 }, want = NOK,
    want_out = "openssl is not installed: install the openssl package (needed for starttls irc)",
  },
  -- not fixable
  {
    name = "fixable: not fixable",
    action = "fixable", now = NOW, files = { ["/etc/ssl/www.pem"] = LEAF },
    rule = { path = "/etc/ssl/www.pem", valid_days = 60 }, want = NOK, want_out = "cert is not fixable",
  },
  {
    name = "fix: not fixable",
    action = "fix", now = NOW, files = { ["/etc/ssl/www.pem"] = LEAF },
    rule = { path = "/etc/ssl/www.pem", valid_days = 60 }, want = NOK, want_out = "cert is not fixable",
    want_files = { ["/etc/ssl/www.pem"] = LEAF },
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
