package compobj

import (
	"strings"
	"testing"
)

// libProbe exercises the shared libraries through a class of tests.
const libProbe = `
local account = require("account")
local om = require("om")
local text = require("text")
local obj = { class = "libprobe", prefix = "OSVC_COMP_LIBPROBE_" }
function obj.check(rule)
  if rule.t == "user" then
    local u, err = account.user(rule.name)
    if u == nil then log.info("user %s: %s", rule.name, tostring(err)); return NA end
    log.info("user %s uid=%d gid=%d home=%s", u.name, u.uid, u.gid, u.home)
    local g = account.group(u.gid)
    log.info("group %s members=%s", g.name, table.concat(g.members, ","))
  elseif rule.t == "names" then
    log.info("valid=%s invalid=%s deletable=%s", tostring(account.valid_name("bob")),
      tostring(account.valid_name("-bob") ~= nil), tostring(account.valid_name("-bob", true)))
  elseif rule.t == "om" then
    local item = om.get("node", "node.env")
    log.info("env=%s", item.value)
    local c = om.collector()
    log.info("collector=%s user=%s password=%s", c.url, c.user, c.password)
    log.info("safe=%s", tostring(om.safe_get("safe://12")))
    log.info("bad=%s", select(2, om.safe_get("safe://../x")))
  elseif rule.t == "text" then
    log.info("[%s] %d %d %s", text.trim("  a b \n"), #text.lines("a\nb\n"), #text.split("a,,b", ","), text.join({"x", "y"}))
  end
  return OK
end
local OMJSON = '[{"keyword":"node.env","value":"PRD"},{"keyword":"collector.server","value":"https://coll.example.com/"},{"keyword":"node.uuid","value":"u-1"}]'
obj.tests = {
  { name = "getent", rule = { t = "user", name = "bob" },
    exec = { ["getent passwd -- bob"] = { stdout = "bob:x:1001:100:Bob:/home/bob:/bin/sh\n" },
             ["getent group -- 100"] = { stdout = "users:x:100:bob,alice\n" } },
    want = OK, want_out = { "user bob uid=1001 gid=100 home=/home/bob", "group users members=bob,alice" } },
  { name = "getent unknown", rule = { t = "user", name = "nobody2" },
    exec = { ["getent passwd -- nobody2"] = { rc = 2 } }, want = NA },
  { name = "no getent: the local files", rule = { t = "user", name = "bob" },
    paths = { getent = "" },
    files = { ["/etc/passwd"] = "root:x:0:0::/root:/bin/sh\nbob:x:1001:100::/home/bob:/bin/sh\n",
              ["/etc/group"] = "users:x:100:\n" },
    want = OK, want_out = "user bob uid=1001 gid=100" },
  { name = "names", rule = { t = "names" }, want = OK, want_out = "valid=nil invalid=true deletable=nil" },
  { name = "om", rule = { t = "om" }, env = { OSVC_OM = "/usr/bin/om" },
    exec = { ["/usr/bin/om node config get --format json"] = { stdout = OMJSON },
             ["/usr/bin/om node config get --format json --eval"] = { stdout = OMJSON } },
    urls = { ["https://coll.example.com/api/safe/12/download"] = "secret" },
    want = OK, want_out = { "env=PRD", "collector=https://coll.example.com/api user=node1.example.com password=u-1",
                            "safe=secret", "bad=invalid safe uri" } },
  { name = "text", rule = { t = "text" }, want = OK, want_out = "[a b] 2 3 x\ny\n" },
}
return obj
`

func TestLibraries(t *testing.T) {
	results, err := RunTests(t.Context(), "libprobe.lua", []byte(libProbe), Builtin)
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range results {
		if !r.OK {
			t.Errorf("%s:\n%s\noutput:\n%s", r.Name, strings.Join(r.Failures, "\n"), r.Output)
		}
	}
}
