package compobj

import (
	"context"
	"io/fs"
	"strings"
	"testing"
	"testing/fstest"
	"time"
)

// The tests of every builtin class pass on mock hosts.
func TestBuiltinClasses(t *testing.T) {
	names, err := fs.Glob(Builtin, "*.lua")
	if err != nil || len(names) == 0 {
		t.Fatalf("no builtin class: %v", err)
	}
	for _, name := range names {
		t.Run(name, func(t *testing.T) {
			src, err := fs.ReadFile(Builtin, name)
			if err != nil {
				t.Fatal(err)
			}
			info, err := Load(name, src, Builtin)
			if err != nil {
				t.Fatal(err)
			}
			if info.Description == "" || info.Example == nil || info.Form == nil {
				t.Errorf("%s has no description, example or form", name)
			}
			results, err := RunTests(t.Context(), name, src, Builtin)
			if err != nil {
				t.Fatal(err)
			}
			for _, r := range results {
				if !r.OK {
					t.Errorf("%s: %s\n%s\noutput:\n%s", name, r.Name, strings.Join(r.Failures, "\n"), r.Output)
				}
			}
		})
	}
}

const probe = `
local obj = { class = "probe", prefix = "OSVC_COMP_PROBE_", aliases = { "probe_alias" } }
function obj.check(rule)
  log.info("io=%s os=%s load=%s dofile=%s", tostring(io), tostring(os), tostring(load), tostring(dofile))
  local ok, err = pcall(fs.write, "/etc/probe", "x")
  log.info("write: %s", tostring(err))
  ok, err = pcall(cmd.change, { "touch", "/etc/probe" })
  log.info("change: %s", tostring(err))
  ok, err = pcall(sys.signal, 1, "HUP")
  log.info("signal: %s", tostring(err))
  ok, err = pcall(require, "../etc/passwd")
  log.info("require: %s", tostring(err))
  return OK
end
function obj.fix(rule)
  fs.write("/etc/probe", rule.v)
  return OK
end
return obj
`

func probeEngine() (*Engine, *MockHost, *strings.Builder) {
	m := NewMockHost()
	var out strings.Builder
	classes := fstest.MapFS{"probe.lua": {Data: []byte(probe)}}
	return &Engine{Host: m, Classes: Layered(Builtin, classes), Out: &out, Err: &out}, m, &out
}

// A class reaches no library of Lua but those given, and a check changes
// nothing, whatever it does.
func TestSandbox(t *testing.T) {
	e, m, out := probeEngine()
	if got := e.Run(context.Background(), "probe", "", ActionCheck, []any{map[string]any{}}); got != ExitOK {
		t.Fatalf("got %d\n%s", got, out)
	}
	for _, want := range []string{
		"io=nil os=nil load=nil dofile=nil",
		"write: <string>:5: fs.write refused: a check changes nothing",
		"change: <string>:7: cmd.change refused",
		"signal: <string>:9: sys.signal refused",
		"require: <string>:11: bad argument #1 to (anonymous) (invalid library name)",
	} {
		if !strings.Contains(strings.ReplaceAll(out.String(), "probe.lua", "<string>"), want) {
			t.Errorf("output has no %q:\n%s", want, out)
		}
	}
	if _, ok := m.Files["/etc/probe"]; ok {
		t.Error("the check wrote a file")
	}
	if len(m.Ran) != 0 {
		t.Errorf("the check ran %v", m.Ran)
	}
}

// The rules come from the environment variables of the prefix, in the
// order of their names, a list holding several, the wildcards replaced.
func TestRulesOfTheEnvironment(t *testing.T) {
	e, m, out := probeEngine()
	m.Env["OSVC_COMP_PROBE_2"] = `[{"v":"%%SHORT_HOSTNAME%%"},{"v":"%%ENV:FOO%%"}]`
	m.Env["OSVC_COMP_PROBE_1"] = `{"v":"%%HOSTNAME%%"}`
	m.Env["FOO"] = "bar"
	_ = m.Mkdir("/etc", 0o755)
	rules := Rules(m, "OSVC_COMP_PROBE_")
	want := []string{"node1.example.com", "node1", "bar"}
	if len(rules) != len(want) {
		t.Fatalf("rules %v", rules)
	}
	for i, w := range want {
		if got := rules[i].(map[string]any)["v"]; got != w {
			t.Errorf("rule %d: %v, want %s", i, got, w)
		}
	}
	// a fix writes, through the alias of the class, the last rule winning
	if got := e.Run(context.Background(), "probe_alias", "", ActionFix, nil); got != ExitOK {
		t.Fatalf("fix: %d\n%s", got, out)
	}
	if got := m.Files["/etc/probe"].Content; got != "bar" {
		t.Errorf("fix wrote %q", got)
	}
	if got := e.Run(context.Background(), "probe", "OSVC_COMP_NONE_", ActionCheck, nil); got != ExitNA {
		t.Errorf("no rule: %d, want NA", got)
	}
}

// A prefix naming a variable is that variable alone, a variable whose name
// extends it another rule; a prefix naming none is all the variables it
// starts.
func TestRulesOfAVariableAlone(t *testing.T) {
	_, m, _ := probeEngine()
	m.Env["OSVC_COMP_KMOD_HFS"] = `{"v":"hfs"}`
	m.Env["OSVC_COMP_KMOD_HFSPLUS"] = `{"v":"hfsplus"}`
	m.Env["OSVC_COMP_KMOD_HFS_X"] = `{"v":"hfs_x"}`
	got := func(prefix string) []string {
		var l []string
		for _, r := range Rules(m, prefix) {
			l = append(l, r.(map[string]any)["v"].(string))
		}
		return l
	}
	if l := got("OSVC_COMP_KMOD_HFS"); len(l) != 1 || l[0] != "hfs" {
		t.Errorf("variable alone: %v", l)
	}
	if l := got("OSVC_COMP_KMOD_HFSPLUS"); len(l) != 1 || l[0] != "hfsplus" {
		t.Errorf("other variable: %v", l)
	}
	if l := got("OSVC_COMP_KMOD_"); len(l) != 3 || l[0] != "hfs" || l[1] != "hfsplus" || l[2] != "hfs_x" {
		t.Errorf("prefix of several: %v", l)
	}
	if l := got("OSVC_COMP_KMOD_H"); len(l) != 3 {
		t.Errorf("prefix naming no variable: %v", l)
	}
}

// A class of the collector never replaces a builtin one.
func TestLayeredClasses(t *testing.T) {
	extra := fstest.MapFS{"sysctl.lua": {Data: []byte("return {}")}, "mine.lua": {Data: []byte("x")}}
	l := Layered(Builtin, extra)
	b, err := fs.ReadFile(l, "sysctl.lua")
	if err != nil || !strings.Contains(string(b), "OSVC_COMP_SYSCTL_") {
		t.Errorf("sysctl.lua replaced: %v", err)
	}
	if _, err := fs.ReadFile(l, "mine.lua"); err != nil {
		t.Errorf("mine.lua: %v", err)
	}
	names, _ := fs.Glob(l, "*.lua")
	if !strings.Contains(strings.Join(names, ","), "mine.lua") {
		t.Errorf("glob: %v", names)
	}
}

func TestParseMode(t *testing.T) {
	for in, want := range map[any]int{"644": 0o644, "0755": 0o755, float64(600): 0o600, "4755": 0o4755} {
		if got, err := ParseMode(in); err != nil || got != want {
			t.Errorf("%v: %o %v, want %o", in, got, err, want)
		}
	}
	for _, in := range []any{"9", "abc", float64(10000), true} {
		if _, err := ParseMode(in); err == nil {
			t.Errorf("%v accepted", in)
		}
	}
}

func TestMerge(t *testing.T) {
	for _, c := range [][3]int{{ExitOK, ExitNA, ExitOK}, {ExitNA, ExitNA, ExitNA}, {ExitOK, ExitNOK, ExitNOK}, {ExitNOK, ExitNA, ExitNOK}} {
		if got := MergeExitCodes(c[0], c[1]); got != c[2] {
			t.Errorf("%d+%d: %d, want %d", c[0], c[1], got, c[2])
		}
	}
}

// A fix removes the backups of the sessions older than a week, as the
// classes leave copies there, and keeps the recent ones.
func TestPurgeBackups(t *testing.T) {
	e, m, out := probeEngine()
	_ = m.Mkdir("/etc", 0o755)
	m.Env["OSVC_PATH_VAR"] = "/var/lib/opensvc"
	old := m.Clock.Add(-8 * 24 * time.Hour)
	m.AddFile("/var/lib/opensvc/compliance_backup/old/etc/x", &MockFile{Type: "file", MTime: old})
	m.Files["/var/lib/opensvc/compliance_backup/old"].MTime = old
	m.AddFile("/var/lib/opensvc/compliance_backup/new/etc/x", &MockFile{Type: "file"})
	if got := e.Run(context.Background(), "probe", "", ActionCheck, []any{map[string]any{"v": "x"}}); got != ExitOK {
		t.Fatalf("check: %d\n%s", got, out)
	}
	if _, ok := m.Files["/var/lib/opensvc/compliance_backup/old"]; !ok {
		t.Fatal("a check purged the backups")
	}
	if got := e.Run(context.Background(), "probe", "", ActionFix, []any{map[string]any{"v": "x"}}); got != ExitOK {
		t.Fatalf("fix: %d\n%s", got, out)
	}
	if _, ok := m.Files["/var/lib/opensvc/compliance_backup/old/etc/x"]; ok {
		t.Error("the old backup is kept")
	}
	if _, ok := m.Files["/var/lib/opensvc/compliance_backup/new/etc/x"]; !ok {
		t.Error("the recent backup is removed")
	}
}

// The regular expressions are those of Go.
func TestRegexp(t *testing.T) {
	src := `
local obj = { class = "rx", prefix = "OSVC_COMP_RX_" }
function obj.check(rule)
  local r, err = re.compile("^(?P<k>[a-z]+)=(\\d+)$")
  log.info("%s %s", tostring(r:match("abc=12")), tostring(r:match("abc=x")))
  log.info("%s", table.concat(r:find("ab=3"), ","))
  log.info("%s", r:replace_all("a=1", "${k}:$2"))
  log.info("%s", table.concat(re.compile("o+"):find_all("foo boo"), ","))
  log.info("%s", select(2, re.compile("(")))
  log.info("%s", re.quote("a.b"))
  log.info("%d", sys.time())
  return OK
end
obj.tests = { { name = "re", rule = {}, want = OK, now = 1000,
  want_out = { "true false", "ab=3,ab,3", "a:1", "oo,oo", "missing closing )", "a\\.b", "1000" } } }
return obj
`
	results, err := RunTests(t.Context(), "rx.lua", []byte(src), Builtin)
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range results {
		if !r.OK {
			t.Errorf("%s:\n%s\noutput:\n%s", r.Name, strings.Join(r.Failures, "\n"), r.Output)
		}
	}
}
