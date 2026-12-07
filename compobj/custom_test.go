package compobj

import (
	"archive/tar"
	"bytes"
	"context"
	"encoding/json"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const motdClass = `
local obj = {
  class = "motd",
  prefix = "OSVC_COMP_MOTD_",
  aliases = { "motd_text" },
  description = "the message of the day",
}
function obj.check(rule)
  local s = fs.read("/etc/motd")
  if s == rule.text then return OK end
  log.err("motd differs")
  return NOK
end
function obj.fix(rule)
  fs.write("/etc/motd", rule.text)
  return OK
end
obj.tests = {
  { name = "on target", files = { ["/etc/motd"] = "hi" }, rule = { text = "hi" }, want = OK },
  { name = "fixed", action = "fix", files = { ["/etc/motd"] = "x" }, rule = { text = "hi" },
    want = OK, want_files = { ["/etc/motd"] = "hi" } },
}
return obj
`

func TestCheckClass(t *testing.T) {
	if _, err := CheckClass("motd", []byte(motdClass), nil); err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		name, src, want string
		others          map[string][]byte
	}{
		{"sysctl", motdClass, "builtin class sysctl", nil},
		{"authkey_list", motdClass, "builtin class authkey", nil},
		{"Motd", motdClass, "invalid class name", nil},
		{"other", motdClass, "its file must be motd.lua", nil},
		{"motd", strings.Replace(motdClass, `"motd_text"`, `"sysctl"`, 1), "the alias sysctl is a name of the builtin class sysctl", nil},
		{"motd", motdClass, "the alias motd_text is a name of the class banner",
			map[string][]byte{"banner": []byte(strings.NewReplacer(`"motd"`, `"banner"`).Replace(motdClass))}},
		{"motd", "return 1", "no class table", nil},
		{"motd", "syntax error(", "motd.lua", nil},
	} {
		_, err := CheckClass(c.name, []byte(c.src), c.others)
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: error %v, want %q", c.name, err, c.want)
		}
	}
}

func TestTestClass(t *testing.T) {
	rep := TestClass(t.Context(), "motd", []byte(motdClass), nil)
	if !rep.OK() || len(rep.Tests) != 2 || rep.Info.Class != "motd" {
		t.Fatalf("report %+v", rep)
	}
	bad := strings.Replace(motdClass, `rule = { text = "hi" }, want = OK }`, `rule = { text = "ho" }, want = OK }`, 1)
	rep = TestClass(t.Context(), "motd", []byte(bad), nil)
	if rep.OK() || len(rep.Failed()) != 1 || rep.Failed()[0] != "on target" {
		t.Errorf("report of a failing test %+v", rep)
	}
	notests := strings.Replace(motdClass, "obj.tests =", "local _ =", 1)
	if rep := TestClass(t.Context(), "motd", []byte(notests), nil); rep.OK() || rep.Error == "" {
		t.Errorf("report of a class without tests %+v", rep)
	}
}

func TestUsable(t *testing.T) {
	banner := []byte(strings.NewReplacer(`"motd"`, `"banner"`).Replace(motdClass))
	ok, skipped := Usable(map[string][]byte{
		"motd":   []byte(motdClass),
		"banner": banner,
		"sysctl": []byte(motdClass),
	})
	// banner first: it keeps the alias motd_text
	if _, found := ok["banner"]; !found || len(ok) != 1 {
		t.Errorf("usable %v", ok)
	}
	if !strings.Contains(skipped["motd"], "motd_text") || !strings.Contains(skipped["sysctl"], "builtin") {
		t.Errorf("skipped %v", skipped)
	}
}

func TestWriteArchiveCustom(t *testing.T) {
	bin := filepath.Join(t.TempDir(), BinaryName("linux-arm64"))
	if err := os.WriteFile(bin, []byte("ELF"), 0o755); err != nil {
		t.Fatal(err)
	}
	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)
	m, err := WriteArchive(tw, "compliance", bin, "linux-arm64", "abc", map[string][]byte{
		"motd":   []byte(motdClass),
		"sysctl": []byte("return {}"),
	})
	if err != nil {
		t.Fatal(err)
	}
	_ = tw.Close()
	entries := map[string]string{}
	var manifest Manifest
	r := tar.NewReader(&buf)
	for {
		h, err := r.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			t.Fatal(err)
		}
		b, _ := io.ReadAll(r)
		entries[h.Name] = h.Linkname + string(b)
		if h.Name == "compliance/com.opensvc/manifest.json" {
			_ = json.Unmarshal(b, &manifest)
		}
	}
	if entries["compliance/com.opensvc/classes/motd.lua"] != motdClass {
		t.Error("the class of the collector is not in classes/")
	}
	for _, l := range []string{"motd", "motd_text", "sysctl"} {
		if entries["compliance/com.opensvc/"+l] != "compobj" {
			t.Errorf("no symlink %s", l)
		}
	}
	if _, ok := entries["compliance/com.opensvc/classes/sysctl.lua"]; ok {
		t.Error("a class of the collector named after a builtin one is shipped")
	}
	if len(manifest.Custom) != 1 || manifest.Custom[0] != "motd" || manifest.Skipped["sysctl"] == "" || len(m.Skipped) != 1 {
		t.Errorf("manifest %+v", manifest)
	}

	// the engine of the node finds the class of the collector next to it
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "motd.lua"), []byte(motdClass), 0o644); err != nil {
		t.Fatal(err)
	}
	host := NewMockHost()
	host.AddFile("/etc/motd", &MockFile{Type: "file", Content: "hi"})
	e := &Engine{Host: host, Classes: Layered(Builtin, DirFS(dir)), Out: io.Discard, Err: io.Discard}
	if got := e.Run(t.Context(), "motd_text", "", ActionCheck, []any{map[string]any{"text": "hi"}}); got != ExitOK {
		t.Errorf("run by its alias: %d", got)
	}
}

// TestClassLoops checks a class that loops, in its chunk or in a test, ends
// within the bounds rather than holding the collector.
func TestClassLoops(t *testing.T) {
	start := time.Now()
	if _, err := Load("motd.lua", []byte("while true do end"), Builtin); err == nil {
		t.Error("a chunk looping loads")
	}
	looping := strings.Replace(motdClass, "local s = fs.read(\"/etc/motd\")", "while true do end", 1)
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
	defer cancel()
	rep := TestClass(ctx, "motd", []byte(looping), nil)
	if rep.OK() || len(rep.Failed()) == 0 {
		t.Errorf("report of a class looping %+v", rep)
	}
	if d := time.Since(start); d > LoadTimeout+5*time.Second {
		t.Errorf("took %s", d)
	}
}

func TestTestBuiltin(t *testing.T) {
	src, err := fs.ReadFile(Builtin, "sysctl.lua")
	if err != nil {
		t.Fatal(err)
	}
	if rep := TestBuiltin(t.Context(), "sysctl", src); !rep.OK() || rep.Info.Class != "sysctl" {
		t.Errorf("report %+v", rep)
	}
	// the check of a class of the collector refuses the name
	if rep := TestClass(t.Context(), "sysctl", src, nil); rep.OK() {
		t.Error("TestClass accepts a builtin name")
	}
}
