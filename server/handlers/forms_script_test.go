package serverhandlers

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"
	"github.com/go-redis/redis/v8"
	"github.com/spf13/viper"

	"github.com/opensvc/oc3/formrunner"
	"github.com/opensvc/oc3/util/git"
)

// scriptDir sets server.forms.script_dirs to a new directory, returned.
func scriptDir(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	old := viper.Get("server.forms.script_dirs")
	viper.Set("server.forms.script_dirs", []string{dir})
	t.Cleanup(func() { viper.Set("server.forms.script_dirs", old) })
	return dir
}

func writeScript(t *testing.T, path, content string) string {
	t.Helper()
	if err := os.WriteFile(path, []byte(content), 0o755); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestCheckFormScriptPath(t *testing.T) {
	dirs := []string{"/oc3/uploads/form_scripts"}
	for _, c := range []struct {
		path string
		ok   bool
	}{
		{"/oc3/uploads/form_scripts/a.sh", true},
		{"/oc3/uploads/form_scripts/sub/a.sh", true},
		{"/oc3/uploads/form_scripts", false},
		{"/oc3/uploads/form_scripts/../forms/x", false},
		{"/oc3/uploads/form_scriptsX/a.sh", false},
		{"/bin/sh", false},
		{"a.sh", false},
		{"", false},
	} {
		err := checkFormScriptPath(c.path, dirs)
		if (err == nil) != c.ok {
			t.Errorf("%q: %v, want ok %v", c.path, err, c.ok)
		}
	}
}

func TestResolveFormScript(t *testing.T) {
	dir := scriptDir(t)
	outside := t.TempDir()
	in := writeScript(t, filepath.Join(dir, "in.sh"), "#!/bin/sh\n")
	out := writeScript(t, filepath.Join(outside, "out.sh"), "#!/bin/sh\n")
	if err := os.Symlink(out, filepath.Join(dir, "escape.sh")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(in, filepath.Join(dir, "alias.sh")); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(dir, "sub"), 0o755); err != nil {
		t.Fatal(err)
	}
	dirs := formScriptDirs()
	if got, err := resolveFormScript(in, dirs); err != nil || got != in {
		t.Errorf("in: %q %v", got, err)
	}
	if got, err := resolveFormScript(filepath.Join(dir, "alias.sh"), dirs); err != nil || got != in {
		t.Errorf("a link inside: %q %v", got, err)
	}
	if _, err := resolveFormScript(filepath.Join(dir, "escape.sh"), dirs); !errors.Is(err, errFormScriptDir) {
		t.Errorf("a link out: %v", err)
	}
	if _, err := resolveFormScript(filepath.Join(dir, "sub"), dirs); err == nil {
		t.Errorf("a directory is no script")
	}
	if _, err := resolveFormScript(filepath.Join(dir, "none.sh"), dirs); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("missing: %v", err)
	}
	if _, err := resolveFormScript(out, dirs); !errors.Is(err, errFormScriptDir) {
		t.Errorf("outside: %v", err)
	}
}

// noCatalog is a lookup of an empty catalog.
func noCatalog(name, rev string) error { return git.ErrFormScriptNotFound }

func TestCheckFormScripts(t *testing.T) {
	dir := scriptDir(t)
	ok := "Outputs:\n- Dest: script\n  Path: " + dir + "/a.sh\n- Dest: db\n  Table: x\n"
	if err := checkFormScripts(ok, true, noCatalog); err != nil {
		t.Errorf("allowed: %v", err)
	}
	if err := checkFormScripts("Outputs:\n- Dest: script\n  Path: /bin/sh\n", true, noCatalog); err == nil || !strings.Contains(err.Error(), "server.forms.script_dirs") {
		t.Errorf("/bin/sh: %v", err)
	}
	if err := checkFormScripts("Outputs:\n- Dest: script\n", true, noCatalog); err == nil {
		t.Errorf("no Path accepted")
	}
	if err := checkFormScripts("Outputs:\n- Dest: rest\n  Path: /bin/sh\n", true, noCatalog); err != nil {
		t.Errorf("not a script output: %v", err)
	}
	// a Path is for the Managers: the scripts run on the collector
	var he *httpError
	if err := checkFormScripts(ok, false, noCatalog); !errors.As(err, &he) || he.status != http.StatusForbidden {
		t.Errorf("a FormsManager setting a Path: %v", err)
	}
}

// lines collects the lines of a script, by stream.
type lines struct {
	mu  sync.Mutex
	out []string
	err []string
}

func (l *lines) add(s string, stream int) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if stream == 0 {
		l.out = append(l.out, s)
	} else {
		l.err = append(l.err, s)
	}
}

// runnerAPI returns an Api whose scripts a test runner of its own Redis runs,
// until the test ends.
func runnerAPI(t *testing.T) *Api {
	t.Helper()
	mr := miniredis.RunT(t)
	r := redis.NewClient(&redis.Options{Addr: mr.Addr()})
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		_ = formrunner.TestRunner(ctx, r, slog.New(slog.NewTextHandler(io.Discard, nil)))
	}()
	t.Cleanup(func() {
		cancel()
		<-done
		_ = r.Close()
	})
	return &Api{Redis: r}
}

// A script output gets the variables of server.forms.script_env and of the
// submission, nothing of the server.
func TestRunFormScriptEnvironment(t *testing.T) {
	dir := scriptDir(t)
	t.Setenv("OC3_DB_PASSWORD", "secret")
	old := viper.Get("server.forms.script_env")
	viper.Set("server.forms.script_env", map[string]string{"proxy_url": "http://proxy:3128"})
	t.Cleanup(func() { viper.Set("server.forms.script_env", old) })
	s := writeScript(t, filepath.Join(dir, "env.sh"), "#!/bin/sh\nenv\necho \"$1|$2\"\nexit 3\n")
	var l lines
	a := runnerAPI(t)
	code, err := a.runFormScript(context.Background(), formScriptRun{
		Path:    s,
		Args:    []string{`{"a":1}`, "out1"},
		Vars:    formScriptVars(map[string]string{"OC3_FORM_ID": "7"}),
		Timeout: 10 * time.Second,
	}, l.add)
	if err != nil || code != 3 {
		t.Fatalf("code %d, err %v", code, err)
	}
	all := strings.Join(l.out, "")
	for _, want := range []string{"OC3_FORM_ID=7\n", "PROXY_URL=http://proxy:3128\n", `{"a":1}|out1` + "\n"} {
		if !strings.Contains(all, want) {
			t.Errorf("stdout lacks %q:\n%s", want, all)
		}
	}
	if strings.Contains(all, "OC3_DB_PASSWORD") || strings.Contains(all, "secret") {
		t.Errorf("the environment of the server leaked:\n%s", all)
	}
}
