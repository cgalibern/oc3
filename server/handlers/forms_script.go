package serverhandlers

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/spf13/viper"

	"github.com/opensvc/oc3/formrunner"
	"github.com/opensvc/oc3/util/git"
)

// The script outputs of the forms run a script of the catalog
// (form_scripts.go) or, as the historical collector did, a script of the
// collector host, only from the directories of server.forms.script_dirs. They
// run in a form runner, never in the server, with an environment of their
// own and a timeout killing them and what they started (formrunner).

// errFormScriptDir tells the path of a script output is not in an allowed
// directory.
var errFormScriptDir = errors.New("not in a directory of server.forms.script_dirs")

// formScriptDirs returns the allowed directories, cleaned.
func formScriptDirs() []string {
	var l []string
	for _, d := range viper.GetStringSlice("server.forms.script_dirs") {
		if d = strings.TrimSpace(d); d != "" && filepath.IsAbs(d) {
			l = append(l, filepath.Clean(d))
		}
	}
	return l
}

// within tells p is under one of the directories, not the directory itself.
func within(p string, dirs []string) bool {
	for _, d := range dirs {
		if strings.HasPrefix(p, strings.TrimSuffix(d, "/")+"/") {
			return true
		}
	}
	return false
}

// checkFormScriptPath checks, as a form is saved, that the path of a script
// output is absolute and under an allowed directory once cleaned: the script
// may not be installed yet, its links are followed at run.
func checkFormScriptPath(path string, dirs []string) error {
	if path == "" {
		return errors.New("a script output needs a Path")
	}
	if !filepath.IsAbs(path) {
		return fmt.Errorf("the script %s is not an absolute path", path)
	}
	if !within(filepath.Clean(path), dirs) {
		return fmt.Errorf("the script %s is %w", path, errFormScriptDir)
	}
	return nil
}

// resolveFormScript returns the script to run: the path with its links
// followed, a regular file under an allowed directory, the directory with its
// links followed too.
func resolveFormScript(path string, dirs []string) (string, error) {
	if err := checkFormScriptPath(path, dirs); err != nil {
		return "", err
	}
	real, err := filepath.EvalSymlinks(path)
	if err != nil {
		return "", err
	}
	var realDirs []string
	for _, d := range dirs {
		if r, err := filepath.EvalSymlinks(d); err == nil {
			realDirs = append(realDirs, r)
		}
	}
	if !within(real, realDirs) {
		return "", fmt.Errorf("the script %s leads to %s, %w", path, real, errFormScriptDir)
	}
	st, err := os.Stat(real)
	if err != nil {
		return "", err
	}
	if !st.Mode().IsRegular() {
		return "", fmt.Errorf("the script %s is not a file", path)
	}
	return real, nil
}

// formScriptLookup tells whether the catalog has the script name at the
// revision rev (the head when ""): nil when it has, ErrFormScriptNotFound of
// util/git when not.
type formScriptLookup func(name, rev string) error

// checkFormScripts checks the script outputs of a form definition, as it is
// saved: an output runs a script of the catalog, Script naming it maybe at a
// revision, there; or, as the historical collector did, the script at Path,
// in an allowed directory, which only a Manager may set, the scripts being
// theirs to manage. A definition that does not parse is the business of its
// own checks.
func checkFormScripts(yamlText string, manager bool, lookup formScriptLookup) error {
	v, err := parseFormYaml(yamlText)
	if err != nil {
		return nil
	}
	def, ok := v.(map[string]any)
	if !ok {
		return nil
	}
	dirs := formScriptDirs()
	for _, output := range defMaps(def, "Outputs") {
		if defString(output, "Dest") != "script" {
			continue
		}
		ref, path := defString(output, "Script"), defString(output, "Path")
		switch {
		case ref != "" && path != "":
			return httpErrorf(http.StatusBadRequest, "a script output names a Script of the catalog or a Path, not both")
		case ref != "":
			name, rev, err := parseFormScriptRef(ref)
			if err != nil {
				return httpErrorf(http.StatusBadRequest, "%s", err)
			}
			if err := lookup(name, rev); errors.Is(err, git.ErrFormScriptNotFound) {
				if rev != "" {
					return httpErrorf(http.StatusBadRequest, "the catalog has no script %s at revision %s", name, rev)
				}
				return httpErrorf(http.StatusBadRequest, "the catalog has no script %s", name)
			} else if err != nil {
				return err
			}
		default:
			if err := checkFormScriptPath(path, dirs); err != nil {
				return httpErrorf(http.StatusBadRequest, "%s", err)
			}
			if !manager {
				return httpErrorf(http.StatusForbidden, "a script output runs a Script of the catalog: a Path needs the Manager privilege")
			}
		}
	}
	return nil
}

// parseFormScriptRef splits the Script of an output, name or name@revision.
func parseFormScriptRef(ref string) (name, rev string, err error) {
	name, rev, _ = strings.Cut(strings.TrimSpace(ref), "@")
	if !git.ValidFormScriptName(name) {
		return "", "", fmt.Errorf("invalid script name %q", name)
	}
	if rev != "" && !git.ValidFormScriptRev(rev) {
		return "", "", fmt.Errorf("invalid revision %q of the script %s: a commit id, 7 hexadecimal digits at least", rev, name)
	}
	return name, rev, nil
}

// formScriptVars returns the variables of a script output, over the PATH,
// HOME, TMPDIR and LANG of its own (formrunner.Env): those of
// server.forms.script_env and those of the submission; nothing of the server.
func formScriptVars(submission map[string]string) map[string]string {
	m := map[string]string{}
	for k, v := range viper.GetStringMapString("server.forms.script_env") {
		m[strings.ToUpper(k)] = v
	}
	for k, v := range submission {
		m[k] = v
	}
	return m
}

// formScriptTimeout returns how long a script may run.
func formScriptTimeout() time.Duration {
	d := viper.GetDuration("server.forms.script_timeout")
	if d <= 0 {
		return 5 * time.Minute
	}
	return d
}

// formScriptRun is a script output to run: a script of the catalog, Name of
// Runtime with its Content, or the script of the collector host at Path.
type formScriptRun struct {
	Name    string
	Runtime string
	Content []byte
	Path    string
	Args    []string
	Vars    map[string]string
	Timeout time.Duration
	// Stdin, Files and Result, as formrunner.Spec has them.
	Stdin  []byte
	Files  map[string][]byte
	Result *[]byte
	// Hosts and Networks the script may reach, through the egress proxy of
	// the form runner.
	Hosts    []formrunner.HostRule
	Networks []string
	// ResultsID is the submission the run is of, to cancel it.
	ResultsID int64
}

// runFormScript has a form runner run the script, never the server: the
// script of the host at Path is handed to it with its content, the runner
// having none of the files of the collector. Each line of its output goes to
// onLine, stream 0 for stdout, 1 for stderr. It returns the exit code, and an
// error when the script could not run, formrunner.ErrNoRunner when no runner
// took it, formrunner.ErrTimeout when it was killed past its timeout. The
// run is counted, and cancelled by cancelFormScripts.
func (a *Api) runFormScript(ctx context.Context, r formScriptRun, onLine func(line string, stream int)) (code int, err error) {
	a.registerFormScriptGauges()
	begin := time.Now()
	defer func() {
		formScriptRuns.WithLabelValues(formScriptOutcome(code, err)).Inc()
		formScriptDuration.Observe(time.Since(begin).Seconds())
	}()
	if a.Redis == nil {
		return -1, errors.New("the form scripts run by a form runner, through Redis")
	}
	jobID := newFormScriptJobID()
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	if r.ResultsID > 0 {
		defer a.trackFormScript(ctx, r.ResultsID, jobID, cancel)()
	}
	job := formrunner.Job{ID: jobID, Name: r.Name, Runtime: r.Runtime, Content: r.Content, Args: r.Args, Env: r.Vars, Timeout: r.Timeout,
		Stdin: r.Stdin, Files: r.Files, Hosts: r.Hosts, Networks: r.Networks, Result: r.Result != nil}
	if r.Path != "" {
		b, err := readFormScript(r.Path)
		if err != nil {
			return -1, err
		}
		// executed itself, by its #! line
		job.Name, job.Runtime, job.Content = filepath.Base(r.Path), "binary", b
	}
	return formrunner.Client{Redis: a.Redis, Pickup: viper.GetDuration("server.forms.runner_pickup_timeout")}.Run(ctx, job, r.Result, onLine)
}

// readFormScript reads the script of the host at path, as large as a script
// of the catalog may be.
func readFormScript(path string) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	b, err := io.ReadAll(io.LimitReader(f, git.MaxFormScriptSize+1))
	if err != nil {
		return nil, err
	}
	if len(b) > git.MaxFormScriptSize {
		return nil, fmt.Errorf("the script %s is larger than the %d bytes a runner takes", path, git.MaxFormScriptSize)
	}
	return b, nil
}

// formScriptRuntimeCheck returns the check of the runtime of a script of
// the catalog, as it is saved: a form runner alive has it, or the runtime is
// known when none is alive to tell, the run telling then.
func (a *Api) formScriptRuntimeCheck(ctx context.Context) func(runtime string) error {
	var runners []formrunner.RunnerInfo
	var err error
	if a.Redis != nil {
		runners, err = formrunner.Runners(ctx, a.Redis)
	}
	return func(runtime string) error {
		if _, ok := formrunner.Runtimes[runtime]; !ok {
			_, err := formrunner.Interpreter(runtime)
			return err
		}
		if err != nil || len(runners) == 0 {
			return nil
		}
		for _, r := range runners {
			if slices.Contains(r.Runtimes, runtime) {
				return nil
			}
		}
		return fmt.Errorf("the runtime %s is not installed on the form runners", runtime)
	}
}
