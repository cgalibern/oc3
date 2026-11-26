package serverhandlers

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/labstack/echo/v4"
	"github.com/spf13/viper"
	"gopkg.in/yaml.v3"

	"github.com/opensvc/oc3/formrunner"
	"github.com/opensvc/oc3/server"
	"github.com/opensvc/oc3/util/echolog"
	"github.com/opensvc/oc3/util/egress"
	"github.com/opensvc/oc3/util/git"
)

// The catalog of the form scripts: the scripts the script outputs of the
// forms run, kept in a git repository of their own (util/git FormScripts),
// each with a manifest saying how it runs. A Manager manages them; a
// FormsManager picks one for an output, Script: <name>[@<revision>]. The
// scripts run in a form runner, as the scripts of the allowed directories do
// (forms_script.go).

func formScripts() git.FormScripts {
	return git.FormScripts{Dir: viper.GetString("server.directories.form_scripts")}
}

// formScriptManifest is the manifest of a script, manifest.json.
type formScriptManifest struct {
	// Runtime is how the script runs: by an interpreter, or itself.
	Runtime string `json:"runtime"`
	// Timeout bounds the run, at most server.forms.script_timeout.
	Timeout     string `json:"timeout,omitempty"`
	Description string `json:"description,omitempty"`
	// Hosts are those the script may connect to, through the egress proxy of
	// the form runner: name, name:port, *.domain, at their public addresses,
	// or in Networks.
	Hosts    []string `json:"hosts,omitempty"`
	Networks []string `json:"networks,omitempty"`
	// Connectors are the form connectors whose url and secrets the script
	// gets, their hosts and networks allowed.
	Connectors []string `json:"connectors,omitempty"`
	// API gives the script a token of the submitter, for the collector API,
	// valid while it runs.
	API bool `json:"api,omitempty"`
}

// parseFormScriptManifest reads a manifest, known keys only.
func parseFormScriptManifest(b []byte) (formScriptManifest, error) {
	var m formScriptManifest
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&m); err != nil {
		return m, fmt.Errorf("invalid manifest: %w", err)
	}
	return m, nil
}

// check refuses a manifest the collector can't run: an unknown runtime or
// one it has not, as runtime checks, a timeout that is no duration or longer
// than allowed.
func (m formScriptManifest) check(runtime func(string) error) error {
	if err := runtime(m.Runtime); err != nil {
		return err
	}
	for _, h := range m.Hosts {
		if _, err := formrunner.ParseHost(h); err != nil {
			return err
		}
	}
	if _, err := egress.ParsePrefixes(m.Networks); err != nil {
		return fmt.Errorf("invalid networks: %w", err)
	}
	for _, name := range m.Connectors {
		if !formConnectorName.MatchString(name) {
			return fmt.Errorf("invalid connector name %q", name)
		}
	}
	if m.Timeout != "" {
		d, err := time.ParseDuration(m.Timeout)
		if err != nil || d <= 0 {
			return fmt.Errorf("invalid timeout %q: a duration, as 30s or 2m", m.Timeout)
		}
		if max := formScriptTimeout(); d > max {
			return fmt.Errorf("the timeout %s is longer than server.forms.script_timeout, %s", d, max)
		}
	}
	return nil
}

// timeout is how long the script may run: its own timeout, within
// server.forms.script_timeout.
func (m formScriptManifest) timeout() time.Duration {
	max := formScriptTimeout()
	if d, err := time.ParseDuration(m.Timeout); err == nil && d > 0 && d < max {
		return d
	}
	return max
}

// catalogFormScript is the lookup of the scripts of the catalog the outputs
// name.
func catalogFormScript(name, rev string) error {
	_, err := formScripts().Get(name, rev)
	return err
}

// checkFormFieldsScripts checks the script outputs of the definition of a
// form being saved, for the caller.
func checkFormFieldsScripts(c echo.Context, fields map[string]any) error {
	yamlText, ok := fields["form_yaml"].(string)
	if !ok || yamlText == "" {
		return nil
	}
	return checkFormScripts(yamlText, IsManager(c), catalogFormScript)
}

// requireFormsManagerOrManager is the privilege to read the catalog.
func requireFormScriptsReader(c echo.Context) error { return requireFormsManager(c) }

// requireFormScriptsWriter is the privilege to change the catalog: the
// scripts run on the collector, they are the Managers' to manage.
func requireFormScriptsWriter(c echo.Context) error {
	if !IsAuthByUser(c) {
		return httpErrorf(http.StatusUnauthorized, "user authentication required")
	}
	if !IsManager(c) {
		return httpErrorf(http.StatusForbidden, "the form scripts are managed by the Managers")
	}
	return nil
}

// isText tells a content shown as text: valid UTF-8, no NUL.
func isText(b []byte) bool { return utf8.Valid(b) && !bytes.ContainsRune(b, 0) }

func toFormScript(s git.FormScript) server.FormScript {
	m, _ := parseFormScriptManifest(s.Manifest)
	out := server.FormScript{Name: s.Name, Runtime: server.FormScriptRuntime(m.Runtime), Changed: toComplianceModuleCommit(s.Changed)}
	if m.Timeout != "" {
		out.Timeout = strPtr(m.Timeout)
	}
	if m.Description != "" {
		out.Description = strPtr(m.Description)
	}
	out.Hosts, out.Networks, out.Connectors, out.Api = listPtr(m.Hosts), listPtr(m.Networks), listPtr(m.Connectors), boolPtrIf(m.API)
	return out
}

func toFormScriptDetail(d *git.FormScriptDetail) server.FormScriptDetail {
	m, _ := parseFormScriptManifest(d.Manifest)
	out := server.FormScriptDetail{
		Name:     d.Name,
		Runtime:  server.FormScriptDetailRuntime(m.Runtime),
		Commit:   d.Commit,
		Revision: d.Revision,
		Changed:  toComplianceModuleCommit(d.Changed),
		History:  []server.ComplianceModuleCommit{},
	}
	if m.Timeout != "" {
		out.Timeout = strPtr(m.Timeout)
	}
	if m.Description != "" {
		out.Description = strPtr(m.Description)
	}
	out.Hosts, out.Networks, out.Connectors, out.Api = listPtr(m.Hosts), listPtr(m.Networks), listPtr(m.Connectors), boolPtrIf(m.API)
	if isText(d.Content) {
		out.Content, out.Encoding = string(d.Content), "text"
	} else {
		out.Content, out.Encoding = base64.StdEncoding.EncodeToString(d.Content), "base64"
	}
	for k := range d.History {
		out.History = append(out.History, *toComplianceModuleCommit(&d.History[k]))
	}
	return out
}

// formScriptError answers an error of the catalog.
func formScriptError(c echo.Context, log *slog.Logger, name string, err error) error {
	var he *httpError
	switch {
	case errors.As(err, &he):
		return httpProblem(c, err)
	case errors.Is(err, git.ErrInvalidModule):
		return httpProblem(c, httpErrorf(http.StatusBadRequest, "%s", strings.TrimPrefix(err.Error(), git.ErrInvalidModule.Error()+": ")))
	case errors.Is(err, git.ErrFormScriptNotFound):
		return httpProblem(c, httpErrorf(http.StatusNotFound, "no form script named %s", name))
	case errors.Is(err, git.ErrFormScriptExists):
		return httpProblem(c, httpErrorf(http.StatusConflict, "a form script named %s exists", name))
	case errors.Is(err, git.ErrFormScriptStale), errors.Is(err, git.ErrModulesChanged):
		return httpProblem(c, httpErrorf(http.StatusPreconditionFailed, "the form script %s changed meanwhile: reload it", name))
	}
	return httpProblem(c, httpInternal(log, "cannot change the form script", err))
}

// formScriptAuthor returns the author of the commits of the caller.
func (a *Api) formScriptAuthor(ctx context.Context, c echo.Context) (string, error) {
	caller, err := a.formCaller(ctx, c)
	if err != nil {
		return "", err
	}
	return caller.author(), nil
}

// GetFormScripts handles GET /form_scripts.
func (a *Api) GetFormScripts(c echo.Context) error {
	log := echolog.GetLogHandler(c, "GetFormScripts")
	if err := requireFormScriptsReader(c); err != nil {
		return httpProblem(c, err)
	}
	l, err := formScripts().List()
	if err != nil {
		return httpProblem(c, httpInternal(log, "cannot list the form scripts", err))
	}
	data := make([]server.FormScript, 0, len(l))
	for _, s := range l {
		data = append(data, toFormScript(s))
	}
	return c.JSON(http.StatusOK, server.FormScriptList{Data: data})
}

// GetFormScript handles GET /form_scripts/{name}.
func (a *Api) GetFormScript(c echo.Context, name string, params server.GetFormScriptParams) error {
	log := echolog.GetLogHandler(c, "GetFormScript")
	if err := requireFormScriptsReader(c); err != nil {
		return httpProblem(c, err)
	}
	rev := ""
	if params.Revision != nil {
		rev = *params.Revision
	}
	d, err := formScripts().Get(name, rev)
	if errors.Is(err, git.ErrFormScriptNotFound) && rev != "" {
		return httpProblem(c, httpErrorf(http.StatusNotFound, "no form script named %s at revision %s", name, rev))
	} else if err != nil {
		return formScriptError(c, log, name, err)
	}
	return c.JSON(http.StatusOK, toFormScriptDetail(d))
}

// formScriptWrite reads the manifest and the content of a write, checked.
func formScriptWrite(body server.FormScriptWrite, runtime func(string) error) (manifest, content []byte, err error) {
	m := formScriptManifest{Runtime: string(body.Runtime)}
	if body.Timeout != nil {
		m.Timeout = strings.TrimSpace(*body.Timeout)
	}
	if body.Description != nil {
		m.Description = strings.TrimSpace(*body.Description)
	}
	m.Hosts, m.Networks, m.Connectors = trimList(body.Hosts), trimList(body.Networks), trimList(body.Connectors)
	m.API = body.Api != nil && *body.Api
	if err := m.check(runtime); err != nil {
		return nil, nil, httpErrorf(http.StatusBadRequest, "%s", err)
	}
	var encoding *string
	if body.Encoding != nil {
		encoding = strPtr(string(*body.Encoding))
	}
	content, err = decodeContent(body.Content, encoding)
	if err != nil {
		return nil, nil, err
	}
	if m.Runtime != "binary" && !isText(content) {
		return nil, nil, httpErrorf(http.StatusBadRequest, "the content of a %s script is text: a binary is of runtime binary", m.Runtime)
	}
	manifest, err = json.Marshal(m)
	return manifest, content, err
}

// PostFormScripts handles POST /form_scripts.
func (a *Api) PostFormScripts(c echo.Context) error {
	log := echolog.GetLogHandler(c, "PostFormScripts")
	ctx := c.Request().Context()
	if err := requireFormScriptsWriter(c); err != nil {
		return httpProblem(c, err)
	}
	var body server.FormScriptWrite
	if err := c.Bind(&body); err != nil {
		return httpProblem(c, httpErrorf(http.StatusBadRequest, "invalid request body: %s", err))
	}
	name := ""
	if body.Name != nil {
		name = strings.TrimSpace(*body.Name)
	}
	manifest, content, err := formScriptWrite(body, a.formScriptRuntimeCheck(ctx))
	if err != nil {
		return formScriptError(c, log, name, err)
	}
	author, err := a.formScriptAuthor(ctx, c)
	if err != nil {
		return httpProblem(c, httpInternal(log, "cannot read the caller", err))
	}
	d, err := formScripts().Put(name, "", manifest, content, author, messageOr(body.Message, "add "+name))
	if err != nil {
		return formScriptError(c, log, name, err)
	}
	a.formLog(ctx, c, log, "form_script.add", "Form script %(name)s added at %(commit)s",
		map[string]any{"name": name, "commit": d.Revision})
	return c.JSON(http.StatusCreated, toFormScriptDetail(d))
}

// PutFormScript handles PUT /form_scripts/{name}.
func (a *Api) PutFormScript(c echo.Context, name string) error {
	log := echolog.GetLogHandler(c, "PutFormScript")
	ctx := c.Request().Context()
	if err := requireFormScriptsWriter(c); err != nil {
		return httpProblem(c, err)
	}
	var body server.FormScriptWrite
	if err := c.Bind(&body); err != nil {
		return httpProblem(c, httpErrorf(http.StatusBadRequest, "invalid request body: %s", err))
	}
	if body.Base == nil || *body.Base == "" {
		return httpProblem(c, httpErrorf(http.StatusBadRequest, "base, the revision the change was made from, is required"))
	}
	manifest, content, err := formScriptWrite(body, a.formScriptRuntimeCheck(ctx))
	if err != nil {
		return formScriptError(c, log, name, err)
	}
	author, err := a.formScriptAuthor(ctx, c)
	if err != nil {
		return httpProblem(c, httpInternal(log, "cannot read the caller", err))
	}
	d, err := formScripts().Put(name, *body.Base, manifest, content, author, messageOr(body.Message, "change "+name))
	if err != nil {
		return formScriptError(c, log, name, err)
	}
	if d.Revision != *body.Base {
		a.formLog(ctx, c, log, "form_script.change", "Form script %(name)s changed at %(commit)s",
			map[string]any{"name": name, "commit": d.Revision})
	}
	return c.JSON(http.StatusOK, toFormScriptDetail(d))
}

// PostFormScriptRestore handles POST /form_scripts/{name}/restore.
func (a *Api) PostFormScriptRestore(c echo.Context, name string) error {
	log := echolog.GetLogHandler(c, "PostFormScriptRestore")
	ctx := c.Request().Context()
	if err := requireFormScriptsWriter(c); err != nil {
		return httpProblem(c, err)
	}
	var body server.FormScriptRestore
	if err := c.Bind(&body); err != nil {
		return httpProblem(c, httpErrorf(http.StatusBadRequest, "invalid request body: %s", err))
	}
	if !git.ValidFormScriptRev(body.Revision) || body.Base == "" {
		return httpProblem(c, httpErrorf(http.StatusBadRequest, "revision and base are commits of the catalog"))
	}
	old, err := formScripts().Get(name, body.Revision)
	if err != nil {
		return formScriptError(c, log, name, err)
	}
	// the manifest of the revision must still run here: a runtime removed
	// since, or a timeout above the current limit, is refused as a change
	if m, err := parseFormScriptManifest(old.Manifest); err != nil {
		return httpProblem(c, httpErrorf(http.StatusBadRequest, "%s", err))
	} else if err := m.check(a.formScriptRuntimeCheck(ctx)); err != nil {
		return httpProblem(c, httpErrorf(http.StatusBadRequest, "the revision %s can't be restored: %s", body.Revision, err))
	}
	author, err := a.formScriptAuthor(ctx, c)
	if err != nil {
		return httpProblem(c, httpInternal(log, "cannot read the caller", err))
	}
	short := body.Revision
	if len(short) > 12 {
		short = short[:12]
	}
	d, err := formScripts().Restore(name, body.Revision, body.Base, author, messageOr(body.Message, "restore "+name+" as of "+short))
	if err != nil {
		return formScriptError(c, log, name, err)
	}
	a.formLog(ctx, c, log, "form_script.restore", "Form script %(name)s restored as of %(revision)s at %(commit)s",
		map[string]any{"name": name, "revision": body.Revision, "commit": d.Revision})
	return c.JSON(http.StatusOK, toFormScriptDetail(d))
}

// formScriptUse is an output running a script of the catalog.
type formScriptUse struct {
	FormID   int64
	FormName string
	OutputID string
	Name     string
	Rev      string
}

// formScriptUses returns the outputs of the forms running a script of the
// catalog, all of them when name is "".
func (a *Api) formScriptUses(ctx context.Context, name string) ([]formScriptUse, error) {
	forms, err := a.ODB.FormDefinitions(ctx)
	if err != nil {
		return nil, err
	}
	var l []formScriptUse
	for _, f := range forms {
		def := formDefinitionMap(f.Yaml)
		for i, output := range defMaps(def, "Outputs") {
			ref := defString(output, "Script")
			if defString(output, "Dest") != "script" || ref == "" {
				continue
			}
			n, rev, err := parseFormScriptRef(ref)
			if err != nil || (name != "" && n != name) {
				continue
			}
			l = append(l, formScriptUse{FormID: f.ID, FormName: f.Name, OutputID: outputIDOf(output, i), Name: n, Rev: rev})
		}
	}
	return l, nil
}

// formDefinitionMap returns the parsed definition of a form, empty when it
// does not parse.
func formDefinitionMap(yamlText string) map[string]any {
	v, err := parseFormYaml(yamlText)
	if err != nil {
		return map[string]any{}
	}
	m, _ := v.(map[string]any)
	if m == nil {
		return map[string]any{}
	}
	return m
}

// outputIDOf returns the Id of an output, output-<index> when it has none,
// as the submission names it.
func outputIDOf(output map[string]any, i int) string {
	if id := defString(output, "Id"); id != "" {
		return id
	}
	return fmt.Sprintf("output-%d", i)
}

// GetFormScriptUsage handles GET /form_scripts/{name}/usage.
func (a *Api) GetFormScriptUsage(c echo.Context, name string) error {
	log := echolog.GetLogHandler(c, "GetFormScriptUsage")
	if err := requireFormScriptsReader(c); err != nil {
		return httpProblem(c, err)
	}
	uses, err := a.formScriptUses(c.Request().Context(), name)
	if err != nil {
		return httpProblem(c, httpInternal(log, "cannot read the forms", err))
	}
	data := make([]server.FormScriptUsage, 0, len(uses))
	for _, u := range uses {
		out := server.FormScriptUsage{FormId: u.FormID, FormName: u.FormName, OutputId: u.OutputID}
		if u.Rev != "" {
			out.Revision = strPtr(u.Rev)
		}
		data = append(data, out)
	}
	return c.JSON(http.StatusOK, server.FormScriptUsageList{Data: data})
}

// DeleteFormScript handles DELETE /form_scripts/{name}.
func (a *Api) DeleteFormScript(c echo.Context, name string, params server.DeleteFormScriptParams) error {
	log := echolog.GetLogHandler(c, "DeleteFormScript")
	ctx := c.Request().Context()
	if err := requireFormScriptsWriter(c); err != nil {
		return httpProblem(c, err)
	}
	uses, err := a.formScriptUses(ctx, name)
	if err != nil {
		return httpProblem(c, httpInternal(log, "cannot read the forms", err))
	}
	if len(uses) > 0 {
		var forms []string
		seen := map[string]bool{}
		for _, u := range uses {
			if !seen[u.FormName] {
				seen[u.FormName] = true
				forms = append(forms, u.FormName)
			}
		}
		return httpProblem(c, httpErrorf(http.StatusConflict, "the form script %s is run by the forms %s", name, strings.Join(forms, ", ")))
	}
	author, err := a.formScriptAuthor(ctx, c)
	if err != nil {
		return httpProblem(c, httpInternal(log, "cannot read the caller", err))
	}
	if err := formScripts().Delete(name, params.Base, author, "remove "+name); err != nil {
		return formScriptError(c, log, name, err)
	}
	a.formLog(ctx, c, log, "form_script.delete", "Form script %(name)s removed", map[string]any{"name": name})
	return c.NoContent(http.StatusNoContent)
}

// The import of the scripts the outputs run by Path.

type importedScript struct {
	Path     string `json:"path"`
	Script   string `json:"script"`
	Runtime  string `json:"runtime"`
	Existing bool   `json:"existing,omitempty"`
}

type importedOutput struct {
	FormID   int64  `json:"form_id"`
	FormName string `json:"form_name"`
	OutputID string `json:"output_id"`
	Script   string `json:"script"`
}

type importError struct {
	FormID   int64  `json:"form_id"`
	FormName string `json:"form_name"`
	OutputID string `json:"output_id"`
	Error    string `json:"error"`
}

type importReport struct {
	DryRun  bool             `json:"dry_run"`
	Scripts []importedScript `json:"scripts"`
	Outputs []importedOutput `json:"outputs"`
	Errors  []importError    `json:"errors"`
}

// shebangRuntime reads the runtime of a script from its first bytes: its
// interpreter line, or the magic number of an executable.
func shebangRuntime(content []byte) (string, error) {
	if bytes.HasPrefix(content, []byte("\x7fELF")) {
		return "binary", nil
	}
	line, _, _ := bytes.Cut(content, []byte("\n"))
	s := strings.TrimSpace(string(line))
	if !strings.HasPrefix(s, "#!") {
		return "", errors.New("the script has no interpreter line (#!) and is no executable")
	}
	fields := strings.Fields(strings.TrimPrefix(s, "#!"))
	if len(fields) == 0 {
		return "", errors.New("the interpreter line of the script names no interpreter")
	}
	interp := filepath.Base(fields[0])
	if interp == "env" && len(fields) > 1 {
		interp = fields[1]
	}
	switch {
	case interp == "sh" || interp == "dash" || interp == "ash":
		return "sh", nil
	case interp == "bash":
		return "bash", nil
	case interp == "python3" || interp == "python":
		return "python3", nil
	}
	return "", fmt.Errorf("the interpreter %s is no runtime of the catalog: sh, bash, python3 or binary", interp)
}

var notScriptName = regexp.MustCompile(`[^a-z0-9_-]+`)

// scriptNameOf returns a name of the catalog for a script path: its base
// name, its extension dropped, lowercased, the other characters replaced.
func scriptNameOf(path string) string {
	n := strings.ToLower(strings.TrimSuffix(filepath.Base(path), filepath.Ext(path)))
	n = strings.Trim(notScriptName.ReplaceAllString(n, "_"), "_-")
	if n == "" || n[0] < 'a' || n[0] > 'z' {
		n = "script_" + n
	}
	if len(n) > 56 {
		n = n[:56]
	}
	return n
}

// PostFormScriptsImport handles POST /form_scripts_import.
func (a *Api) PostFormScriptsImport(c echo.Context) error {
	log := echolog.GetLogHandler(c, "PostFormScriptsImport")
	ctx := c.Request().Context()
	if err := requireFormScriptsWriter(c); err != nil {
		return httpProblem(c, err)
	}
	var body server.FormScriptsImport
	if err := c.Bind(&body); err != nil {
		return httpProblem(c, httpErrorf(http.StatusBadRequest, "invalid request body: %s", err))
	}
	rep := importReport{DryRun: body.DryRun != nil && *body.DryRun, Scripts: []importedScript{}, Outputs: []importedOutput{}, Errors: []importError{}}
	caller, err := a.formCaller(ctx, c)
	if err != nil {
		return httpProblem(c, httpInternal(log, "cannot read the caller", err))
	}
	forms, err := a.ODB.FormDefinitions(ctx)
	if err != nil {
		return httpProblem(c, httpInternal(log, "cannot read the forms", err))
	}
	catalog := formScripts()
	existing, err := catalog.List()
	if err != nil {
		return httpProblem(c, httpInternal(log, "cannot list the form scripts", err))
	}
	taken := map[string]bool{}
	for _, s := range existing {
		taken[s.Name] = true
	}
	// byPath: the script of the catalog each path became, once.
	byPath := map[string]string{}
	dirs := formScriptDirs()
	runtimeCheck := a.formScriptRuntimeCheck(ctx)
	for _, f := range forms {
		def := formDefinitionMap(f.Yaml)
		outputs := defMaps(def, "Outputs")
		changed := false
		for i, output := range outputs {
			path := defString(output, "Path")
			if defString(output, "Dest") != "script" || path == "" || defString(output, "Script") != "" {
				continue
			}
			oid := outputIDOf(output, i)
			fail := func(err error) {
				rep.Errors = append(rep.Errors, importError{FormID: f.ID, FormName: f.Name, OutputID: oid, Error: err.Error()})
			}
			name, ok := byPath[path]
			if !ok {
				real, err := resolveFormScript(path, dirs)
				if err != nil {
					fail(err)
					continue
				}
				content, err := os.ReadFile(real)
				if err != nil {
					fail(err)
					continue
				}
				runtime, err := shebangRuntime(content)
				if err != nil {
					fail(err)
					continue
				}
				m := formScriptManifest{Runtime: runtime, Description: "imported from " + path}
				if err := m.check(runtimeCheck); err != nil {
					fail(err)
					continue
				}
				name, err = a.importScript(catalog, &rep, taken, path, content, m, caller.author())
				if err != nil {
					fail(err)
					continue
				}
				byPath[path] = name
			}
			output["Script"] = name
			delete(output, "Path")
			changed = true
			rep.Outputs = append(rep.Outputs, importedOutput{FormID: f.ID, FormName: f.Name, OutputID: oid, Script: name})
		}
		if !changed || rep.DryRun {
			continue
		}
		if err := a.saveImportedForm(ctx, log, f.ID, def, caller); err != nil {
			return httpProblem(c, httpInternal(log, "cannot save the form "+f.Name, err))
		}
	}
	if !rep.DryRun && (len(rep.Scripts) > 0 || len(rep.Outputs) > 0) {
		a.formLog(ctx, c, log, "form_script.import", "Form scripts imported: %(scripts)s scripts, %(outputs)s outputs",
			map[string]any{"scripts": fmt.Sprint(len(rep.Scripts)), "outputs": fmt.Sprint(len(rep.Outputs))})
	}
	return c.JSON(http.StatusOK, rep)
}

// importScript adds the script of a path to the catalog, under a name of
// its own: a script of the catalog of that name and content is reused.
func (a *Api) importScript(catalog git.FormScripts, rep *importReport, taken map[string]bool, path string, content []byte, m formScriptManifest, author string) (string, error) {
	base := scriptNameOf(path)
	for k := 1; k < 100; k++ {
		name := base
		if k > 1 {
			name = fmt.Sprintf("%s-%d", base, k)
		}
		if taken[name] {
			if d, err := catalog.Get(name, ""); err == nil && bytes.Equal(d.Content, content) {
				rep.Scripts = append(rep.Scripts, importedScript{Path: path, Script: name, Runtime: m.Runtime, Existing: true})
				return name, nil
			}
			continue
		}
		taken[name] = true
		rep.Scripts = append(rep.Scripts, importedScript{Path: path, Script: name, Runtime: m.Runtime})
		if rep.DryRun {
			return name, nil
		}
		manifest, err := json.Marshal(m)
		if err != nil {
			return "", err
		}
		if _, err := catalog.Put(name, "", manifest, content, author, "import "+path); err != nil {
			return "", err
		}
		return name, nil
	}
	return "", fmt.Errorf("no free name for %s in the catalog", path)
}

// saveImportedForm stores the definition of a form whose outputs now name
// their scripts, in its history too.
func (a *Api) saveImportedForm(ctx context.Context, log *slog.Logger, id int64, def map[string]any, caller formCaller) error {
	b, err := yaml.Marshal(def)
	if err != nil {
		return err
	}
	if err := a.ODB.UpdateForm(ctx, id, map[string]any{"form_yaml": string(b)}); err != nil {
		return err
	}
	a.formCommit(log, id, string(b), caller)
	return nil
}

// trimList returns the items of l trimmed, the empty ones dropped.
func trimList(l *[]string) []string {
	if l == nil {
		return nil
	}
	var out []string
	for _, v := range *l {
		if v = strings.TrimSpace(v); v != "" {
			out = append(out, v)
		}
	}
	return out
}

func listPtr(l []string) *[]string {
	if len(l) == 0 {
		return nil
	}
	return &l
}

func boolPtrIf(b bool) *bool {
	if !b {
		return nil
	}
	return &b
}
