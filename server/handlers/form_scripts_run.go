package serverhandlers

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	neturl "net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"
	"github.com/labstack/echo/v4"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promauto"
	"github.com/spf13/viper"

	"github.com/opensvc/oc3/formrunner"
	"github.com/opensvc/oc3/server"
	"github.com/opensvc/oc3/util/echolog"
	"github.com/opensvc/oc3/xauth"
)

// What a script of the catalog gets besides its arguments, as its manifest
// says: a token of the submitter for the collector API, the url and the
// secrets of form connectors, the hosts it may reach through the egress
// proxy of the form runner; its input as JSON on its standard input, and a
// result it may write as JSON on its file descriptor 3. A run can be
// cancelled, and is counted.

// formScriptSecretsFile is the file of the secrets of the connectors, in the
// working directory of the script.
const formScriptSecretsFile = "oc3-secrets.json"

var (
	formScriptRuns = promauto.NewCounterVec(prometheus.CounterOpts{
		Namespace: "oc3",
		Subsystem: "form_scripts",
		Name:      "runs_total",
		Help:      "The runs of the form scripts, by outcome: ok, failed (an exit code), timeout, cancelled, error (no runner among others).",
	}, []string{"outcome"})
	formScriptDuration = promauto.NewHistogram(prometheus.HistogramOpts{
		Namespace: "oc3",
		Subsystem: "form_scripts",
		Name:      "run_seconds",
		Help:      "How long the form scripts ran.",
		Buckets:   []float64{0.1, 0.5, 1, 5, 15, 60, 300, 900, 3600},
	})
)

// formScriptStats registers the gauges of the queue and the runners, read
// from Redis as they are scraped, once.
var formScriptStats sync.Once

func (a *Api) registerFormScriptGauges() {
	if a.Redis == nil {
		return
	}
	formScriptStats.Do(func() {
		promauto.NewGaugeFunc(prometheus.GaugeOpts{
			Namespace: "oc3", Subsystem: "form_scripts", Name: "queue_length",
			Help: "The form scripts waiting for a form runner.",
		}, func() float64 {
			ctx, cancel := context.WithTimeout(context.Background(), time.Second)
			defer cancel()
			return float64(a.Redis.LLen(ctx, formrunner.QueueKey).Val())
		})
		promauto.NewGaugeFunc(prometheus.GaugeOpts{
			Namespace: "oc3", Subsystem: "form_scripts", Name: "runners",
			Help: "The form runners alive.",
		}, func() float64 {
			ctx, cancel := context.WithTimeout(context.Background(), time.Second)
			defer cancel()
			l, _ := formrunner.Runners(ctx, a.Redis)
			return float64(len(l))
		})
	})
}

// formScriptOutcome names the outcome of a run, for the metrics.
func formScriptOutcome(code int, err error) string {
	switch {
	case errors.Is(err, formrunner.ErrTimeout):
		return "timeout"
	case errors.Is(err, context.Canceled), err != nil && err.Error() == context.Canceled.Error():
		return "cancelled"
	case err != nil:
		return "error"
	case code != 0:
		return "failed"
	}
	return "ok"
}

// formScriptGrants prepares what the manifest gives the script: the token
// of the submitter, the secrets and hosts of the connectors, the hosts of
// the manifest. The returned func revokes the token.
func (s *formSubmission) formScriptGrants(ctx context.Context, run *formScriptRun, m formScriptManifest) (func(), error) {
	revoke := func() {}
	for _, h := range m.Hosts {
		rule, err := formrunner.ParseHost(h)
		if err != nil {
			return revoke, err
		}
		run.Hosts = append(run.Hosts, rule)
	}
	run.Networks = append(run.Networks, m.Networks...)
	if len(m.Connectors) > 0 {
		secrets := map[string]any{}
		for _, name := range m.Connectors {
			conn, err := s.a.ODB.FormConnectorByName(ctx, name)
			if err != nil {
				return revoke, fmt.Errorf("connector %s: %w", name, err)
			}
			if conn == nil {
				return revoke, fmt.Errorf("no connector %s", name)
			}
			plain, err := s.a.openFormConnectorSecrets(conn)
			if err != nil {
				return revoke, err
			}
			secrets[name] = map[string]any{
				"base_url":  conn.BaseURL,
				"auth_type": conn.AuthType,
				"auth":      conn.Auth,
				"headers":   conn.Headers,
				"secrets":   plain,
			}
			if rule, ok := urlHost(conn.BaseURL); ok {
				run.Hosts = append(run.Hosts, rule)
			}
			if rule, ok := urlHost(conn.Auth["token_url"]); ok {
				run.Hosts = append(run.Hosts, rule)
			}
			run.Networks = append(run.Networks, conn.Networks...)
		}
		b, err := json.MarshalIndent(secrets, "", "  ")
		if err != nil {
			return revoke, err
		}
		run.Files = map[string][]byte{formScriptSecretsFile: b}
		run.Vars["OC3_FORM_SECRETS"] = formrunner.WorkdirVar + "/" + formScriptSecretsFile
	}
	if m.API {
		if s.a.Redis == nil {
			return revoke, errors.New("the token of a script needs Redis")
		}
		if s.caller.id <= 0 {
			return revoke, errors.New("the token of a script needs a user submitting")
		}
		token, err := xauth.IssueFormScriptToken(ctx, s.a.Redis, xauth.FormScriptGrant{
			UserID:    s.caller.id,
			Email:     s.userEmail,
			Roles:     s.roles,
			ResultsID: s.resultsID,
			Script:    run.Name,
		}, run.Timeout+formrunner.WaitDelay+30*time.Second)
		if err != nil {
			return revoke, fmt.Errorf("issue the token of the script: %w", err)
		}
		revoke = func() { _ = xauth.RevokeFormScriptToken(context.WithoutCancel(ctx), s.a.Redis, token) }
		base := formScriptAPIBase()
		run.Vars["OC3_API_URL"] = base
		run.Vars["OC3_API_TOKEN"] = token
		if rule, ok := urlHost(base); ok {
			run.Hosts = append(run.Hosts, rule)
		}
	}
	return revoke, nil
}

// formScriptAPIBase is the url of the collector API a script calls:
// server.forms.script_api_url, the public url a form runner reaches, else the
// one of the rest outputs.
func formScriptAPIBase() string {
	if base := strings.TrimSpace(viper.GetString("server.forms.script_api_url")); base != "" {
		return strings.TrimRight(base, "/")
	}
	return formsAPIBase()
}

// urlHost is the host rule of the host and port of an url.
func urlHost(raw string) (formrunner.HostRule, bool) {
	u, err := neturl.Parse(raw)
	if err != nil || u.Hostname() == "" {
		return formrunner.HostRule{}, false
	}
	port := 443
	if u.Scheme == "http" {
		port = 80
	}
	if p := u.Port(); p != "" {
		port, _ = strconv.Atoi(p)
	}
	rule, err := formrunner.ParseHost(net.JoinHostPort(u.Hostname(), strconv.Itoa(port)))
	return rule, err == nil
}

// formScriptStdin is the input of a script on its standard input: data is
// the data submitted, as it came, not formatted as its argument is.
func (s *formSubmission) formScriptStdin(outputID string, data any, run *formScriptRun) []byte {
	s.mu.Lock()
	results := s.results
	b, _ := json.Marshal(map[string]any{
		"data":       data,
		"output_id":  outputID,
		"results":    results,
		"results_id": s.resultsID,
		"form":       map[string]any{"id": s.formID, "name": s.formName},
		"submitter":  s.userEmail,
		"script":     map[string]any{"name": run.Name, "revision": run.Vars["OC3_FORM_SCRIPT_REVISION"]},
	})
	s.mu.Unlock()
	return b
}

// storeOutputData adds the data an output returned to its outputs, as a rest
// output does.
func (s *formSubmission) storeOutputData(outputID string, data any) {
	s.mu.Lock()
	defer s.mu.Unlock()
	outputs := ensureMap(s.results, "outputs")
	switch current := outputs[outputID].(type) {
	case nil:
		outputs[outputID] = data
	case []any:
		outputs[outputID] = append(current, data)
	default:
		outputs[outputID] = []any{current, data}
	}
}

// The runs of the scripts by submission, to cancel them: their jobs, for a
// runner, in Redis, so that any server cancels them; the cancel of their
// context, in the server.
const formScriptJobsKeyPrefix = "oc3:form_scripts:results:"

var localFormScripts = struct {
	sync.Mutex
	m map[int64]map[string]context.CancelFunc
}{m: map[int64]map[string]context.CancelFunc{}}

// trackFormScript registers the run of the submission, and returns the func
// forgetting it.
func (a *Api) trackFormScript(ctx context.Context, resultsID int64, jobID string, cancel context.CancelFunc) func() {
	localFormScripts.Lock()
	if localFormScripts.m[resultsID] == nil {
		localFormScripts.m[resultsID] = map[string]context.CancelFunc{}
	}
	localFormScripts.m[resultsID][jobID] = cancel
	localFormScripts.Unlock()
	key := formScriptJobsKeyPrefix + strconv.FormatInt(resultsID, 10)
	if a.Redis != nil {
		pipe := a.Redis.Pipeline()
		pipe.SAdd(ctx, key, jobID)
		pipe.Expire(ctx, key, 2*time.Hour)
		_, _ = pipe.Exec(ctx)
	}
	return func() {
		localFormScripts.Lock()
		delete(localFormScripts.m[resultsID], jobID)
		if len(localFormScripts.m[resultsID]) == 0 {
			delete(localFormScripts.m, resultsID)
		}
		localFormScripts.Unlock()
		if a.Redis != nil {
			a.Redis.SRem(context.WithoutCancel(ctx), key, jobID)
		}
	}
}

// cancelFormScripts stops the scripts of the submission, and returns how
// many it told to.
func (a *Api) cancelFormScripts(ctx context.Context, resultsID int64) (int, error) {
	n := 0
	localFormScripts.Lock()
	for _, cancel := range localFormScripts.m[resultsID] {
		cancel()
		n++
	}
	localFormScripts.Unlock()
	if a.Redis == nil {
		return n, nil
	}
	jobs, err := a.Redis.SMembers(ctx, formScriptJobsKeyPrefix+strconv.FormatInt(resultsID, 10)).Result()
	if err != nil {
		return n, err
	}
	for _, id := range jobs {
		if err := formrunner.Cancel(ctx, a.Redis, id); err != nil {
			return n, err
		}
	}
	// a run of this server counted once
	if len(jobs) > n {
		n = len(jobs)
	}
	return n, nil
}

// PostFormOutputResultsCancel handles POST /form_output_results/{results_id}/cancel.
func (a *Api) PostFormOutputResultsCancel(c echo.Context, resultsID int) error {
	log := echolog.GetLogHandler(c, "PostFormOutputResultsCancel")
	ctx := c.Request().Context()
	if !IsAuthByUser(c) {
		return JSONProblem(c, http.StatusUnauthorized, "user authentication required")
	}
	owner, found, err := a.ODB.FormOutputResultsUser(ctx, int64(resultsID))
	if err != nil {
		return httpProblem(c, httpInternal(log, "cannot read the results", err))
	}
	if !found {
		return JSONProblemf(c, http.StatusNotFound, "no results %d", resultsID)
	}
	if me := authUserID(c); !IsManager(c) && (owner == 0 || me == nil || owner != *me) {
		return JSONProblem(c, http.StatusForbidden, "the scripts of a submission are stopped by its submitter or a Manager")
	}
	n, err := a.cancelFormScripts(ctx, int64(resultsID))
	if err != nil {
		return httpProblem(c, httpInternal(log, "cannot cancel the scripts", err))
	}
	if n > 0 {
		a.formLog(ctx, c, log, "form_script.cancel", "Cancelled the scripts of the results %(results_id)s", map[string]any{"results_id": resultsID})
	}
	return c.JSON(http.StatusOK, server.FormScriptsCancel{Cancelled: n})
}

// GetFormScriptsRunners handles GET /form_scripts_runners.
func (a *Api) GetFormScriptsRunners(c echo.Context) error {
	log := echolog.GetLogHandler(c, "GetFormScriptsRunners")
	if err := requireFormScriptsReader(c); err != nil {
		return httpProblem(c, err)
	}
	out := server.FormScriptsRunners{Runners: []server.FormScriptsRunner{}}
	if a.Redis != nil {
		runners, err := formrunner.Runners(c.Request().Context(), a.Redis)
		if err != nil {
			return httpProblem(c, httpInternal(log, "cannot read the form runners", err))
		}
		for _, r := range runners {
			r := r
			out.Runners = append(out.Runners, server.FormScriptsRunner{Id: r.ID, Version: strPtr(r.Version), Runtimes: r.Runtimes, Slots: r.Slots, At: &r.At})
		}
	}
	return c.JSON(http.StatusOK, out)
}

// newFormScriptJobID names a run.
func newFormScriptJobID() string { return uuid.NewString() }
