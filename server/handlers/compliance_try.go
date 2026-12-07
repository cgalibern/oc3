package serverhandlers

import (
	"context"
	"encoding/base64"
	"errors"
	"log/slog"
	"net/http"
	"strings"

	"github.com/labstack/echo/v4"

	"github.com/opensvc/oc3/compobj"
	"github.com/opensvc/oc3/server"
	"github.com/opensvc/oc3/util/echolog"
	"github.com/opensvc/oc3/util/logkey"
)

// complianceTryAction is the name of the try of a rule in the action checks
// and the audit log: a compliance run, which needs CompExec.
const complianceTryAction = "compliance_try"

// maxTryValueSize bounds the value of a rule tried: queued base64 encoded in
// the command of the action, a text column of 64 KiB.
const maxTryValueSize = 32 << 10

// complianceTryWords is the agent command of the try of a rule: the value base64
// encoded, a single word whatever it holds.
func complianceTryWords(class, value, action string) []string {
	return []string{
		"compliance", "try",
		"--class", class,
		"--rule", base64.StdEncoding.EncodeToString([]byte(value)),
		"--action", action,
	}
}

// classRuleValidator validates a rule of a class before it is queued: the
// classes of the collector, builtin ones and those of the modules repository.
type classRuleValidator func(class, value string) error

func collectorClassRuleValidator(class, value string) error {
	custom, err := compModules().ClassSources("")
	if err != nil {
		return err
	}
	return compobj.ValidateRule(compobj.ClassesFS(custom), class, value)
}

// PostComplianceTry handles POST /compliance/try: queue the check, or the
// fixable test, of one rule of a class on a node.
func (a *Api) PostComplianceTry(c echo.Context) error {
	log := echolog.GetLogHandler(c, "PostComplianceTry")
	ctx, cancel := context.WithTimeout(c.Request().Context(), a.SyncTimeout)
	defer cancel()

	if !IsAuthByUser(c) {
		return JSONProblemf(c, http.StatusUnauthorized, "user authentication required")
	}
	var body server.ComplianceTry
	if err := c.Bind(&body); err != nil {
		return JSONProblemf(c, http.StatusBadRequest, "invalid request body: %s", err)
	}
	action := "check"
	if body.Action != nil && *body.Action != "" {
		action = string(*body.Action)
	}
	queued, err := a.queueComplianceTry(actorOf(c), log, ctx, body.NodeId, body.Class, body.Value, action, collectorClassRuleValidator)
	if err != nil {
		return actionProblem(c, err)
	}
	return c.JSON(http.StatusOK, server.ComplianceTryQueued{
		Id:      queued.ID,
		Command: queued.Command,
		NodeId:  queued.NodeID,
		Info:    queued.Info,
	})
}

// queueComplianceTry checks the try as a compliance check of the node is
// checked, refuses a node not running om3, which alone has the try, validates
// the rule by its class, and queues it.
func (a *Api) queueComplianceTry(act actionActor, log *slog.Logger, ctx context.Context, nodeID, class, value, action string, validate classRuleValidator) (*queuedAction, error) {
	nodeID = strings.TrimSpace(nodeID)
	class = strings.TrimSpace(class)
	switch {
	case nodeID == "":
		return nil, refuseAction(http.StatusBadRequest, "node_id is required")
	case class == "":
		return nil, refuseAction(http.StatusBadRequest, "class is required")
	case class == "raw":
		return nil, refuseAction(http.StatusBadRequest, "a raw variable has no object to try")
	case !compobj.ValidClassName(class):
		return nil, refuseAction(http.StatusBadRequest, "invalid class name %q", class)
	case action != "check" && action != "fixable":
		return nil, refuseAction(http.StatusBadRequest, "unsupported action %q: check or fixable", action)
	case len(value) > maxTryValueSize:
		return nil, refuseAction(http.StatusBadRequest, "the value is larger than the %d bytes allowed", maxTryValueSize)
	}
	opts := nodeCommandOptions{words: complianceTryWords(class, value, action), om3Only: true, class: class}

	// Who may try on that node is checked first, nothing queued, then the rule.
	probe := act
	probe.dryRun = true
	if _, err := a.queueNodeCommand(probe, log, ctx, nodeID, complianceTryAction, opts); err != nil {
		return nil, err
	}
	if err := validate(class, value); err != nil {
		if errors.Is(err, compobj.ErrInvalidRule) {
			return nil, refuseAction(http.StatusBadRequest, "%s", strings.TrimPrefix(err.Error(), compobj.ErrInvalidRule.Error()+": "))
		}
		log.Error("cannot validate the rule", "class", class, logkey.Error, err)
		return nil, refuseAction(http.StatusInternalServerError, "cannot validate the rule")
	}
	q, err := a.queueNodeCommand(act, log, ctx, nodeID, complianceTryAction, opts)
	if err != nil {
		return nil, err
	}
	if !act.dryRun {
		q.Info = "try of a " + class + " rule queued (" + action + "): " + q.Info
	}
	return q, nil
}
