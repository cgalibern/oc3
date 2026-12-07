package serverhandlers

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/labstack/echo/v4"
	"github.com/spf13/viper"

	"github.com/opensvc/oc3/cdb"
	"github.com/opensvc/oc3/util/logkey"
)

// nodeActions are the agent actions the API accepts, the node agent entries of
// the historical collector action menu (am_node_agent_leafs in action_menu.js),
// but Wake On LAN, run through a proxy node of the same network, the
// provisioning from a template, and the root password rotation, which is not
// offered.
var nodeActions = map[string]bool{
	"pushasset":         true,
	"pushdisks":         true,
	"pushpkg":           true,
	"pushpatch":         true,
	"pushstats":         true,
	"checks":            true,
	"sysreport":         true,
	"updatecomp":        true,
	"updatepkg":         true,
	"scanscsi":          true,
	"reboot":            true,
	"schedule_reboot":   true,
	"unschedule_reboot": true,
	"shutdown":          true,
	"drain":             true,
	"compliance_check":  true,
	"compliance_fix":    true,
	"freeze":            true,
	"thaw":              true,
}

// nodeActionWords are the agent commands of the actions whose name is not the
// command: the compliance runs, on every module attached to the node, as the
// agent runs them without a module or moduleset.
var nodeActionWords = map[string][]string{
	"compliance_check": {"compliance", "check"},
	"compliance_fix":   {"compliance", "fix"},
}

// v2NodeActions are the node actions of the v2 agent alone: the om3 agent
// reboots and shuts down a node now, it has no reboot schedule to plan a reboot
// in. They are refused for an om3 node rather than queued to fail there.
var v2NodeActions = map[string]bool{
	"schedule_reboot":   true,
	"unschedule_reboot": true,
}

// isCompAction tells the compliance runs, which need the CompExec privilege, as
// do_node_comp_action() requires, rather than NodeExec: the try of a rule of the
// designer among them.
func isCompAction(action string) bool {
	return action == "compliance_check" || action == "compliance_fix" || action == complianceTryAction
}

// sshCmd is the ssh invocation the python collector uses to reach a push node
// (get_ssh_cmd, with the default of its ssh_cmd).
var sshCmd = []string{
	"ssh",
	"-o", "StrictHostKeyChecking=no",
	"-o", "CheckHostIP=no",
	"-o", "ForwardX11=no",
	"-o", "ConnectTimeout=5",
	"-o", "PasswordAuthentication=no",
}

// nodeActionCommand builds the queued command, as fmt_node_action() does: a pull or
// feed node reads the bare action from its queue, a push node is reached over ssh.
func nodeActionCommand(action, actionType, connectTo string) string {
	return nodeCommand(action, nodeActionWords[action], actionType, connectTo)
}

// nodeCommand builds the queued command of an action whose agent command is
// words, the action itself when none.
func nodeCommand(action string, words []string, actionType, connectTo string) string {
	var cmd []string
	if usesSSH(actionType) {
		cmd = append(cmd, sshCmd...)
		cmd = append(cmd, "opensvc@"+connectTo, "--", "sudo", "nodemgr")
	}
	if len(words) > 0 {
		cmd = append(cmd, words...)
	} else {
		cmd = append(cmd, action)
	}
	if action == "freeze" || action == "thaw" {
		cmd = append(cmd, "--local")
	}
	return strings.Join(cmd, " ")
}

// queuedAction is an action posted to the action queue.
type queuedAction struct {
	ID      int64
	Command string
	NodeID  string
	Info    string
}

// actionRefusal is a queueing request that did not go through, with the HTTP
// status that says why. Internal failures are logged where they happen and
// refused with a 500 and a generic message.
type actionRefusal struct {
	status int
	msg    string
}

func (e *actionRefusal) Error() string { return e.msg }

func refuseAction(status int, format string, args ...any) error {
	return &actionRefusal{status: status, msg: fmt.Sprintf(format, args...)}
}

// actionProblem writes the problem response of a refused queueing request.
func actionProblem(c echo.Context, err error) error {
	var refusal *actionRefusal
	if errors.As(err, &refusal) {
		return JSONProblem(c, refusal.status, refusal.msg)
	}
	return JSONProblem(c, http.StatusInternalServerError, err.Error())
}

// usesSSH tells whether the actions of a node of this action type are run by
// the collector over ssh: neither pulled nor fed, they are pushed.
func usesSSH(actionType string) bool {
	return actionType != "pull" && actionType != "feed"
}

// actionTypeOf returns how the node reads its queue; an unset action_type means
// pull, as get_action_type() does.
func actionTypeOf(target *cdb.NodeActionTarget) string {
	if target.ActionType == "" {
		return "pull"
	}
	return target.ActionType
}

// queueNodeAction queues an agent action on a node, as do_node_action() does:
// NodeExec privilege (CompExec for a compliance run), responsibility for the
// node, and a command run by nodemgr.
func (a *Api) queueNodeAction(act actionActor, log *slog.Logger, ctx context.Context, nodeID, action, timeout string) (*queuedAction, error) {
	if !nodeActions[action] {
		return nil, refuseAction(http.StatusBadRequest, "unsupported action %q", action)
	}
	opts := nodeCommandOptions{words: nodeActionWords[action]}
	if powerActions[action] {
		d, err := powerActionTimeout(timeout)
		if err != nil {
			return nil, refuseAction(http.StatusBadRequest, "%s", err)
		}
		opts.timeout = d
	}
	return a.queueNodeCommand(act, log, ctx, nodeID, action, opts)
}

// powerActions are the node actions queued with a deadline to be taken by
// the agent: a node that is off does not take its actions, and would reboot
// or shut down when it comes back, days later, were they left waiting.
var powerActions = map[string]bool{
	"reboot":   true,
	"shutdown": true,
}

const (
	// powerActionTimeoutKey is the setting of the time the agent is given to
	// take a reboot or a shutdown, when the request gives none. An agent
	// learns of its queued actions at its next ping, every minute.
	powerActionTimeoutKey = "server.actions.power_timeout"

	// powerActionTimeoutDefault is that setting when it is not set.
	powerActionTimeoutDefault = 2 * time.Minute

	powerActionTimeoutMin = 10 * time.Second
	powerActionTimeoutMax = 24 * time.Hour
)

// powerActionTimeout returns the time the agent is given to take a reboot or
// a shutdown: the one requested, a duration, or the setting.
func powerActionTimeout(requested string) (time.Duration, error) {
	s, what := requested, "timeout"
	if s == "" {
		s, what = viper.GetString(powerActionTimeoutKey), powerActionTimeoutKey
	}
	if s == "" {
		return powerActionTimeoutDefault, nil
	}
	d, err := time.ParseDuration(s)
	if err != nil {
		return 0, fmt.Errorf("invalid %s %q: a duration as 90s or 5m", what, s)
	}
	if d < powerActionTimeoutMin || d > powerActionTimeoutMax {
		return 0, fmt.Errorf("invalid %s %q: from %s to %s", what, s, powerActionTimeoutMin, powerActionTimeoutMax)
	}
	return d.Truncate(time.Second), nil
}

// nodeCommandOptions are what an action queued by queueNodeCommand adds to
// the checks of the node actions.
type nodeCommandOptions struct {
	// words is the agent command, the action name when empty.
	words []string
	// om3Only refuses a node whose agent is not an om3 one, known as such.
	om3Only bool
	// class is the compliance class of a try, named in the audit log.
	class string
	// timeout is how long the agent has to take the action before it is
	// cancelled, none when 0.
	timeout time.Duration
}

// queueNodeCommand queues the agent command of an action on a node, the checks
// of queueNodeAction passed: the node actions and the try of a compliance rule.
func (a *Api) queueNodeCommand(act actionActor, log *slog.Logger, ctx context.Context, nodeID, action string, opts nodeCommandOptions) (*queuedAction, error) {
	odb := a.ODB
	if isCompAction(action) {
		if !act.manager() && !act.has("CompExec") {
			return nil, refuseAction(http.StatusForbidden, "user has no CompExec privilege")
		}
	} else if !act.manager() && !act.has("NodeExec") {
		return nil, refuseAction(http.StatusForbidden, "user has no NodeExec privilege")
	}

	node, err := odb.NodeByNodeIDOrNodename(ctx, nodeID)
	if err != nil {
		log.Error("cannot lookup node", logkey.Error, err)
		return nil, refuseAction(http.StatusInternalServerError, "cannot lookup node")
	}
	if node == nil {
		return nil, refuseAction(http.StatusNotFound, "node %s not found", nodeID)
	}

	responsible, err := odb.NodeResponsible(ctx, node.NodeID, act.groups, act.manager())
	if err != nil {
		log.Error("cannot check node responsibility", logkey.Error, err)
		return nil, refuseAction(http.StatusInternalServerError, "cannot check node responsibility")
	}
	if !responsible {
		return nil, refuseAction(http.StatusForbidden, "user is not responsible for node %s", nodeID)
	}

	target, err := odb.NodeActionTargetByID(ctx, node.NodeID)
	if err != nil {
		log.Error("cannot read node action fields", logkey.Error, err)
		return nil, refuseAction(http.StatusInternalServerError, "cannot read node %s", nodeID)
	}
	if target == nil {
		return nil, refuseAction(http.StatusNotFound, "node %s not found", nodeID)
	}
	// A node feeding another collector queues its actions there; oc3 has no such
	// push channel, so the caller is told rather than left with a dead entry.
	if target.Collector != "" {
		return nil, refuseAction(http.StatusBadRequest,
			"node %s is attached to collector %s: queue the action there", target.Nodename, target.Collector)
	}

	if v2NodeActions[action] && agentOM3(target.Version) {
		return nil, refuseAction(http.StatusBadRequest,
			"node %s runs an om3 agent, which has no %s", target.Nodename, action)
	}
	if opts.om3Only && !agentOM3(target.Version) {
		return nil, refuseAction(http.StatusBadRequest,
			"node %s does not run an om3 agent, which %s needs", target.Nodename, action)
	}

	connectTo, err := odb.NodeReachableAddress(ctx, target)
	if err != nil {
		log.Error("cannot find a reachable address", logkey.Error, err)
		return nil, refuseAction(http.StatusInternalServerError, "cannot find an address for node %s", nodeID)
	}

	actionType := actionTypeOf(target)
	if usesSSH(actionType) && !validSSHHost(connectTo) {
		return nil, refuseAction(http.StatusConflict, "node %s has an invalid address %q: set its connect_to", nodeID, connectTo)
	}
	command := nodeCommand(action, opts.words, actionType, connectTo)

	// A dry run stops here, every check passed.
	if act.dryRun {
		return &queuedAction{Command: command, NodeID: node.NodeID}, nil
	}

	// Who asked, as the python collector records it: the queue keeps the caller.
	id, err := odb.EnqueueNodeAction(ctx, node.NodeID, actionType, command, connectTo, act.userID, opts.timeout)
	if err != nil {
		log.Error("cannot queue the action", logkey.Error, err)
		return nil, refuseAction(http.StatusInternalServerError, "cannot queue action %s", action)
	}

	log.Info("action queued", logkey.NodeID, node.NodeID, "action", action, "action_id", id)
	// Announced at once: the action queue views follow it live.
	if err := odb.Session.NotifyChanges(ctx); err != nil {
		log.Debug("cannot notify changes", logkey.Error, err)
	}

	userEmail := act.email
	logEntry := cdb.LogEntry{
		Action: "node.action",
		User:   userEmail,
		Fmt:    "run %(action)s",
		Dict:   map[string]any{"action": action},
		Level:  "info",
	}
	if opts.class != "" {
		logEntry.Fmt = "run %(action)s of a %(class)s rule"
		logEntry.Dict["class"] = opts.class
	}
	if opts.timeout > 0 {
		logEntry.Fmt = "run %(action)s, cancelled if not taken in %(timeout)s"
		logEntry.Dict["timeout"] = opts.timeout.String()
	}
	if parsed, parseErr := uuid.Parse(node.NodeID); parseErr == nil {
		logEntry.NodeID = &parsed
	}
	if logErr := odb.Log(ctx, logEntry); logErr != nil {
		log.Error("cannot write audit log", logkey.Error, logErr)
	}

	return &queuedAction{
		ID:      id,
		Command: command,
		NodeID:  node.NodeID,
		Info:    "action " + action + " queued on node " + target.Nodename,
	}, nil
}
