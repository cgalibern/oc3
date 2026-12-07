package cdb

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"time"
)

type ActionQueueRow struct {
	ID      int64
	Status  string
	Command string
	NodeID  string
	SvcID   string
}

func (oDb *DB) GetActionByID(ctx context.Context, id int64) (ActionQueueRow, bool, error) {
	const query = "SELECT id, COALESCE(status, ''), COALESCE(command, ''), COALESCE(node_id, ''), COALESCE(svc_id, '') FROM action_queue WHERE id = ?"
	var r ActionQueueRow
	err := oDb.DB.QueryRowContext(ctx, query, id).Scan(&r.ID, &r.Status, &r.Command, &r.NodeID, &r.SvcID)
	switch {
	case errors.Is(err, sql.ErrNoRows):
		return ActionQueueRow{}, false, nil
	case err != nil:
		return ActionQueueRow{}, false, fmt.Errorf("getActionByID: %w", err)
	}
	return r, true, nil
}

func (oDb *DB) DeleteAction(ctx context.Context, id int64) (int64, error) {
	const query = "DELETE FROM action_queue WHERE id = ?"
	res, err := oDb.ExecContext(ctx, query, id)
	if err != nil {
		return 0, fmt.Errorf("deleteAction: %w", err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return 0, fmt.Errorf("deleteAction rowsAffected: %w", err)
	}
	if n > 0 {
		oDb.SetChange("action_queue")
	}
	return n, nil
}

func (oDb *DB) GetActionByIDMapped(ctx context.Context, id int64, p ListParams) ([]map[string]any, error) {
	if len(p.SelectExprs) == 0 {
		return nil, fmt.Errorf("getActionByIDMapped: no columns selected")
	}
	query := "SELECT " + strings.Join(p.SelectExprs, ", ") + " FROM action_queue WHERE id = ?"
	rows, err := oDb.DB.QueryContext(ctx, query, id)
	if err != nil {
		return nil, fmt.Errorf("getActionByIDMapped: %w", err)
	}
	defer func() { _ = rows.Close() }()
	return scanRowsToMaps(rows, p.Props, p.TypeHints)
}

// UpdateActionStatus moves an action from the status it was read in to
// status: false when it left that status meanwhile, taken by its agent or
// cancelled, so that an action handed out is not marked cancelled. An action
// queued again (resetDequeued) gets the time it was given to be taken anew.
func (oDb *DB) UpdateActionStatus(ctx context.Context, id int64, from, status string, resetDequeued bool) (bool, error) {
	query := "UPDATE action_queue SET status = ? WHERE id = ? AND status = ?"
	if resetDequeued {
		query = "UPDATE action_queue SET status = ?, date_dequeued = 0," +
			" expires_at = IF(expires_at IS NULL, NULL, NOW() + INTERVAL TIMESTAMPDIFF(SECOND, date_queued, expires_at) SECOND)," +
			" date_queued = IF(expires_at IS NULL, date_queued, NOW())" +
			" WHERE id = ? AND status = ?"
	}
	n, err := oDb.execCountContext(ctx, query, status, id, from)
	if err != nil {
		return false, fmt.Errorf("updateActionStatus: %w", err)
	}
	if n == 0 {
		return false, nil
	}
	oDb.SetChange("action_queue")
	return true, nil
}

// actionQueueJoins makes the "nodes." and "services." props selectable: a queued
// action carries only the ids, and a node action names no service (empty svc_id),
// hence the LEFT JOINs. Same approach as logJoins.
const actionQueueJoins = " LEFT JOIN nodes ON nodes.node_id = action_queue.node_id" +
	" LEFT JOIN services ON services.svc_id = action_queue.svc_id"

func buildActionsQuery(p ListParams, idCond string, idArgs []any) (string, []any, error) {
	if len(p.SelectExprs) == 0 {
		return "", nil, fmt.Errorf("buildActionsQuery: no columns selected")
	}

	// An action on a node of the caller may be of a service of another app, and
	// the converse.
	selectExprs, args := maskJoinedColumns(p.SelectExprs, p.Groups, p.IsManager, nodesMask, servicesMask)
	sb := &strings.Builder{}
	fmt.Fprintf(sb, "SELECT %s\nFROM action_queue%s", strings.Join(selectExprs, ", "), actionQueueJoins)

	var conds []string

	if idCond != "" {
		conds = append(conds, idCond)
		args = append(args, idArgs...)
	}

	if !p.IsManager {
		cleanGroups := cleanGroups(p.Groups)
		if len(cleanGroups) == 0 {
			conds = append(conds, "1=0")
		} else {
			// The actions on a node of the caller's apps, or on a service of
			// their apps, wherever it runs.
			apps := "SELECT a.app FROM apps a" +
				" JOIN apps_responsibles ar ON ar.app_id = a.id" +
				" JOIN auth_group ag ON ag.id = ar.group_id" +
				" WHERE ag.role IN (" + Placeholders(len(cleanGroups)) + ")"
			conds = append(conds,
				"(action_queue.node_id IN (SELECT n.node_id FROM nodes n WHERE n.app IN ("+apps+"))"+
					" OR action_queue.svc_id IN (SELECT s.svc_id FROM services s WHERE s.svc_app IN ("+apps+")))")
			args = append(args, stringsToAny(cleanGroups)...)
			args = append(args, stringsToAny(cleanGroups)...)
		}
	}

	// Column filters of the request: the nodes and services joins are always in
	// place here, so a filter on their names needs nothing more.
	filterConds, filterArgs := p.FilterConditions()
	conds = append(conds, filterConds...)
	args = append(args, filterArgs...)

	if len(conds) > 0 {
		sb.WriteString("\nWHERE " + strings.Join(conds, " AND "))
	}

	return sb.String(), args, nil
}

// GetActions lists service and node actions posted in the action_queue.
func (oDb *DB) GetActions(ctx context.Context, p ListParams) ([]map[string]any, error) {
	query, args, err := buildActionsQuery(p, "", nil)
	if err != nil {
		return nil, err
	}
	if gb := p.GroupByClause(""); gb != "" {
		query += " " + gb
	}
	query += " " + p.OrderByClause("action_queue.id")
	query, args = appendLimitOffset(query, args, p.Limit, p.Offset)

	rows, err := oDb.DB.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, fmt.Errorf("getActions: %w", err)
	}
	defer func() { _ = rows.Close() }()

	return scanRowsToMaps(rows, p.Props, p.TypeHints)
}

func (oDb *DB) GetActionOne(ctx context.Context, id string, p ListParams) ([]map[string]any, error) {
	query, args, err := buildActionsQuery(p, "action_queue.id = ?", []any{id})
	if err != nil {
		return nil, err
	}
	query += " " + p.OrderByClause("action_queue.id")
	query, args = appendLimitOffset(query, args, p.Limit, p.Offset)

	rows, err := oDb.DB.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, fmt.Errorf("getActionOne: %w", err)
	}
	defer func() { _ = rows.Close() }()

	return scanRowsToMaps(rows, p.Props, p.TypeHints)
}

// NodeActionTarget is what building an agent action command needs from a node.
type NodeActionTarget struct {
	NodeID     string
	Nodename   string
	OSName     string
	ActionType string
	Collector  string
	ConnectTo  string
	// Version is the version of the agent of the node, "v3..." for om3.
	Version string
}

// NodeActionTargetByID returns the node fields the action queue entry is built from.
func (oDb *DB) NodeActionTargetByID(ctx context.Context, nodeID string) (*NodeActionTarget, error) {
	const query = "SELECT node_id, COALESCE(nodename, ''), COALESCE(os_name, ''), COALESCE(action_type, '')," +
		" COALESCE(collector, ''), COALESCE(connect_to, ''), COALESCE(version, '') FROM nodes WHERE node_id = ?"
	var t NodeActionTarget
	err := oDb.DB.QueryRowContext(ctx, query, nodeID).
		Scan(&t.NodeID, &t.Nodename, &t.OSName, &t.ActionType, &t.Collector, &t.ConnectTo, &t.Version)
	switch {
	case errors.Is(err, sql.ErrNoRows):
		return nil, nil
	case err != nil:
		return nil, fmt.Errorf("nodeActionTargetByID: %w", err)
	}
	return &t, nil
}

// NodeReachableAddress returns the address an action should connect to, mirroring
// get_reachable_name() of the python collector: the explicit connect_to, else the
// best routable address of the node, else its name.
func (oDb *DB) NodeReachableAddress(ctx context.Context, t *NodeActionTarget) (string, error) {
	if t.ConnectTo != "" {
		return t.ConnectTo, nil
	}
	const query = "SELECT addr FROM v_nodenetworks WHERE node_id = ?" +
		" AND mask IS NOT NULL AND mask != '' AND flag_deprecated = 0" +
		" AND net_gateway IS NOT NULL AND net_gateway != '' AND net_gateway != '0.0.0.0'" +
		" ORDER BY prio DESC, type LIMIT 1"
	var addr string
	err := oDb.DB.QueryRowContext(ctx, query, t.NodeID).Scan(&addr)
	switch {
	case errors.Is(err, sql.ErrNoRows):
		return t.Nodename, nil
	case err != nil:
		return "", fmt.Errorf("nodeReachableAddress: %w", err)
	}
	return addr, nil
}

// EnqueueNodeAction posts a node action to the action queue and returns its id.
// EnqueueNodeAction queues an action on a node. With a timeout, the action
// not taken by the agent of the node within it is never handed out: its
// deadline is set from the clock of the database, which the statements
// handing the actions out compare it with.
func (oDb *DB) EnqueueNodeAction(ctx context.Context, nodeID, actionType, command, connectTo string, userID *int64, timeout time.Duration) (int64, error) {
	const query = "INSERT INTO action_queue (node_id, svc_id, action_type, command, user_id, connect_to, expires_at)" +
		" VALUES (?, '', ?, ?, ?, ?, IF(? > 0, NOW() + INTERVAL ? SECOND, NULL))"
	seconds := int64(timeout / time.Second)
	res, err := oDb.ExecContext(ctx, query, nodeID, actionType, command, userID, connectTo, seconds, seconds)
	if err != nil {
		return 0, fmt.Errorf("enqueueNodeAction: %w", err)
	}
	id, err := res.LastInsertId()
	if err != nil {
		return 0, fmt.Errorf("enqueueNodeAction lastInsertId: %w", err)
	}
	oDb.SetChange("action_queue")
	return id, nil
}

// ServiceLiveNode returns a node of the service seen alive in the last 15 minutes,
// as get_svc_live_nodes() does, plus the agent version an action command needs.
func (oDb *DB) ServiceLiveNode(ctx context.Context, svcID string) (*NodeActionTarget, string, error) {
	const query = "SELECT nodes.node_id, COALESCE(nodes.nodename, ''), COALESCE(nodes.os_name, '')," +
		" COALESCE(nodes.action_type, ''), COALESCE(nodes.collector, ''), COALESCE(nodes.connect_to, '')," +
		" COALESCE(nodes.version, '')" +
		" FROM svcmon JOIN nodes ON nodes.node_id = svcmon.node_id" +
		" WHERE svcmon.svc_id = ? AND nodes.last_comm > NOW() - INTERVAL 15 MINUTE" +
		" ORDER BY nodes.nodename LIMIT 1"
	var t NodeActionTarget
	var version string
	err := oDb.DB.QueryRowContext(ctx, query, svcID).
		Scan(&t.NodeID, &t.Nodename, &t.OSName, &t.ActionType, &t.Collector, &t.ConnectTo, &version)
	switch {
	case errors.Is(err, sql.ErrNoRows):
		return nil, "", nil
	case err != nil:
		return nil, "", fmt.Errorf("serviceLiveNode: %w", err)
	}
	return &t, version, nil
}

// NodeAgentVersion returns the agent version reported by a node, empty when unknown.
func (oDb *DB) NodeAgentVersion(ctx context.Context, nodeID string) (string, error) {
	var version string
	err := oDb.DB.QueryRowContext(ctx, "SELECT COALESCE(version, '') FROM nodes WHERE node_id = ?", nodeID).Scan(&version)
	switch {
	case errors.Is(err, sql.ErrNoRows):
		return "", nil
	case err != nil:
		return "", fmt.Errorf("nodeAgentVersion: %w", err)
	}
	return version, nil
}

// HasServiceInstance reports whether the service runs on that node.
func (oDb *DB) HasServiceInstance(ctx context.Context, svcID, nodeID string) (bool, error) {
	var one int
	err := oDb.DB.QueryRowContext(ctx,
		"SELECT 1 FROM svcmon WHERE svc_id = ? AND node_id = ? LIMIT 1", svcID, nodeID).Scan(&one)
	switch {
	case errors.Is(err, sql.ErrNoRows):
		return false, nil
	case err != nil:
		return false, fmt.Errorf("hasServiceInstance: %w", err)
	}
	return true, nil
}

// EnqueueServiceAction posts a service action to the action queue and returns its id.
func (oDb *DB) EnqueueServiceAction(ctx context.Context, nodeID, svcID, actionType, command, connectTo string, userID *int64) (int64, error) {
	const query = "INSERT INTO action_queue (node_id, svc_id, action_type, command, user_id, connect_to)" +
		" VALUES (?, ?, ?, ?, ?, ?)"
	res, err := oDb.ExecContext(ctx, query, nodeID, svcID, actionType, command, userID, connectTo)
	if err != nil {
		return 0, fmt.Errorf("enqueueServiceAction: %w", err)
	}
	id, err := res.LastInsertId()
	if err != nil {
		return 0, fmt.Errorf("enqueueServiceAction lastInsertId: %w", err)
	}
	oDb.SetChange("action_queue")
	return id, nil
}
