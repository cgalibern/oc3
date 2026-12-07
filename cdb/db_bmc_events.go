package cdb

import (
	"context"
	"fmt"
	"strings"
	"time"
)

// BMCEvent is an entry of a log of events of a BMC (IML, SEL).
type BMCEvent struct {
	Log       string
	EntryID   string
	Created   time.Time
	Severity  string
	MessageID string
	Message   string
	Sensor    string
	Repaired  bool
}

// BMCEventCursors returns the date of the newest entry kept of each log of a
// BMC: the next read asks the entries since.
func (oDb *DB) BMCEventCursors(ctx context.Context, endpointID int64) (map[string]time.Time, error) {
	rows, err := oDb.DB.QueryContext(ctx, "SELECT log, MAX(created) FROM bmc_events WHERE endpoint_id = ? GROUP BY log", endpointID)
	if err != nil {
		return nil, fmt.Errorf("BMCEventCursors: %w", err)
	}
	defer func() { _ = rows.Close() }()
	m := map[string]time.Time{}
	for rows.Next() {
		var (
			log string
			t   time.Time
		)
		if err := rows.Scan(&log, &t); err != nil {
			return nil, fmt.Errorf("BMCEventCursors: %w", err)
		}
		m[log] = t
	}
	return m, rows.Err()
}

// InsertBMCEvents keeps the entries of a BMC not kept yet, of the node of the
// BMC, an entry kept marked repaired when it is now, and records the read.
func (oDb *DB) InsertBMCEvents(ctx context.Context, endpointID int64, nodeID string, events []BMCEvent) (int64, error) {
	var count int64
	for start := 0; start < len(events); start += 100 {
		batch := events[start:min(start+100, len(events))]
		values := make([]string, len(batch))
		args := make([]any, 0, len(batch)*10)
		for i, e := range batch {
			values[i] = "(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, NOW())"
			args = append(args, endpointID, nullString(nodeID), e.Log, e.EntryID, e.Created, e.Severity, e.MessageID, e.Message, e.Sensor, e.Repaired)
		}
		n, err := oDb.execCountContext(ctx, "INSERT INTO bmc_events (endpoint_id, node_id, log, entry_id, created, severity, message_id, message, sensor, repaired, collected)"+
			" VALUES "+strings.Join(values, ", ")+" ON DUPLICATE KEY UPDATE repaired = VALUES(repaired)", args...)
		if err != nil {
			return count, fmt.Errorf("InsertBMCEvents: %w", err)
		}
		count += n
	}
	if count > 0 {
		oDb.SetChange("bmc_events")
	}
	if _, err := oDb.ExecContext(ctx, "UPDATE bmc_endpoints SET last_events = NOW() WHERE id = ?", endpointID); err != nil {
		return count, fmt.Errorf("InsertBMCEvents: %w", err)
	}
	return count, nil
}

// bmcEventsListTable is the events as listed (GET /bmc/events), with their
// BMC and their node.
const bmcEventsListTable = `(SELECT v.id, v.endpoint_id, e.address, COALESCE(v.node_id, '') AS node_id,
	COALESCE(n.nodename, '') AS nodename, COALESCE(n.app, '') AS app, v.log, v.entry_id, v.created,
	v.severity, v.message_id, v.message, v.sensor, v.repaired, v.collected
	FROM bmc_events v
	JOIN bmc_endpoints e ON e.id = v.endpoint_id
	LEFT JOIN nodes n ON n.node_id = v.node_id) AS bmc_events`

// GetBMCEventsList returns the events the caller sees, the newest first
// unless sorted otherwise: all for a Manager; for the others, those of the
// nodes of the apps their groups are responsible for.
func (oDb *DB) GetBMCEventsList(ctx context.Context, p ListParams) ([]map[string]any, error) {
	var (
		conds []string
		args  []any
	)
	if !p.IsManager {
		groups := cleanGroups(p.Groups)
		if len(groups) == 0 {
			conds = append(conds, "0 = 1")
		} else {
			conds = append(conds, "bmc_events.app IN (SELECT a.app FROM apps a"+
				" JOIN apps_responsibles ar ON ar.app_id = a.id JOIN auth_group ag ON ag.id = ar.group_id"+
				" WHERE ag.role IN ("+Placeholders(len(groups))+"))")
			for _, g := range groups {
				args = append(args, g)
			}
		}
	}
	return oDb.listQuery(ctx, "GetBMCEventsList", bmcEventsListTable, conds, args, "bmc_events.created DESC, bmc_events.id DESC", p)
}
