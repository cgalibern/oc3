package cdb

import (
	"context"
	"errors"
	"fmt"
	"time"
)

// The instances and resources of a node are confirmed by its last_comm, which
// the daemon status and ping feeds write (see lastSeen): oc3 reads that, but
// the readers of the columns themselves, the web2py collector or the SQL of a
// site, read the dates the old collector kept moving at each ping. TouchInstances
// moves them again, from last_comm, at most once every maxAge, and not on the
// path of the feeds.

// touchValue is the date a touch writes: the last_comm of the node, never
// later than now, should an API call have set it in the future, and at the
// second, as the columns.
const touchValue = "CAST(LEAST(n.`last_comm`, NOW()) AS DATETIME)"

// touchTable is a column TouchInstances moves.
type touchTable struct {
	table, column string
	// join restricts the rows to those of an instance or a resource still
	// there: the current status log of one gone keeps the date it went, which
	// its purge counts from.
	join string
}

var touchTables = []touchTable{
	{table: "svcmon", column: "mon_updated"},
	{table: "svcmon_log_last", column: "mon_end",
		join: " JOIN `svcmon` m ON m.`svc_id` = t.`svc_id` AND m.`node_id` = t.`node_id`"},
	{table: "resmon", column: "updated"},
	{table: "resmon_log_last", column: "res_end",
		join: " JOIN `resmon` r ON r.`svc_id` = t.`svc_id` AND r.`node_id` = t.`node_id` AND r.`rid` = t.`rid`"},
}

// touchQuery returns the UPDATE of the column of tt for n nodes: the rows
// whose date is maxAge or more behind the last_comm of their node, or NULL,
// take it. A date never goes back.
func touchQuery(tt touchTable, n int) string {
	col := "t.`" + tt.column + "`"
	return "UPDATE `" + tt.table + "` t" + tt.join +
		" JOIN `nodes` n ON n.`node_id` = t.`node_id`" +
		" SET " + col + " = " + touchValue +
		" WHERE t.`node_id` IN (" + Placeholders(n) + ")" +
		" AND n.`last_comm` IS NOT NULL" +
		" AND (" + col + " IS NULL OR " + touchValue + " >= " + col + " + INTERVAL ? SECOND)"
}

// TouchNodeIDs returns the id of the nodes heard from in the last within, in
// their order: those whose rows a touch may move.
func (oDb *DB) TouchNodeIDs(ctx context.Context, within time.Duration) ([]string, error) {
	rows, err := oDb.DB.QueryContext(ctx, "SELECT `node_id` FROM `nodes`"+
		" WHERE `last_comm` >= NOW() - INTERVAL ? SECOND ORDER BY `node_id`", maxAgeSeconds(within))
	if err != nil {
		return nil, fmt.Errorf("TouchNodeIDs: %w", err)
	}
	defer func() { _ = rows.Close() }()
	var ids []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return nil, fmt.Errorf("TouchNodeIDs: %w", err)
		}
		ids = append(ids, id)
	}
	return ids, rows.Err()
}

// TouchInstances moves the dates of the instances and resources of the nodes,
// and of their current status logs, to the last_comm of their node, for the
// rows maxAge or more behind it. It returns the count of rows moved by table.
// Each table is a statement of its own: a table failing is reported, the next
// ones still moved.
func (oDb *DB) TouchInstances(ctx context.Context, nodeIDs []string, maxAge time.Duration) (map[string]int64, error) {
	defer logDuration("TouchInstances", time.Now())
	counts := make(map[string]int64, len(touchTables))
	if len(nodeIDs) == 0 {
		return counts, nil
	}
	args := make([]any, 0, len(nodeIDs)+1)
	for _, id := range nodeIDs {
		args = append(args, id)
	}
	args = append(args, maxAgeSeconds(maxAge))
	var errs []error
	for _, tt := range touchTables {
		count, err := oDb.execCountContext(ctx, touchQuery(tt, len(nodeIDs)), args...)
		if err != nil {
			errs = append(errs, fmt.Errorf("TouchInstances %s: %w", tt.table, err))
			continue
		}
		counts[tt.table] = count
	}
	if counts["svcmon"] > 0 || counts["svcmon_log_last"] > 0 {
		oDb.SetChange("svcmon")
	}
	if counts["resmon"] > 0 || counts["resmon_log_last"] > 0 {
		oDb.SetChange("resmon")
	}
	return counts, errors.Join(errs...)
}
