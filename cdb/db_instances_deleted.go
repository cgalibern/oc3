package cdb

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"
)

// The instances a feed or a scrub deletes go to the instances_deleted trash
// first: their rows leave their tables at once, as before, but the data
// linked to them is kept in their trash entry, and put back in its tables if
// the instance shows again. A report missing an instance by mistake, such as
// one sent by an agent still evaluating its objects, no longer costs its
// compliance, checks, saves, resource info, disks and queued actions. The
// readers of those tables are not concerned: the rows of an instance in the
// trash are not in them. The purge_deleted_instances task deletes the
// entries old enough.

// Reasons an instance is put in the trash.
const (
	DeletedAbsentFromReport = "absent_from_report"
	DeletedOutdated         = "outdated"
)

// instanceLinkedTables are the tables of the data linked to an instance, kept
// in its trash entry: the others of instanceTables, its status, resources
// and alerts, are written again by its next report.
var instanceLinkedTables = []string{"svcdisks", "checks_live", "comp_status", "action_queue", "resinfo", "saves"}

// instancesIn returns the condition of the rows of the instances ids, and its
// arguments.
func instancesIn(prefix string, ids []InstanceID) (string, []any) {
	cond := "(" + prefix + "`svc_id`, " + prefix + "`node_id`) IN (" + strings.Repeat("(?,?),", len(ids)-1) + "(?,?))"
	args := make([]any, 0, 2*len(ids))
	for _, id := range ids {
		args = append(args, id.svcID, id.nodeID)
	}
	return cond, args
}

// instanceRow is a row of a table, its values by column: a string, or nil.
type instanceRow map[string]any

// TrashInstances puts the instances ids in the trash, for reason, as deleted
// by the report of the node reportedBy, empty for a scrub: their svcmon rows
// and their linked data recorded, then their rows deleted from every
// instance table, as PurgeInstances does. An instance already in the trash
// keeps the data its entry holds when it has none left to record.
func (oDb *DB) TrashInstances(ctx context.Context, ids []InstanceID, reason, reportedBy string) error {
	if len(ids) == 0 {
		return nil
	}
	defer logDuration(fmt.Sprintf("TrashInstances %d", len(ids)), time.Now())
	svcmon, err := oDb.instanceRows(ctx, "svcmon", ids)
	if err != nil {
		return fmt.Errorf("TrashInstances: svcmon: %w", err)
	}
	data := make(map[InstanceID]map[string][]instanceRow, len(ids))
	for _, table := range instanceLinkedTables {
		rows, err := oDb.instanceRows(ctx, table, ids)
		if err != nil {
			return fmt.Errorf("TrashInstances: %s: %w", table, err)
		}
		for id, l := range rows {
			if data[id] == nil {
				data[id] = make(map[string][]instanceRow)
			}
			data[id][table] = l
		}
	}
	var reporter any
	if reportedBy != "" {
		reporter = reportedBy
	}
	values := make([]any, 0, 6*len(ids))
	for _, id := range ids {
		snapshot, err := json.Marshal(append([]instanceRow{}, svcmon[id]...))
		if err != nil {
			return fmt.Errorf("TrashInstances: %w", err)
		}
		linked := []byte("{}")
		if len(data[id]) > 0 {
			if linked, err = json.Marshal(data[id]); err != nil {
				return fmt.Errorf("TrashInstances: %w", err)
			}
		}
		values = append(values, id.svcID, id.nodeID, reason, reporter, string(snapshot), string(linked))
	}
	// The names are read in the statement, empty when the service or the
	// node is gone already.
	query := "INSERT INTO instances_deleted (svc_id, node_id, deleted_at, reason, reported_by, svcmon, data, svcname, nodename)" +
		" SELECT v.svc_id, v.node_id, NOW(), v.reason, v.reported_by, v.svcmon, v.data," +
		" COALESCE((SELECT s.svcname FROM services s WHERE s.svc_id = v.svc_id), '')," +
		" COALESCE((SELECT n.nodename FROM nodes n WHERE n.node_id = v.node_id), '')" +
		" FROM (" + trashValues(len(ids)) + ") v" +
		" ON DUPLICATE KEY UPDATE deleted_at = VALUES(deleted_at), reason = VALUES(reason)," +
		" reported_by = VALUES(reported_by), svcmon = VALUES(svcmon)," +
		" data = IF(VALUES(data) = '{}', instances_deleted.data, VALUES(data))"
	if _, err := oDb.ExecContext(ctx, query, values...); err != nil {
		return fmt.Errorf("TrashInstances: record: %w", err)
	}
	return oDb.PurgeInstances(ctx, ids)
}

// trashValues returns the derived table of n rows of the values of a trash
// entry.
func trashValues(n int) string {
	const row = "SELECT ? AS svc_id, ? AS node_id, ? AS reason, ? AS reported_by, ? AS svcmon, ? AS data"
	return row + strings.Repeat(" UNION ALL "+row, n-1)
}

// instanceRows returns the rows of table of the instances ids, by instance.
func (oDb *DB) instanceRows(ctx context.Context, table string, ids []InstanceID) (map[InstanceID][]instanceRow, error) {
	cond, args := instancesIn("", ids)
	rows, err := oDb.DB.QueryContext(ctx, "SELECT * FROM `"+table+"` WHERE "+cond, args...)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	columns, err := rows.Columns()
	if err != nil {
		return nil, err
	}
	byID := make(map[InstanceID][]instanceRow)
	for rows.Next() {
		values := make([]sql.RawBytes, len(columns))
		dest := make([]any, len(columns))
		for i := range values {
			dest[i] = &values[i]
		}
		if err := rows.Scan(dest...); err != nil {
			return nil, err
		}
		m := make(instanceRow, len(columns))
		var id InstanceID
		for i, c := range columns {
			if values[i] == nil {
				m[c] = nil
				continue
			}
			v := string(values[i])
			m[c] = v
			switch c {
			case "svc_id":
				id.svcID = v
			case "node_id":
				id.nodeID = v
			}
		}
		byID[id] = append(byID[id], m)
	}
	return byID, rows.Err()
}

// tableColumns returns the columns of table a row can be inserted with: not
// the generated ones.
func (oDb *DB) tableColumns(ctx context.Context, table string) (map[string]bool, error) {
	rows, err := oDb.DB.QueryContext(ctx, "SELECT column_name FROM information_schema.columns"+
		" WHERE table_schema = DATABASE() AND table_name = ? AND extra NOT LIKE '%GENERATED%'", table)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	columns := make(map[string]bool)
	for rows.Next() {
		var c string
		if err := rows.Scan(&c); err != nil {
			return nil, err
		}
		columns[c] = true
	}
	return columns, rows.Err()
}

// restoreBatch is how many rows a statement puts back in a table.
const restoreBatch = 200

// RestoreInstances takes the instances ids out of the trash, their status
// written again by a report, and puts their linked data back in its tables,
// with the ids it had. A row the table holds already, the agent having sent
// it again meanwhile, is kept as it is, and a column the table no longer has
// is left out. An instance not in the trash is left alone.
func (oDb *DB) RestoreInstances(ctx context.Context, ids []InstanceID) error {
	if len(ids) == 0 {
		return nil
	}
	cond, args := instancesIn("", ids)
	rows, err := oDb.DB.QueryContext(ctx, "SELECT data FROM instances_deleted WHERE "+cond, args...)
	if err != nil {
		return fmt.Errorf("RestoreInstances: %w", err)
	}
	byTable := make(map[string][]instanceRow)
	found := 0
	for rows.Next() {
		var data string
		if err := rows.Scan(&data); err != nil {
			_ = rows.Close()
			return fmt.Errorf("RestoreInstances: %w", err)
		}
		found++
		var linked map[string][]instanceRow
		if err := json.Unmarshal([]byte(data), &linked); err != nil {
			_ = rows.Close()
			return fmt.Errorf("RestoreInstances: %w", err)
		}
		for table, l := range linked {
			byTable[table] = append(byTable[table], l...)
		}
	}
	if err := errors.Join(rows.Err(), rows.Close()); err != nil {
		return fmt.Errorf("RestoreInstances: %w", err)
	}
	if found == 0 {
		return nil
	}
	defer logDuration(fmt.Sprintf("RestoreInstances %d", found), time.Now())
	for _, table := range instanceLinkedTables {
		l := byTable[table]
		if len(l) == 0 {
			continue
		}
		if err := oDb.insertInstanceRows(ctx, table, l); err != nil {
			// The entries stay: the purge_deleted_instances task tries again.
			return fmt.Errorf("RestoreInstances: %s: %w", table, err)
		}
		oDb.SetChange(table)
	}
	if _, err := oDb.ExecContext(ctx, "DELETE FROM instances_deleted WHERE "+cond, args...); err != nil {
		return fmt.Errorf("RestoreInstances: delete the entries: %w", err)
	}
	return nil
}

// insertInstanceRows puts rows back in table, by statements of rows of the
// same columns.
func (oDb *DB) insertInstanceRows(ctx context.Context, table string, l []instanceRow) error {
	known, err := oDb.tableColumns(ctx, table)
	if err != nil {
		return err
	}
	// The rows by the columns they are inserted with, in their order.
	type group struct {
		columns []string
		rows    []instanceRow
	}
	groups := make(map[string]*group)
	var order []string
	for _, row := range l {
		columns := make([]string, 0, len(row))
		for c := range row {
			if known[c] {
				columns = append(columns, c)
			}
		}
		if len(columns) == 0 {
			continue
		}
		slices.Sort(columns)
		key := strings.Join(columns, ",")
		g := groups[key]
		if g == nil {
			g = &group{columns: columns}
			groups[key] = g
			order = append(order, key)
		}
		g.rows = append(g.rows, row)
	}
	for _, key := range order {
		g := groups[key]
		names := "`" + strings.Join(g.columns, "`, `") + "`"
		one := "(" + Placeholders(len(g.columns)) + ")"
		for batch := range slices.Chunk(g.rows, restoreBatch) {
			args := make([]any, 0, len(batch)*len(g.columns))
			for _, row := range batch {
				for _, c := range g.columns {
					args = append(args, row[c])
				}
			}
			query := "INSERT IGNORE INTO `" + table + "` (" + names + ") VALUES " + one + strings.Repeat(", "+one, len(batch)-1)
			if _, err := oDb.ExecContext(ctx, query, args...); err != nil {
				return err
			}
		}
	}
	return nil
}

// DeletedInstancesBack returns at most limit instances in the trash whose
// status is back in svcmon: a restore that failed, to try again.
func (oDb *DB) DeletedInstancesBack(ctx context.Context, limit int) ([]InstanceID, error) {
	return oDb.deletedInstances(ctx, "SELECT d.svc_id, d.node_id FROM instances_deleted d"+
		" WHERE EXISTS (SELECT 1 FROM svcmon m WHERE m.svc_id = d.svc_id AND m.node_id = d.node_id) LIMIT ?", limit)
}

// DeletedInstancesExpired returns at most limit instances in the trash for
// maxAge or more, oldest first.
func (oDb *DB) DeletedInstancesExpired(ctx context.Context, maxAge time.Duration, limit int) ([]InstanceID, error) {
	return oDb.deletedInstances(ctx, "SELECT svc_id, node_id FROM instances_deleted"+
		" WHERE deleted_at < NOW() - INTERVAL ? SECOND ORDER BY deleted_at LIMIT ?", maxAgeSeconds(maxAge), limit)
}

func (oDb *DB) deletedInstances(ctx context.Context, query string, args ...any) ([]InstanceID, error) {
	rows, err := oDb.DB.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, fmt.Errorf("deletedInstances: %w", err)
	}
	defer func() { _ = rows.Close() }()
	var ids []InstanceID
	for rows.Next() {
		var id InstanceID
		if err := rows.Scan(&id.svcID, &id.nodeID); err != nil {
			return nil, fmt.Errorf("deletedInstances: %w", err)
		}
		ids = append(ids, id)
	}
	return ids, rows.Err()
}

// PurgeDeletedInstances deletes the trash entries of the instances ids, and
// their linked data with them.
func (oDb *DB) PurgeDeletedInstances(ctx context.Context, ids []InstanceID) error {
	if len(ids) == 0 {
		return nil
	}
	defer logDuration(fmt.Sprintf("PurgeDeletedInstances %d", len(ids)), time.Now())
	cond, args := instancesIn("", ids)
	if _, err := oDb.ExecContext(ctx, "DELETE FROM instances_deleted WHERE "+cond, args...); err != nil {
		return fmt.Errorf("PurgeDeletedInstances: %w", err)
	}
	return nil
}

// DeletedInstancesMaxAgeKey is the setting of how long an instance stays in
// the trash, its linked data with it, before the purge_deleted_instances task
// deletes them: 0 deletes an instance and its data at once, without trash.
const DeletedInstancesMaxAgeKey = "scheduler.task.purge_deleted_instances.max_age"

// ParseDeletedInstancesMaxAge parses the value of DeletedInstancesMaxAgeKey:
// 0, or empty, for no trash, else a max age of a minute or more.
func ParseDeletedInstancesMaxAge(s string) (time.Duration, error) {
	switch strings.TrimSpace(s) {
	case "", "0":
		return 0, nil
	}
	d, err := ParseMaxAge(s)
	if err != nil {
		return 0, fmt.Errorf("invalid %s value %q: %w", DeletedInstancesMaxAgeKey, s, err)
	}
	if d < time.Minute {
		return 0, fmt.Errorf("invalid %s value %q: must be >= 1m, or 0", DeletedInstancesMaxAgeKey, s)
	}
	return d, nil
}

// DeleteInstances deletes the instances ids a feed or a scrub no longer has,
// for reason, as reported by the node reportedBy, empty for a scrub: put in
// the trash with a max age, deleted at once with their data with none.
func (oDb *DB) DeleteInstances(ctx context.Context, ids []InstanceID, reason, reportedBy string, maxAge time.Duration) error {
	if maxAge == 0 {
		return oDb.PurgeInstances(ctx, ids)
	}
	return oDb.TrashInstances(ctx, ids, reason, reportedBy)
}
