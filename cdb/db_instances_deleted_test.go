package cdb

import (
	"context"
	"encoding/json"
	"os"
	"strings"
	"testing"
	"time"
)

func TestParseDeletedInstancesMaxAge(t *testing.T) {
	for value, want := range map[string]time.Duration{"": 0, "0": 0, "24h": 24 * time.Hour, "2d": 48 * time.Hour, "1m": time.Minute} {
		if got, err := ParseDeletedInstancesMaxAge(value); err != nil || got != want {
			t.Errorf("%q: %s %v, want %s", value, got, err, want)
		}
	}
	for _, value := range []string{"30s", "soon"} {
		if _, err := ParseDeletedInstancesMaxAge(value); err == nil {
			t.Errorf("%q: no error", value)
		}
	}
}

// TestDeleteInstancesWithoutTrash checks a max age of 0 purges the instances
// at once, with their data, as before the trash.
func TestDeleteInstancesWithoutTrash(t *testing.T) {
	rec := &purgeRecorder{}
	odb := &DB{DB: rec, HasTx: true, Metrics: testMetrics(), Session: NewSession(rec, nil)}
	if err := odb.DeleteInstances(context.Background(), []InstanceID{{svcID: "s1", nodeID: "n1"}}, DeletedOutdated, "", 0); err != nil {
		t.Fatal(err)
	}
	if len(rec.queries) != len(instanceTables) {
		t.Errorf("%d statements, want the purge of the %d instance tables", len(rec.queries), len(instanceTables))
	}
	for _, q := range rec.queries {
		if strings.Contains(q, "instances_deleted") {
			t.Errorf("%s: the trash is disabled", q)
		}
	}
}

// The tables of an instance, reduced to the columns the trash uses, and the
// trash as its migration creates it. checks_live has the unique key an agent
// sending a check again meets.
func trashTestTables(t *testing.T) []string {
	t.Helper()
	b, err := os.ReadFile("../migrate/sql/0047_instances_deleted.sql")
	if err != nil {
		t.Fatal(err)
	}
	l := []string{
		string(b),
		"CREATE TABLE services (svc_id char(36) CHARACTER SET ascii PRIMARY KEY, svcname varchar(255))",
		"CREATE TABLE nodes (node_id char(36) CHARACTER SET ascii PRIMARY KEY, nodename varchar(255))",
		"CREATE TABLE svcmon (id int AUTO_INCREMENT PRIMARY KEY, svc_id char(36) CHARACTER SET ascii, node_id char(36) CHARACTER SET ascii," +
			" mon_vmname varchar(256) DEFAULT '', mon_availstatus varchar(10), mon_updated datetime)",
	}
	for _, table := range instanceTables {
		switch table {
		case "svcmon":
		case "checks_live":
			l = append(l, "CREATE TABLE checks_live (id int AUTO_INCREMENT PRIMARY KEY,"+
				" svc_id char(36) CHARACTER SET ascii DEFAULT '', node_id char(36) CHARACTER SET ascii DEFAULT '',"+
				" chk_type varchar(10) NOT NULL, chk_value int, chk_updated datetime, old_column varchar(10),"+
				" UNIQUE KEY idx1 (node_id, svc_id, chk_type))")
		default:
			l = append(l, "CREATE TABLE "+table+" (id int AUTO_INCREMENT PRIMARY KEY,"+
				" svc_id char(36) CHARACTER SET ascii DEFAULT '', node_id char(36) CHARACTER SET ascii DEFAULT '', v varchar(10))")
		}
	}
	return l
}

func countRows(t *testing.T, odb *DB, query string) int {
	t.Helper()
	var n int
	if err := odb.DB.QueryRowContext(context.Background(), query).Scan(&n); err != nil {
		t.Fatalf("%s: %s", query, err)
	}
	return n
}

// TestTrashInstances checks the cycle of an instance in the trash: its rows
// leave every instance table at once, its status and its linked data
// recorded in its entry; restored, its data is back with the ids it had, a
// row the agent sent again meanwhile kept, a column dropped since left out;
// purged, its entry and its data are gone.
func TestTrashInstances(t *testing.T) {
	db := testMariaDB(t, trashTestTables(t)...)
	odb := testDashboardDB(db)
	ctx := context.Background()
	testExec(t, db,
		"INSERT INTO services VALUES ('s1', 'svc1'), ('s2', 'svc2')",
		"INSERT INTO nodes VALUES ('n1', 'node1')",
		"INSERT INTO svcmon (svc_id, node_id, mon_vmname, mon_availstatus, mon_updated) VALUES"+
			" ('s1', 'n1', '', 'up', NOW()), ('s1', 'n1', 'vm1', 'up', NOW()), ('s2', 'n1', '', 'down', NOW())",
		"INSERT INTO checks_live (id, svc_id, node_id, chk_type, chk_value, chk_updated, old_column) VALUES"+
			" (11, 's1', 'n1', 'fs', 10, NOW(), 'x'), (12, 's1', 'n1', 'mem', NULL, NOW(), 'x'), (13, 's2', 'n1', 'fs', 30, NOW(), 'x'), (14, '', 'n1', 'fs', 40, NOW(), 'x')",
	)
	for _, table := range instanceTables {
		if table == "svcmon" || table == "checks_live" {
			continue
		}
		testExec(t, db, "INSERT INTO "+table+" (id, svc_id, node_id, v) VALUES (21, 's1', 'n1', 'a'), (22, 's2', 'n1', 'b'), (23, '', 'n1', 'c')")
	}
	s1 := InstanceID{svcID: "s1", nodeID: "n1"}
	s2 := InstanceID{svcID: "s2", nodeID: "n1"}

	if err := odb.TrashInstances(ctx, []InstanceID{s1, s2}, DeletedAbsentFromReport, "n1"); err != nil {
		t.Fatal(err)
	}
	for _, table := range instanceTables {
		want := 1
		if table == "svcmon" {
			want = 0
		}
		if n := countRows(t, odb, "SELECT COUNT(*) FROM "+table); n != want {
			t.Errorf("%s: %d rows left, want %d: those of the node only", table, n, want)
		}
	}
	var reason, reportedBy, svcname, nodename, snapshot, data string
	if err := db.QueryRow("SELECT reason, reported_by, svcname, nodename, svcmon, data FROM instances_deleted WHERE svc_id = 's1'").
		Scan(&reason, &reportedBy, &svcname, &nodename, &snapshot, &data); err != nil {
		t.Fatal(err)
	}
	if reason != DeletedAbsentFromReport || reportedBy != "n1" || svcname != "svc1" || nodename != "node1" {
		t.Errorf("entry %s %s %s %s", reason, reportedBy, svcname, nodename)
	}
	var rows []map[string]any
	if err := json.Unmarshal([]byte(snapshot), &rows); err != nil || len(rows) != 2 || rows[0]["mon_availstatus"] != "up" {
		t.Errorf("snapshot %s %v, want the 2 svcmon rows of s1", snapshot, err)
	}
	var linked map[string][]map[string]any
	if err := json.Unmarshal([]byte(data), &linked); err != nil || len(linked) != len(instanceLinkedTables) || len(linked["checks_live"]) != 2 {
		t.Errorf("data %s %v, want the rows of the %d linked tables, 2 checks", data, err, len(instanceLinkedTables))
	}
	for _, table := range []string{"resmon", "dashboard", "dashboard_events"} {
		if _, ok := linked[table]; ok {
			t.Errorf("data holds %s: the next report writes it again", table)
		}
	}

	// s1 shows again. Meanwhile its agent sent its fs check again, and the
	// table lost a column.
	testExec(t, db,
		"INSERT INTO svcmon (svc_id, node_id, mon_availstatus) VALUES ('s1', 'n1', 'up')",
		"INSERT INTO checks_live (id, svc_id, node_id, chk_type, chk_value) VALUES (99, 's1', 'n1', 'fs', 77)",
		"ALTER TABLE checks_live DROP COLUMN old_column",
	)
	if back, err := odb.DeletedInstancesBack(ctx, 10); err != nil || len(back) != 1 || back[0] != s1 {
		t.Errorf("back %v %v, want s1", back, err)
	}
	if err := odb.RestoreInstances(ctx, []InstanceID{s1}); err != nil {
		t.Fatal(err)
	}
	if n := countRows(t, odb, "SELECT COUNT(*) FROM checks_live WHERE svc_id = 's1' AND ((id = 99 AND chk_value = 77) OR (id = 12 AND chk_value IS NULL))"); n != 2 {
		t.Errorf("%d checks of s1 as expected, want the one sent again kept and the other back with its id", n)
	}
	for _, table := range instanceLinkedTables {
		if table == "checks_live" {
			continue
		}
		if n := countRows(t, odb, "SELECT COUNT(*) FROM "+table+" WHERE id = 21 AND svc_id = 's1' AND v = 'a'"); n != 1 {
			t.Errorf("%s: the row of s1 is not back as it was", table)
		}
	}
	if n := countRows(t, odb, "SELECT COUNT(*) FROM resmon WHERE svc_id = 's1'"); n != 0 {
		t.Errorf("resmon: %d rows of s1 restored, want none", n)
	}
	if n := countRows(t, odb, "SELECT COUNT(*) FROM instances_deleted WHERE svc_id = 's1'"); n != 0 {
		t.Errorf("s1 still in the trash")
	}
	// Restoring an instance not in the trash does nothing.
	if err := odb.RestoreInstances(ctx, []InstanceID{s1}); err != nil {
		t.Error(err)
	}

	// s2: not expired yet, then expired and purged, its data with it.
	if ids, err := odb.DeletedInstancesExpired(ctx, time.Hour, 10); err != nil || len(ids) != 0 {
		t.Errorf("expired %v %v, want none", ids, err)
	}
	testExec(t, db, "UPDATE instances_deleted SET deleted_at = NOW() - INTERVAL 2 HOUR")
	ids, err := odb.DeletedInstancesExpired(ctx, time.Hour, 10)
	if err != nil || len(ids) != 1 || ids[0] != s2 {
		t.Fatalf("expired %v %v, want s2", ids, err)
	}
	if err := odb.PurgeDeletedInstances(ctx, ids); err != nil {
		t.Fatal(err)
	}
	if n := countRows(t, odb, "SELECT COUNT(*) FROM instances_deleted"); n != 0 {
		t.Errorf("%d entries left", n)
	}
	for _, table := range instanceLinkedTables {
		if n := countRows(t, odb, "SELECT COUNT(*) FROM "+table+" WHERE svc_id = 's2'"); n != 0 {
			t.Errorf("%s: %d rows of s2", table, n)
		}
	}
}

// TestTrashInstancesAgain checks an instance put in the trash again with no
// data left in its tables keeps the data its entry holds.
func TestTrashInstancesAgain(t *testing.T) {
	db := testMariaDB(t, trashTestTables(t)...)
	odb := testDashboardDB(db)
	ctx := context.Background()
	testExec(t, db,
		"INSERT INTO svcmon (svc_id, node_id, mon_availstatus) VALUES ('s1', 'n1', 'up')",
		"INSERT INTO saves (id, svc_id, node_id, v) VALUES (21, 's1', 'n1', 'a')",
	)
	s1 := []InstanceID{{svcID: "s1", nodeID: "n1"}}
	if err := odb.TrashInstances(ctx, s1, DeletedOutdated, ""); err != nil {
		t.Fatal(err)
	}
	testExec(t, db, "INSERT INTO svcmon (svc_id, node_id, mon_availstatus) VALUES ('s1', 'n1', 'up')")
	if err := odb.TrashInstances(ctx, s1, DeletedOutdated, ""); err != nil {
		t.Fatal(err)
	}
	testExec(t, db, "INSERT INTO svcmon (svc_id, node_id, mon_availstatus) VALUES ('s1', 'n1', 'up')")
	if err := odb.RestoreInstances(ctx, s1); err != nil {
		t.Fatal(err)
	}
	if n := countRows(t, odb, "SELECT COUNT(*) FROM saves WHERE id = 21"); n != 1 {
		t.Errorf("the save of s1 is lost")
	}
}
