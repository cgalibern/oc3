package cdb

import (
	"context"
	"encoding/json"
	"slices"
	"testing"
	"time"
)

// TestDashboardUpdateBMC checks the alerts of the BMC follow the outcome of
// their last collect, a collect late taking over, a BMC without node having
// none, and leave once their cause is gone.
func TestDashboardUpdateBMC(t *testing.T) {
	db := testMariaDB(t,
		dashboardTestTables[0],
		"CREATE TABLE nodes (node_id char(36) CHARACTER SET ascii PRIMARY KEY, nodename varchar(60), node_env varchar(256))",
		"CREATE TABLE bmc_credentials (id INT PRIMARY KEY, name VARCHAR(64))",
		"CREATE TABLE bmc_pollers (id INT PRIMARY KEY, name VARCHAR(64))",
		"CREATE TABLE bmc_endpoints (id INT PRIMARY KEY, address VARCHAR(255), node_id CHAR(36) CHARACTER SET ascii NULL,"+
			" credential_id INT NULL, poller_id INT NULL, state VARCHAR(16), last_error TEXT NULL, last_collect DATETIME NULL, created DATETIME,"+
			" health VARCHAR(16) NOT NULL DEFAULT '', last_health DATETIME NULL)",
		"CREATE TABLE bmc_health (endpoint_id INT PRIMARY KEY, components MEDIUMTEXT NOT NULL, digest CHAR(32) NOT NULL, changed DATETIME NOT NULL)",
		"INSERT INTO nodes VALUES ('n1', 'n1', 'PRD'), ('n2', 'n2', 'DEV'), ('n3', 'n3', 'PRD')",
		"INSERT INTO bmc_credentials VALUES (1, 'ilo prod')",
		"INSERT INTO bmc_pollers VALUES (1, 'paris')",
		"INSERT INTO bmc_endpoints (id, address, node_id, credential_id, poller_id, state, last_error, last_collect, created) VALUES"+
			" (1, 'ilo-ok', 'n1', 1, 1, 'ok', NULL, NOW(), NOW()),"+
			" (2, 'ilo-auth', 'n1', 1, 1, 'auth_failed', '401', NOW(), NOW()),"+
			" (3, 'ilo-down', 'n2', 1, 1, 'unreachable', 'timeout', NOW(), NOW()),"+
			" (4, 'ilo-late', 'n3', 1, 1, 'ok', NULL, NOW() - INTERVAL 3 DAY, NOW() - INTERVAL 9 DAY),"+
			" (5, 'ilo-never', 'n3', NULL, NULL, 'new', NULL, NULL, NOW() - INTERVAL 3 DAY),"+
			" (6, 'ilo-pending', 'n2', 1, 1, 'pending', NULL, NOW(), NOW()),"+
			" (7, 'ilo-mismatch', 'n1', 1, 1, 'mismatch', 'serial X, not S1', NOW(), NOW()),"+
			" (8, 'ilo-nonode', NULL, 1, 1, 'unreachable', 'timeout', NOW(), NOW()),"+
			" (9, 'ilo-nonode-unmatched', NULL, 1, 1, 'unmatched', 'no node has the serials [X]', NOW(), NOW())",
	)
	odb := testDashboardDB(db)
	ctx := context.Background()
	if err := odb.DashboardUpdateBMC(ctx, 24*time.Hour, 0); err != nil {
		t.Fatal(err)
	}
	got := testAlerts(t, db)
	type key struct {
		Type, NodeID, Instance, Env string
		Severity                    int
	}
	keys := make([]key, len(got))
	for i, a := range got {
		keys[i] = key{a.Type, a.NodeID, a.Instance, a.Env, a.Severity}
	}
	want := []key{
		{AlertBMCPending, "n2", "ilo-pending", "DEV", 0},
		{AlertBMCAuthFailed, "n1", "ilo-auth", "PRD", 2},
		{AlertBMCNotCollected, "n3", "ilo-late", "PRD", 1},
		{AlertBMCNotCollected, "n3", "ilo-never", "PRD", 1},
		{AlertBMCMismatch, "n1", "ilo-mismatch", "PRD", 2},
		{AlertBMCUnreachable, "n2", "ilo-down", "DEV", 1},
		{AlertBMCWithoutNode, "", "ilo-nonode-unmatched", "", 0},
	}
	if !slices.Equal(keys, want) {
		t.Fatalf("got %+v\nwant %+v", keys, want)
	}
	var dict map[string]string
	for _, a := range got {
		if a.Instance == "ilo-auth" {
			if err := json.Unmarshal([]byte(a.Dict), &dict); err != nil {
				t.Fatal(err)
			}
		}
	}
	if dict["credential"] != "ilo prod" || dict["address"] != "ilo-auth" || dict["error"] != "401" {
		t.Errorf("dict %v", dict)
	}

	// the causes gone, the alerts leave
	testExec(t, db, "UPDATE bmc_endpoints SET state = 'ok', last_error = NULL, last_collect = NOW()",
		"UPDATE dashboard SET dash_updated = NOW() - INTERVAL 1 MINUTE")
	if err := odb.DashboardUpdateBMC(ctx, 24*time.Hour, 0); err != nil {
		t.Fatal(err)
	}
	if got := testAlerts(t, db); len(got) != 0 {
		t.Fatalf("got %+v, want none", got)
	}

	// disabled, none
	testExec(t, db, "UPDATE bmc_endpoints SET state = 'unreachable'")
	if err := odb.DashboardUpdateBMC(ctx, 24*time.Hour, 0); err != nil {
		t.Fatal(err)
	}
	if err := odb.DashboardDeleteBMC(ctx); err != nil {
		t.Fatal(err)
	}
	if got := testAlerts(t, db); len(got) != 0 {
		t.Fatalf("disabled: got %+v, want none", got)
	}
}

// TestDashboardUpdateBMCHealth checks an alert per component degraded, the
// worst Critical, none on a BMC of another server, a health late raises the
// not collected alert, and the alerts leave with the component repaired.
func TestDashboardUpdateBMCHealth(t *testing.T) {
	db := testMariaDB(t,
		dashboardTestTables[0],
		"CREATE TABLE nodes (node_id char(36) CHARACTER SET ascii PRIMARY KEY, nodename varchar(60), node_env varchar(256))",
		"CREATE TABLE bmc_credentials (id INT PRIMARY KEY, name VARCHAR(64))",
		"CREATE TABLE bmc_pollers (id INT PRIMARY KEY, name VARCHAR(64))",
		"CREATE TABLE bmc_endpoints (id INT PRIMARY KEY, address VARCHAR(255), node_id CHAR(36) CHARACTER SET ascii NULL,"+
			" credential_id INT NULL, poller_id INT NULL, state VARCHAR(16), last_error TEXT NULL, last_collect DATETIME NULL, created DATETIME,"+
			" health VARCHAR(16) NOT NULL DEFAULT '', last_health DATETIME NULL)",
		"CREATE TABLE bmc_health (endpoint_id INT PRIMARY KEY, components MEDIUMTEXT NOT NULL, digest CHAR(32) NOT NULL, changed DATETIME NOT NULL)",
		"INSERT INTO nodes VALUES ('n1', 'n1', 'PRD'), ('n2', 'n2', 'PRD'), ('n3', 'n3', 'PRD')",
		"INSERT INTO bmc_endpoints (id, address, node_id, state, last_collect, created, last_health) VALUES"+
			" (1, 'ilo-1', 'n1', 'ok', NOW(), NOW(), NOW()),"+
			" (2, 'ilo-2', 'n2', 'mismatch', NOW(), NOW(), NOW()),"+
			" (3, 'ilo-3', 'n3', 'ok', NOW(), NOW() - INTERVAL 1 DAY, NOW() - INTERVAL 1 HOUR)",
	)
	odb := testDashboardDB(db)
	ctx := context.Background()
	components := `{"rollup": "Critical", "components": [` +
		`{"kind": "power_supply", "name": "PSU 1", "path": "/redfish/v1/Chassis/1/Power#/PowerSupplies/0", "health": "Critical", "state": "Enabled"},` +
		`{"kind": "fan", "name": "Fan 2", "path": "/redfish/v1/Chassis/1/Thermal#/Fans/1", "health": "Warning", "state": "Enabled"},` +
		`{"kind": "fan", "name": "Fan 1", "path": "/redfish/v1/Chassis/1/Thermal#/Fans/0", "health": "OK", "state": "Enabled"}]}`
	odbSet := func(id int64, c string) {
		t.Helper()
		if err := odb.SetBMCHealth(ctx, id, "Critical", c); err != nil {
			t.Fatal(err)
		}
	}
	odbSet(1, components)
	odbSet(2, components)
	testExec(t, db, "UPDATE bmc_endpoints SET last_health = NOW() - INTERVAL 1 HOUR WHERE id = 3")
	if err := odb.DashboardUpdateBMC(ctx, 24*time.Hour, 5*time.Minute); err != nil {
		t.Fatal(err)
	}
	got := testAlerts(t, db)
	type key struct {
		Type, NodeID, Instance string
		Severity               int
	}
	keys := make([]key, len(got))
	for i, a := range got {
		keys[i] = key{a.Type, a.NodeID, a.Instance, a.Severity}
	}
	want := []key{
		{AlertBMCHardware, "n1", "ilo-1 /redfish/v1/Chassis/1/Power#/PowerSupplies/0", 2},
		{AlertBMCHardware, "n1", "ilo-1 /redfish/v1/Chassis/1/Thermal#/Fans/1", 1},
		{AlertBMCNotCollected, "n3", "ilo-3", 1},
		{AlertBMCMismatch, "n2", "ilo-2", 2},
	}
	if !slices.Equal(keys, want) {
		t.Fatalf("got %+v\nwant %+v", keys, want)
	}
	var dict map[string]string
	if err := json.Unmarshal([]byte(got[0].Dict), &dict); err != nil || dict["kind"] != "power supply" || dict["name"] != "PSU 1" {
		t.Errorf("dict %v %v", got[0].Dict, err)
	}
	var health string
	_ = db.QueryRow("SELECT health FROM bmc_endpoints WHERE id = 1").Scan(&health)
	if health != "Critical" {
		t.Errorf("health %q", health)
	}

	// repaired: the alerts leave; the same health again is not rewritten
	var changed1, changed2 time.Time
	_ = db.QueryRow("SELECT changed FROM bmc_health WHERE endpoint_id = 2").Scan(&changed1)
	testExec(t, db, "UPDATE bmc_health SET changed = changed - INTERVAL 1 DAY WHERE endpoint_id = 2")
	odbSet(2, components)
	_ = db.QueryRow("SELECT changed FROM bmc_health WHERE endpoint_id = 2").Scan(&changed2)
	if !changed2.Before(changed1) {
		t.Errorf("an unchanged health was rewritten")
	}
	if err := odb.SetBMCHealth(ctx, 1, "OK", `{"rollup": "OK", "components": []}`); err != nil {
		t.Fatal(err)
	}
	testExec(t, db, "UPDATE bmc_endpoints SET last_health = NOW() WHERE id = 3",
		"UPDATE dashboard SET dash_updated = NOW() - INTERVAL 1 MINUTE")
	if err := odb.DashboardUpdateBMC(ctx, 24*time.Hour, 5*time.Minute); err != nil {
		t.Fatal(err)
	}
	// the mismatch alone, its components of another server ignored
	if got := testAlerts(t, db); len(got) != 1 || got[0].Type != AlertBMCMismatch {
		t.Fatalf("got %+v, want the mismatch alone", got)
	}
}
