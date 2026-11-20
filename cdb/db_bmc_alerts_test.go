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
			" credential_id INT NULL, poller_id INT NULL, state VARCHAR(16), last_error TEXT NULL, last_collect DATETIME NULL, created DATETIME)",
		"INSERT INTO nodes VALUES ('n1', 'n1', 'PRD'), ('n2', 'n2', 'DEV'), ('n3', 'n3', 'PRD')",
		"INSERT INTO bmc_credentials VALUES (1, 'ilo prod')",
		"INSERT INTO bmc_pollers VALUES (1, 'paris')",
		"INSERT INTO bmc_endpoints VALUES"+
			" (1, 'ilo-ok', 'n1', 1, 1, 'ok', NULL, NOW(), NOW()),"+
			" (2, 'ilo-auth', 'n1', 1, 1, 'auth_failed', '401', NOW(), NOW()),"+
			" (3, 'ilo-down', 'n2', 1, 1, 'unreachable', 'timeout', NOW(), NOW()),"+
			" (4, 'ilo-late', 'n3', 1, 1, 'ok', NULL, NOW() - INTERVAL 3 DAY, NOW() - INTERVAL 9 DAY),"+
			" (5, 'ilo-never', 'n3', NULL, NULL, 'new', NULL, NULL, NOW() - INTERVAL 3 DAY),"+
			" (6, 'ilo-pending', 'n2', 1, 1, 'pending', NULL, NOW(), NOW()),"+
			" (7, 'ilo-mismatch', 'n1', 1, 1, 'mismatch', 'serial X, not S1', NOW(), NOW()),"+
			" (8, 'ilo-nonode', NULL, 1, 1, 'unreachable', 'timeout', NOW(), NOW())",
	)
	odb := testDashboardDB(db)
	ctx := context.Background()
	if err := odb.DashboardUpdateBMC(ctx, 24*time.Hour); err != nil {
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
	if err := odb.DashboardUpdateBMC(ctx, 24*time.Hour); err != nil {
		t.Fatal(err)
	}
	if got := testAlerts(t, db); len(got) != 0 {
		t.Fatalf("got %+v, want none", got)
	}

	// disabled, none
	testExec(t, db, "UPDATE bmc_endpoints SET state = 'unreachable'")
	if err := odb.DashboardUpdateBMC(ctx, 24*time.Hour); err != nil {
		t.Fatal(err)
	}
	if err := odb.DashboardDeleteBMC(ctx); err != nil {
		t.Fatal(err)
	}
	if got := testAlerts(t, db); len(got) != 0 {
		t.Fatalf("disabled: got %+v, want none", got)
	}
}
