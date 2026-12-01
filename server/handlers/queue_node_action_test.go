package serverhandlers

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/go-sql-driver/mysql"

	"github.com/opensvc/oc3/cdb"
)

func TestNodeActionCommand(t *testing.T) {
	for _, c := range []struct {
		action, actionType, want string
	}{
		{"pushasset", "pull", "pushasset"},
		{"freeze", "feed", "freeze --local"},
		{"compliance_check", "pull", "compliance check"},
		{"reboot", "push", "ssh -o StrictHostKeyChecking=no -o CheckHostIP=no -o ForwardX11=no -o ConnectTimeout=5 -o PasswordAuthentication=no opensvc@n1 -- sudo nodemgr reboot"},
	} {
		if got := nodeActionCommand(c.action, c.actionType, "n1"); got != c.want {
			t.Errorf("%s %s: got %q, want %q", c.action, c.actionType, got, c.want)
		}
	}
	if nodeActions["rotate_root_pw"] {
		t.Error("the root password rotation is accepted")
	}
	for action := range nodeActionWords {
		if !nodeActions[action] {
			t.Errorf("%s has a command but is not accepted", action)
		}
	}
}

// The om3 agent reboots and shuts a node down as the v2 agent does, from the
// same queued words; it has no reboot schedule, so the scheduled reboot actions
// are refused for an om3 node, and still queued for a v2 one or a node whose
// agent version is unknown.
func TestNodePowerActionsByAgent(t *testing.T) {
	dsn := os.Getenv("OC3_TEST_MYSQL_DSN")
	if dsn == "" {
		t.Skip("OC3_TEST_MYSQL_DSN is not set, as root:pass@tcp(127.0.0.1:3306)/: no MariaDB to test against")
	}
	cfg, err := mysql.ParseDSN(dsn)
	if err != nil {
		t.Fatal(err)
	}
	cfg.ParseTime = true
	cfg.InterpolateParams = true
	cfg.DBName = ""
	admin, err := sql.Open("mysql", cfg.FormatDSN())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = admin.Close() })
	name := fmt.Sprintf("oc3_test_nodepower_%d", time.Now().UnixNano())
	if _, err := admin.Exec("CREATE DATABASE " + name); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = admin.Exec("DROP DATABASE " + name) })
	cfg.DBName = name
	pool, err := sql.Open("mysql", cfg.FormatDSN())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = pool.Close() })
	for _, s := range []string{
		"CREATE TABLE nodes (id INT AUTO_INCREMENT PRIMARY KEY, node_id CHAR(36), nodename VARCHAR(60), app VARCHAR(64), cluster_id CHAR(36) DEFAULT ''," +
			" node_env VARCHAR(10), hv VARCHAR(60), node_frozen VARCHAR(1), tz VARCHAR(64), enclosure VARCHAR(128), enclosureslot VARCHAR(32)," +
			" loc_country VARCHAR(64), loc_city VARCHAR(64), loc_addr VARCHAR(128), loc_zip VARCHAR(16), loc_building VARCHAR(64)," +
			" loc_floor VARCHAR(16), loc_room VARCHAR(64), loc_rack VARCHAR(64)," +
			" os_name VARCHAR(64), action_type VARCHAR(8), collector VARCHAR(128), connect_to VARCHAR(128), version VARCHAR(64))",
		"INSERT INTO nodes (node_id, nodename, os_name, action_type, connect_to, version) VALUES" +
			" ('" + powerOM3 + "', 'om3node', 'Linux', 'feed', 'om3node', 'v3.0.0-rc70-0-g1234')," +
			" ('" + powerV2 + "', 'v2node', 'Linux', 'pull', 'v2node', '2.1-1900')," +
			" ('" + powerUnknown + "', 'newnode', 'Linux', NULL, 'newnode', NULL)",
	} {
		if _, err := pool.Exec(s); err != nil {
			t.Fatalf("%s: %v", s, err)
		}
	}
	initMetrics.Do(cdb.InitMetrics)
	odb := cdb.New(pool)
	odb.CreateSession(noEvents{})
	a := &Api{ODB: odb}
	manager := actionActor{email: "m@example.com", groups: []string{"Manager"}, dryRun: true}
	log := slog.New(slog.DiscardHandler)

	for _, c := range []struct {
		node, action, want string
		status             int
	}{
		{powerOM3, "reboot", "reboot", 0},
		{powerOM3, "shutdown", "shutdown", 0},
		{powerOM3, "schedule_reboot", "", http.StatusBadRequest},
		{powerOM3, "unschedule_reboot", "", http.StatusBadRequest},
		{powerV2, "reboot", "reboot", 0},
		{powerV2, "schedule_reboot", "schedule_reboot", 0},
		{powerV2, "unschedule_reboot", "unschedule_reboot", 0},
		{powerUnknown, "schedule_reboot", "schedule_reboot", 0},
	} {
		q, err := a.queueNodeAction(manager, log, context.Background(), c.node, c.action, "")
		if c.status != 0 {
			var refusal *actionRefusal
			if !errors.As(err, &refusal) || refusal.status != c.status {
				t.Errorf("%s on %s: got %v, want a %d refusal", c.action, c.node, err, c.status)
			} else if !strings.Contains(refusal.msg, "om3 agent") {
				t.Errorf("%s on %s: the refusal %q does not name the om3 agent", c.action, c.node, refusal.msg)
			}
			continue
		}
		if err != nil {
			t.Errorf("%s on %s: %v", c.action, c.node, err)
		} else if q.Command != c.want {
			t.Errorf("%s on %s: got %q, want %q", c.action, c.node, q.Command, c.want)
		}
	}
}

const (
	powerOM3     = "33333333-0000-0000-0000-000000000001"
	powerV2      = "33333333-0000-0000-0000-000000000002"
	powerUnknown = "33333333-0000-0000-0000-000000000003"
)
