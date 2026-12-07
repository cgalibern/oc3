package serverhandlers

import (
	"context"
	"database/sql"
	"encoding/base64"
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
	"github.com/opensvc/oc3/compobj"
)

// The rule is queued base64 encoded: one word of the command line whatever it
// holds, quotes, spaces or line breaks.
func TestComplianceTryWords(t *testing.T) {
	value := "{\"a\": \"it's \\\"x\\\" $HOME\"}\n"
	words := complianceTryWords("sysctl", value, "fixable")
	got := nodeCommand(complianceTryAction, words, "feed", "n1")
	want := "compliance try --class sysctl --rule " + base64.StdEncoding.EncodeToString([]byte(value)) + " --action fixable"
	if got != want {
		t.Errorf("got %q, want %q", got, want)
	}
	if !isCompAction(complianceTryAction) {
		t.Error("the try is not a compliance run, CompExec")
	}
	if nodeActions[complianceTryAction] {
		t.Error("the try is accepted as a bare node action, its rule not validated")
	}
}

// The request is refused before the node is looked up when it cannot be tried:
// a raw variable, a fix, a value too large.
func TestComplianceTryRefusedRequests(t *testing.T) {
	a := &Api{}
	act := actionActor{groups: []string{"Manager"}, dryRun: true}
	log := slog.New(slog.DiscardHandler)
	never := func(string, string) error { t.Error("validated"); return nil }
	for _, c := range []struct {
		node, class, value, action, want string
	}{
		{"", "sysctl", "{}", "check", "node_id is required"},
		{"n1", "", "{}", "check", "class is required"},
		{"n1", "raw", "x", "check", "raw variable"},
		{"n1", "Bad-Name", "{}", "check", "invalid class name"},
		{"n1", "sysctl", "{}", "fix", "unsupported action"},
		{"n1", "sysctl", strings.Repeat("x", maxTryValueSize+1), "check", "larger than"},
	} {
		_, err := a.queueComplianceTry(act, log, context.Background(), c.node, c.class, c.value, c.action, never)
		var refusal *actionRefusal
		if !errors.As(err, &refusal) || refusal.status != http.StatusBadRequest || !strings.Contains(refusal.msg, c.want) {
			t.Errorf("%+v: got %v, want a 400 with %q", c, err, c.want)
		}
	}
}

// A try needs CompExec and the responsibility for the node, as a compliance
// check, an om3 node, and a rule its class accepts, validated by the engine of
// the collector.
func TestComplianceTryQueue(t *testing.T) {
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
	name := fmt.Sprintf("oc3_test_comptry_%d", time.Now().UnixNano())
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
	log := slog.New(slog.DiscardHandler)
	builtin := func(class, value string) error { return compobj.ValidateRule(compobj.Builtin, class, value) }

	manager := actionActor{email: "m@example.com", groups: []string{"Manager"}, dryRun: true}
	noComp := actionActor{email: "u@example.com", groups: []string{"NodeExec"}, dryRun: true}
	for _, c := range []struct {
		act         actionActor
		node, value string
		status      int
		want        string
	}{
		{manager, powerOM3, `{"key": "vm.swappiness", "value": 10}`, 0, "compliance try --class sysctl --rule "},
		{manager, powerOM3, `{"value": 10}`, http.StatusBadRequest, "key is mandatory"},
		{manager, powerV2, `{"key": "vm.swappiness", "value": 10}`, http.StatusBadRequest, "does not run an om3 agent"},
		{manager, powerUnknown, `{"key": "vm.swappiness", "value": 10}`, http.StatusBadRequest, "does not run an om3 agent"},
		{manager, "nosuchnode", `{}`, http.StatusNotFound, "not found"},
		{noComp, powerOM3, `{"key": "vm.swappiness", "value": 10}`, http.StatusForbidden, "CompExec"},
	} {
		q, err := a.queueComplianceTry(c.act, log, context.Background(), c.node, "sysctl", c.value, "check", builtin)
		if c.status != 0 {
			var refusal *actionRefusal
			if !errors.As(err, &refusal) || refusal.status != c.status || !strings.Contains(refusal.msg, c.want) {
				t.Errorf("%s %s: got %v, want a %d refusal with %q", c.node, c.value, err, c.status, c.want)
			}
			continue
		}
		if err != nil {
			t.Errorf("%s %s: %v", c.node, c.value, err)
		} else if !strings.HasPrefix(q.Command, c.want) || !strings.HasSuffix(q.Command, " --action check") {
			t.Errorf("%s %s: got %q, want %q...", c.node, c.value, q.Command, c.want)
		}
	}
}
