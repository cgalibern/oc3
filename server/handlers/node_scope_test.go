package serverhandlers

import (
	"database/sql"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"slices"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/go-sql-driver/mysql"
	"github.com/labstack/echo/v4"

	"github.com/opensvc/oc3/cdb"
	"github.com/opensvc/oc3/server"
)

// The node n1 (node1) hosts s1, an instance on it, and s3, run in the
// container node1 of n9; s2 runs on n2 only.
const (
	scopeN1 = "11111111-0000-0000-0000-000000000001"
	scopeN2 = "11111111-0000-0000-0000-000000000002"
	scopeN9 = "11111111-0000-0000-0000-000000000009"
	scopeS1 = "22222222-0000-0000-0000-000000000001"
	scopeS2 = "22222222-0000-0000-0000-000000000002"
	scopeS3 = "22222222-0000-0000-0000-000000000003"
)

func nodeScopeAPI(t *testing.T) *Api {
	t.Helper()
	dsn := os.Getenv("OC3_TEST_MYSQL_DSN")
	if dsn == "" {
		t.Skip("OC3_TEST_MYSQL_DSN is not set, as root:pass@tcp(127.0.0.1:3306)/: no MariaDB to test against")
	}
	cfg, err := mysql.ParseDSN(dsn)
	if err != nil {
		t.Fatal(err)
	}
	cfg.InterpolateParams = true
	cfg.ParseTime = true
	cfg.DBName = ""
	admin, err := sql.Open("mysql", cfg.FormatDSN())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = admin.Close() })
	name := fmt.Sprintf("oc3_test_nodescope_%d", time.Now().UnixNano())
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
		"CREATE TABLE nodes (id INT AUTO_INCREMENT PRIMARY KEY, node_id CHAR(36), nodename VARCHAR(60), app VARCHAR(64), cluster_id CHAR(36) DEFAULT '')",
		"CREATE TABLE services (id INT AUTO_INCREMENT PRIMARY KEY, svc_id CHAR(36), svcname VARCHAR(60), svc_app VARCHAR(64), cluster_id CHAR(36) DEFAULT '')",
		"CREATE TABLE svcmon (id INT AUTO_INCREMENT PRIMARY KEY, svc_id CHAR(36), node_id CHAR(36), mon_vmname VARCHAR(60) DEFAULT '')",
		"CREATE TABLE svcmon_log_ack (id INT AUTO_INCREMENT PRIMARY KEY, svc_id CHAR(36), mon_begin DATETIME, mon_end DATETIME, mon_comment VARCHAR(255), mon_account TINYINT, mon_acked_by VARCHAR(255), mon_acked_on DATETIME, UNIQUE KEY (svc_id, mon_begin, mon_end))",
		"CREATE TABLE apps (id INT AUTO_INCREMENT PRIMARY KEY, app VARCHAR(64))",
		"CREATE TABLE apps_responsibles (app_id INT, group_id INT)",
		"CREATE TABLE auth_group (id INT AUTO_INCREMENT PRIMARY KEY, role VARCHAR(64))",
		"CREATE TABLE log (id INT AUTO_INCREMENT PRIMARY KEY, log_date DATETIME, node_id CHAR(36), svc_id CHAR(36), log_user VARCHAR(100), log_action VARCHAR(100), log_fmt TEXT, log_dict TEXT, log_level VARCHAR(10))",
		"INSERT INTO nodes (node_id, nodename, app) VALUES ('" + scopeN1 + "', 'node1', 'A'), ('" + scopeN2 + "', 'node2', 'B'), ('" + scopeN9 + "', 'hv9', 'B')",
		"INSERT INTO services (svc_id, svcname, svc_app) VALUES ('" + scopeS1 + "', 'svc1', 'A'), ('" + scopeS2 + "', 'svc2', 'B'), ('" + scopeS3 + "', 'svc3', 'B')",
		"INSERT INTO svcmon (svc_id, node_id, mon_vmname) VALUES ('" + scopeS1 + "', '" + scopeN1 + "', ''), ('" + scopeS1 + "', '" + scopeN2 + "', ''), ('" + scopeS2 + "', '" + scopeN2 + "', ''), ('" + scopeS3 + "', '" + scopeN9 + "', 'node1')",
		"INSERT INTO log (log_date, node_id, svc_id, log_user, log_action, log_fmt, log_dict, log_level) VALUES" +
			" (NOW(), '" + scopeN1 + "', '', 'agent', 'n1', 'x', '{}', 'info')," +
			" (NOW(), '" + scopeN2 + "', '', 'agent', 'n2', 'x', '{}', 'info')," +
			" (NOW(), '" + scopeN2 + "', '" + scopeS1 + "', 'agent', 's1 on n2', 'x', '{}', 'info')," +
			" (NOW(), '" + scopeN2 + "', '" + scopeS2 + "', 'agent', 's2', 'x', '{}', 'info')," +
			" (NOW(), '" + scopeN9 + "', '" + scopeS3 + "', 'agent', 's3', 'x', '{}', 'info')," +
			" (NOW(), '', '', 'user@example.com', 'user', 'x', '{}', 'info')",
	} {
		if _, err := pool.Exec(s); err != nil {
			t.Fatalf("%s: %v", s, err)
		}
	}
	initMetrics.Do(cdb.InitMetrics)
	odb := cdb.New(pool)
	odb.CreateSession(noEvents{})
	return &Api{ODB: odb, SyncTimeout: 10 * time.Second}
}

// nodeContext is a request of the node n1, node1.
func nodeContext(method, target string) (echo.Context, *httptest.ResponseRecorder) {
	req := httptest.NewRequest(method, target, nil)
	rec := httptest.NewRecorder()
	c := echo.New().NewContext(req, rec)
	c.Set(XAuthMode, AuthModeNode)
	c.Set(XNodeID, scopeN1)
	c.Set(XNodename, "node1")
	return c, rec
}

func listActions(t *testing.T, rec *httptest.ResponseRecorder) []string {
	t.Helper()
	var out struct {
		Data []map[string]any `json:"data"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatalf("%s: %v", rec.Body, err)
	}
	l := []string{}
	for _, r := range out.Data {
		l = append(l, fmt.Sprint(r["log_action"]))
	}
	sort.Strings(l)
	return l
}

// TestNodeScope checks what a node reads: the rows of its node and of the
// services it hosts, an instance on it or the container it is; the rows of
// the other nodes and services, and those of no node, never.
func TestNodeScope(t *testing.T) {
	a := nodeScopeAPI(t)
	ctx := t.Context()

	// the services a node hosts, by id and by name
	for key, want := range map[string]string{scopeS1: scopeS1, "svc1": scopeS1, "svc3": scopeS3, scopeS2: "", "svc2": ""} {
		svc, err := a.ODB.ServiceHostedByNode(ctx, scopeN1, "node1", key)
		if err != nil {
			t.Fatal(err)
		}
		if got := ""; svc != nil {
			got = svc.SvcID
			if got != want {
				t.Errorf("%s: %s, want %s", key, got, want)
			}
		} else if want != "" {
			t.Errorf("%s: none, want %s", key, want)
		}
	}

	// the log: the entries of node1 and of svc1 and svc3, on whichever node
	props := "id,log_action"
	c, rec := nodeContext(http.MethodGet, "/logs")
	if err := a.GetLogs(c, server.GetLogsParams{Props: &props}); err != nil || rec.Code != http.StatusOK {
		t.Fatalf("GET /logs as a node: %d %v %s", rec.Code, err, rec.Body)
	}
	if got := listActions(t, rec); !slices.Equal(got, []string{"n1", "s1 on n2", "s3"}) {
		t.Errorf("node logs %v", got)
	}
	// a filter of the request narrows it, never widens it
	filter := server.InQueryFilter{"node_id:" + scopeN2}
	c, rec = nodeContext(http.MethodGet, "/logs")
	if err := a.GetLogs(c, server.GetLogsParams{Props: &props, Filter: &filter}); err != nil || rec.Code != http.StatusOK {
		t.Fatalf("GET /logs as a node, filtered: %d %v", rec.Code, err)
	}
	if got := listActions(t, rec); !slices.Equal(got, []string{"s1 on n2"}) {
		t.Errorf("node logs of node2 %v", got)
	}
	// a user of no group still reads its own entries only
	c, rec = aiContext(http.MethodGet, "/logs", "")
	if err := a.GetLogs(c, server.GetLogsParams{Props: &props}); err != nil || rec.Code != http.StatusOK {
		t.Fatalf("GET /logs as a user: %d %v", rec.Code, err)
	}
	if got := listActions(t, rec); !slices.Equal(got, []string{"user"}) {
		t.Errorf("user logs %v", got)
	}

	// the service routes: a service hosted resolves, the others are 404
	for _, tc := range []struct {
		svc  string
		code int
	}{{scopeS1, http.StatusOK}, {"svc3", http.StatusOK}, {scopeS2, http.StatusNotFound}, {"svc2", http.StatusNotFound}} {
		c, rec := nodeContext(http.MethodGet, "/services/"+tc.svc+"/status_log/ack")
		_ = a.GetServiceStatusLogAcks(c, tc.svc, server.GetServiceStatusLogAcksParams{})
		if rec.Code != tc.code {
			t.Errorf("acks of %s: %d, want %d", tc.svc, rec.Code, tc.code)
		}
	}
	// a justification a node adds, of a service it hosts only, by root@node; a
	// removal stays a user's
	if svc, err := a.serviceForAck(func() echo.Context { c, _ := nodeContext(http.MethodPut, "/"); return c }(), nil, "svc1"); err != nil || svc.SvcID != scopeS1 {
		t.Errorf("ack of svc1: %v %v", svc, err)
	}
	if c, rec := nodeContext(http.MethodPut, "/"); func() bool { _, err := a.serviceForAck(c, nil, "svc2"); return err == nil }() || rec.Code != http.StatusNotFound {
		t.Errorf("ack of svc2: %d", rec.Code)
	}
	if c, rec := nodeContext(http.MethodDelete, "/"); func() bool { _, err := a.serviceForAck(c, nil, "svc1"); return err == nil }() || rec.Code != http.StatusForbidden {
		t.Errorf("removal of an ack by a node: %d", rec.Code)
	}
	if c, _ := nodeContext(http.MethodPut, "/"); callerActor(c) != "root@node1" {
		t.Errorf("actor %q", callerActor(c))
	}
	// the actions a node acknowledges: of its node, or of a service it hosts
	for _, tc := range []struct {
		node, svc string
		want      bool
	}{{scopeN1, scopeS2, true}, {scopeN2, scopeS1, true}, {scopeN2, scopeS2, false}} {
		c, _ := nodeContext(http.MethodPost, "/")
		ok, err := a.callerMayAckAction(c, ctx, &cdb.ServiceActionAck{NodeID: tc.node, SvcID: tc.svc})
		if err != nil || ok != tc.want {
			t.Errorf("ack of an action of %s %s: %v %v", tc.node, tc.svc, ok, err)
		}
	}

	// the node routes: its own node only
	c, rec = nodeContext(http.MethodGet, "/nodes/"+scopeN2)
	if err := a.requireNodeVisible(c, nil, &cdb.DBNode{NodeID: scopeN2, Nodename: "node2"}); err == nil || rec.Code != http.StatusNotFound {
		t.Errorf("another node: %d %v", rec.Code, err)
	}
	if _, isManager, _ := callerListScope(c); isManager {
		t.Errorf("another node grants the scope")
	}
	c, _ = nodeContext(http.MethodGet, "/nodes/"+scopeN1)
	if err := a.requireNodeVisible(c, nil, &cdb.DBNode{NodeID: scopeN1, Nodename: "node1"}); err != nil {
		t.Errorf("its node: %v", err)
	}
	if _, isManager, _ := callerListScope(c); !isManager {
		t.Errorf("its node does not grant the scope")
	}
	// a user is never granted a node scope
	c, _ = aiContext(http.MethodGet, "/nodes", "")
	grantNodeScope(c)
	if _, isManager, _ := callerListScope(c); isManager {
		t.Errorf("a user granted a node scope")
	}

	// the search of a node: its node and its services, no other kind
	kinds := nodeSearchKinds(searchKinds, scopeN1, "node1")
	names := []string{}
	for _, k := range kinds {
		names = append(names, k.kind)
		if len(k.extra) == 0 || !strings.Contains(k.extra[len(k.extra)-1].Expr, "?") {
			t.Errorf("kind %s not restricted", k.kind)
		}
	}
	if !slices.Equal(names, []string{"node", "service"}) {
		t.Errorf("node search kinds %v", names)
	}
}
