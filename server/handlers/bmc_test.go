package serverhandlers

import (
	"context"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/go-sql-driver/mysql"
	"github.com/labstack/echo/v4"
	"github.com/shaj13/go-guardian/v2/auth"
	"github.com/spf13/viper"

	"github.com/opensvc/oc3/bmc"
	"github.com/opensvc/oc3/cdb"
	"github.com/opensvc/oc3/migrate"
	"github.com/opensvc/oc3/safe"
	"github.com/opensvc/oc3/server"
	"github.com/opensvc/oc3/xauth"
)

// bmcTestAPI is an Api with a safe master key on a new database of the MariaDB
// server OC3_TEST_MYSQL_DSN names, holding the tables of 0042_bmc and those
// the BMC handlers read, dropped at the end of the test. Node n1 (app A,
// serial S1) and n2 (app B, no serial); group TeamA is responsible for A.
func bmcTestAPI(t *testing.T) (*Api, *sql.DB) {
	t.Helper()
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
	name := fmt.Sprintf("oc3_test_bmc_%d", time.Now().UnixNano())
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
	statements := []string{
		"CREATE TABLE nodes (id INT AUTO_INCREMENT PRIMARY KEY, node_id CHAR(36), nodename VARCHAR(60), app VARCHAR(64), cluster_id CHAR(36) DEFAULT '', team_responsible VARCHAR(64)," +
			" node_env VARCHAR(10), hv VARCHAR(60), node_frozen VARCHAR(1), tz VARCHAR(64), updated DATETIME," +
			" serial VARCHAR(128), model VARCHAR(128), manufacturer VARCHAR(128), bios_version VARCHAR(64), sp_version VARCHAR(64)," +
			" power_supply_nb INT, enclosure VARCHAR(128), enclosureslot VARCHAR(32), assetname VARCHAR(128)," +
			" loc_country VARCHAR(64), loc_city VARCHAR(64), loc_addr VARCHAR(128), loc_zip VARCHAR(16), loc_building VARCHAR(64)," +
			" loc_floor VARCHAR(16), loc_room VARCHAR(64), loc_rack VARCHAR(64))",
		"CREATE TABLE apps (id INT AUTO_INCREMENT PRIMARY KEY, app VARCHAR(64))",
		"CREATE TABLE auth_group (id INT AUTO_INCREMENT PRIMARY KEY, role VARCHAR(128))",
		"CREATE TABLE apps_responsibles (id INT AUTO_INCREMENT PRIMARY KEY, app_id INT, group_id INT)",
		"CREATE TABLE auth_user (id INT AUTO_INCREMENT PRIMARY KEY, email VARCHAR(512))",
		"CREATE TABLE gen_filtersets (id INT AUTO_INCREMENT PRIMARY KEY, fset_name VARCHAR(64))",
		"CREATE TABLE gen_filterset_user (id INT AUTO_INCREMENT PRIMARY KEY, user_id INT, fset_id INT)",
		"CREATE TABLE log (id INT AUTO_INCREMENT PRIMARY KEY, log_action VARCHAR(100) NOT NULL, log_user VARCHAR(100) NOT NULL," +
			" log_impersonator VARCHAR(100), log_origin VARCHAR(16), log_request_id VARCHAR(64), log_fmt VARCHAR(200), log_dict TEXT," +
			" log_date TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP, svc_id CHAR(36) DEFAULT ''," +
			" log_level ENUM('debug','info','warning','error','critical') DEFAULT 'info', node_id CHAR(36) DEFAULT '')",
		"INSERT INTO apps (app) VALUES ('A'), ('B')",
		"INSERT INTO auth_group (role) VALUES ('TeamA')",
		"INSERT INTO apps_responsibles (app_id, group_id) VALUES (1, 1)",
		"INSERT INTO auth_user (id, email) VALUES (1, 'manager@example.com'), (7, 'poller@example.com'), (9, 'nm@example.com'), (8, 'other-nm@example.com')",
		"INSERT INTO nodes (node_id, nodename, app, serial, model, loc_room) VALUES" +
			" ('11111111-1111-1111-1111-111111111111', 'n1', 'A', 'S1', 'M-agent', 'Room-op')," +
			" ('22222222-2222-2222-2222-222222222222', 'n2', 'B', '', NULL, NULL)",
	}
	all, err := migrate.All()
	if err != nil {
		t.Fatal(err)
	}
	for _, m := range all {
		if m.Name == "bmc" || m.Name == "bmc_health" || m.Name == "bmc_discovery" || m.Name == "bmc_events" {
			statements = append(statements, m.Statements...)
		}
	}
	for _, s := range statements {
		if _, err := pool.Exec(s); err != nil {
			t.Fatalf("%s: %v", s, err)
		}
	}
	initMetrics.Do(cdb.InitMetrics)
	odb := cdb.New(pool)
	odb.CreateSession(noEvents{})
	key := base64.StdEncoding.EncodeToString(make([]byte, safe.KeySize))
	ring, err := safe.ParseKeyring([]byte("keys:\n- id: k1\n  key: " + key + "\n  active: true\n"))
	if err != nil {
		t.Fatal(err)
	}
	viper.Set("bmc.enable", true)
	t.Cleanup(func() { viper.Set("bmc.enable", false) })
	return &Api{ODB: odb, SyncTimeout: 10 * time.Second, Safe: &safe.Service{Ring: ring}}, pool
}

const (
	bmcNode1 = "11111111-1111-1111-1111-111111111111"
	bmcNode2 = "22222222-2222-2222-2222-222222222222"
	bmcNode3 = "33333333-3333-3333-3333-333333333333"
	bmcNode4 = "44444444-4444-4444-4444-444444444444"
)

// bmcCall runs a handler as the user id with the groups, the body as JSON.
func bmcCall(t *testing.T, userID, email string, groups []string, method, target string, body any, h func(c echo.Context) error) (int, map[string]any) {
	t.Helper()
	var s string
	if body != nil {
		b, _ := json.Marshal(body)
		s = string(b)
	}
	c, rec := aiContext(method, target, s, groups...)
	ext := auth.Extensions{}
	ext.Set(xauth.XUserID, userID)
	c.Set("user", auth.NewUserInfo(email, userID, groups, ext))
	c.Set(XUserEmail, email)
	_ = h(c)
	var out map[string]any
	_ = json.Unmarshal(rec.Body.Bytes(), &out)
	return rec.Code, out
}

// TestBMCFlow walks a BMC through the collector: a credentials profile
// sealed, a poller, a BMC declared on a node, the task with the password in
// clear, a first inventory pending approval, its approval, the next
// inventory applied alone, a serial mismatch, an unmatched BMC found by its
// host name, and the rights of a NodeManager.
func TestBMCFlow(t *testing.T) {
	a, pool := bmcTestAPI(t)
	// the events apart, in TestBMCEvents
	viper.Set("bmc.events_interval", "0")
	t.Cleanup(func() { viper.Set("bmc.events_interval", nil) })
	manager := func(method, target string, body any, h func(c echo.Context) error) (int, map[string]any) {
		return bmcCall(t, "1", "manager@example.com", []string{"Manager"}, method, target, body, h)
	}
	poller := func(method, target string, body any, h func(c echo.Context) error) (int, map[string]any) {
		return bmcCall(t, "7", "poller@example.com", []string{"Everybody"}, method, target, body, h)
	}
	expect := func(code, want int, out map[string]any, what string) {
		t.Helper()
		if code != want {
			t.Fatalf("%s: %d %v, want %d", what, code, out, want)
		}
	}
	code, out := manager(http.MethodPost, "/bmc/credentials", map[string]any{"name": "ilo-prod", "username": "oc3", "password": "s3cret"},
		func(c echo.Context) error { return a.PostBmcCredentials(c) })
	expect(code, http.StatusCreated, out, "create the credentials")
	if out["has_password"] != true {
		t.Errorf("credentials %v", out)
	}
	var sealed []byte
	if err := pool.QueryRow("SELECT secrets FROM bmc_credentials WHERE name = 'ilo-prod'").Scan(&sealed); err != nil || strings.Contains(string(sealed), "s3cret") {
		t.Fatalf("the password is not sealed: %q %v", sealed, err)
	}
	code, out = manager(http.MethodPost, "/bmc/pollers", map[string]any{"name": "pa1", "site": "PA1", "user_id": 7},
		func(c echo.Context) error { return a.PostBmcPollers(c) })
	expect(code, http.StatusCreated, out, "create the poller")
	code, out = manager(http.MethodPost, "/bmc/endpoints", map[string]any{"address": "ilo-n1", "node_id": bmcNode1, "credential_id": 1, "poller_id": 1},
		func(c echo.Context) error { return a.PostBmcEndpoints(c) })
	expect(code, http.StatusCreated, out, "declare the BMC")

	// the poller gets its task, the password in clear
	code, out = poller(http.MethodGet, "/bmc/poller/tasks", nil, func(c echo.Context) error { return a.GetBmcPollerTasks(c) })
	expect(code, http.StatusOK, out, "tasks")
	tasks, _ := out["data"].([]any)
	if len(tasks) != 1 || tasks[0].(map[string]any)["password"] != "s3cret" || tasks[0].(map[string]any)["username"] != "oc3" ||
		tasks[0].(map[string]any)["inventory"] != true || tasks[0].(map[string]any)["health"] != true || out["health_interval_s"] != float64(300) {
		t.Fatalf("tasks %v", out)
	}
	// not a poller
	code, _ = bmcCall(t, "1", "manager@example.com", []string{"Manager"}, http.MethodGet, "/bmc/poller/tasks", nil,
		func(c echo.Context) error { return a.GetBmcPollerTasks(c) })
	expect(code, http.StatusForbidden, nil, "tasks of a user who is no poller")

	inventory := map[string]any{"inventory": map[string]any{
		"serials": []string{"S1"}, "host_name": "n1.example.com",
		"fields": map[string]string{"serial": "S1", "model": "M-bmc", "power_supply_nb": "2", "loc_room": "Room-bmc", "loc_rack": "R12", "nodename": "evil"},
	}}
	result := func(id int, body any) {
		t.Helper()
		code, out := poller(http.MethodPost, fmt.Sprintf("/bmc/poller/tasks/%d/result", id), body,
			func(c echo.Context) error { return a.PostBmcPollerTaskResult(c, id) })
		expect(code, http.StatusNoContent, out, "result")
	}
	withHealth := map[string]any{"inventory": inventory["inventory"], "health": map[string]any{"rollup": "OK", "components": []map[string]string{
		{"kind": "power_supply", "name": "PSU 1", "path": "/p#0", "health": "Critical", "state": "Enabled"},
		{"kind": "fan", "name": "Fan 1", "path": "/t#0", "health": "Unknown", "state": "Enabled"},
	}}}
	result(1, withHealth)
	code, out = manager(http.MethodGet, "/bmc/endpoints/1", nil, func(c echo.Context) error { return a.GetBmcEndpoint(c, 1) })
	expect(code, http.StatusOK, out, "detail")
	if ep := out["endpoint"].(map[string]any); ep["state"] != "pending" || ep["approved"] != false || ep["health"] != "Critical" || ep["last_health"] == nil {
		t.Fatalf("first inventory: %v", ep)
	}
	if h, _ := json.Marshal(out["health"]); string(h) != `{"components":[{"health":"Critical","kind":"power_supply","name":"PSU 1","path":"/p#0","state":"Enabled"}],"rollup":"Critical"}` {
		t.Fatalf("health %s: the rollup computed again, the unknown health dropped", h)
	}
	// the health in the log of the node: the degraded component at the first
	// read, its repair at the next
	hardwareLogs := func() []string {
		t.Helper()
		rows, err := pool.Query("SELECT log_level, log_dict FROM log WHERE log_action = 'node.hardware' AND node_id = ? ORDER BY id", bmcNode1)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = rows.Close() }()
		var l []string
		for rows.Next() {
			var level, dict string
			_ = rows.Scan(&level, &dict)
			var d map[string]string
			_ = json.Unmarshal([]byte(dict), &d)
			l = append(l, level+" "+d["name"]+" "+d["previous"]+"->"+d["health"])
		}
		return l
	}
	if l := hardwareLogs(); len(l) != 1 || l[0] != "error PSU 1 not reported->Critical" {
		t.Fatalf("hardware logs %q", l)
	}
	result(1, map[string]any{"health": map[string]any{"rollup": "OK", "components": []map[string]string{
		{"kind": "power_supply", "name": "PSU 1", "path": "/p#0", "health": "OK", "state": "Enabled"},
		{"kind": "fan", "name": "Fan 1", "path": "/t#0", "health": "OK", "state": "Enabled"},
	}}})
	result(1, withHealth)
	if l := hardwareLogs(); len(l) != 3 || l[1] != "info PSU 1 Critical->OK" || l[2] != "error PSU 1 OK->Critical" {
		t.Fatalf("hardware logs %q: the repair, the new failure, the fan OK not logged and its unknown health dropped", l)
	}

	// read: no task until the intervals pass, but a health alone once its
	// interval passed
	tcode, tout := poller(http.MethodGet, "/bmc/poller/tasks", nil, func(c echo.Context) error { return a.GetBmcPollerTasks(c) })
	if l, _ := tout["data"].([]any); tcode != http.StatusOK || len(l) != 0 {
		t.Fatalf("tasks after a read %v", tout)
	}
	if _, err := pool.Exec("UPDATE bmc_endpoints SET last_health = NOW() - INTERVAL 10 MINUTE"); err != nil {
		t.Fatal(err)
	}
	tcode, tout = poller(http.MethodGet, "/bmc/poller/tasks", nil, func(c echo.Context) error { return a.GetBmcPollerTasks(c) })
	if l, _ := tout["data"].([]any); tcode != http.StatusOK || len(l) != 1 || l[0].(map[string]any)["inventory"] != false || l[0].(map[string]any)["health"] != true {
		t.Fatalf("health task %v", tout)
	}
	// a refresh reads both
	code, _ = manager(http.MethodPost, "/bmc/endpoints/1/refresh", nil, func(c echo.Context) error { return a.PostBmcEndpointRefresh(c, 1) })
	expect(code, http.StatusOK, nil, "refresh")
	tcode, tout = poller(http.MethodGet, "/bmc/poller/tasks", nil, func(c echo.Context) error { return a.GetBmcPollerTasks(c) })
	if l, _ := tout["data"].([]any); tcode != http.StatusOK || len(l) != 1 || l[0].(map[string]any)["inventory"] != true || l[0].(map[string]any)["health"] != true {
		t.Fatalf("refresh task %v", tout)
	}
	changes, _ := json.Marshal(out["changes"])
	if string(changes) != `[{"field":"loc_rack","from":"","to":"R12"},{"field":"power_supply_nb","from":"","to":"2"}]` {
		t.Fatalf("changes %s: the agent model and the operator room are kept, nodename never set", changes)
	}
	var psu sql.NullInt64
	_ = pool.QueryRow("SELECT power_supply_nb FROM nodes WHERE node_id = ?", bmcNode1).Scan(&psu)
	if psu.Valid {
		t.Fatalf("applied before the approval")
	}

	// a NodeManager of another app neither sees nor applies it
	code, _ = bmcCall(t, "9", "other@example.com", []string{"NodeManager"}, http.MethodPost, "/bmc/endpoints/1/apply", nil,
		func(c echo.Context) error { return a.PostBmcEndpointApply(c, 1) })
	expect(code, http.StatusNotFound, nil, "apply by a NodeManager of another app")
	// a NodeManager responsible for the node applies it
	code, out = bmcCall(t, "9", "nm@example.com", []string{"NodeManager", "TeamA"}, http.MethodPost, "/bmc/endpoints/1/apply", nil,
		func(c echo.Context) error { return a.PostBmcEndpointApply(c, 1) })
	expect(code, http.StatusOK, out, "apply")
	var rack, room, model string
	_ = pool.QueryRow("SELECT power_supply_nb, loc_rack, loc_room, model FROM nodes WHERE node_id = ?", bmcNode1).Scan(&psu, &rack, &room, &model)
	if psu.Int64 != 2 || rack != "R12" || room != "Room-op" || model != "M-agent" {
		t.Fatalf("applied: psu %v rack %s room %s model %s", psu, rack, room, model)
	}
	var source, detail string
	if err := pool.QueryRow("SELECT source, detail FROM node_field_sources WHERE node_id = ? AND field = 'loc_rack'", bmcNode1).Scan(&source, &detail); err != nil ||
		source != "bmc" || detail != "ilo-n1" {
		t.Fatalf("source %s %s %v", source, detail, err)
	}

	// the next inventory applies alone
	inventory["inventory"].(map[string]any)["fields"].(map[string]string)["power_supply_nb"] = "3"
	result(1, inventory)
	_ = pool.QueryRow("SELECT power_supply_nb FROM nodes WHERE node_id = ?", bmcNode1).Scan(&psu)
	if psu.Int64 != 3 {
		t.Fatalf("next inventory not applied: %v", psu)
	}
	var logs int
	_ = pool.QueryRow("SELECT COUNT(*) FROM log WHERE log_action = 'node.change' AND log_user = 'bmc:pa1'").Scan(&logs)
	if logs != 1 {
		t.Errorf("%d node.change by the poller", logs)
	}

	// the properties the approved BMC owns: a user does not change them, but
	// for the value the BMC reports
	code, out = manager(http.MethodGet, "/nodes/"+bmcNode1+"/field_sources", nil,
		func(c echo.Context) error { return a.GetNodeFieldSources(c, bmcNode1) })
	if owned, _ := json.Marshal(out["owned"]); code != http.StatusOK || string(owned) != `[{"address":"ilo-n1","field":"power_supply_nb","value":"3"}]` {
		t.Fatalf("owned %d %s", code, owned)
	}
	for _, tc := range []struct {
		fields map[string]any
		denied bool
	}{
		{map[string]any{"power_supply_nb": 4}, true},
		{map[string]any{"power_supply_nb": nil}, true},
		{map[string]any{"power_supply_nb": 3, "loc_rack": "R1"}, false},
		{map[string]any{"loc_rack": "R1", "assetname": "a1"}, false},
	} {
		c, rec := aiContext(http.MethodPost, "/nodes/"+bmcNode1, "", "NodeManager")
		denied, err := checkBMCOwnedFields(c, context.Background(), a.ODB, bmcNode1, tc.fields)
		if denied != tc.denied || (!denied && err != nil) || (denied && rec.Code != http.StatusConflict) {
			t.Errorf("%v: denied %v %v %d", tc.fields, denied, err, rec.Code)
		}
	}

	// an inventory of another server is refused
	result(1, map[string]any{"inventory": map[string]any{"serials": []string{"OTHER"}, "host_name": "", "fields": map[string]string{"power_supply_nb": "1"}}})
	code, out = manager(http.MethodGet, "/bmc/endpoints/1", nil, func(c echo.Context) error { return a.GetBmcEndpoint(c, 1) })
	if ep := out["endpoint"].(map[string]any); ep["state"] != "mismatch" {
		t.Fatalf("mismatch: %v", ep)
	}
	_ = pool.QueryRow("SELECT power_supply_nb FROM nodes WHERE node_id = ?", bmcNode1).Scan(&psu)
	if psu.Int64 != 3 {
		t.Fatalf("a mismatching inventory was applied")
	}

	// a BMC without node is matched by its serial only, never by its host
	// name: the node names are not unique; an error is recorded
	code, out = manager(http.MethodPost, "/bmc/endpoints", map[string]any{"address": "idrac-x", "poller_id": 1},
		func(c echo.Context) error { return a.PostBmcEndpoints(c) })
	expect(code, http.StatusCreated, out, "declare a BMC without node")
	s2 := map[string]any{"inventory": map[string]any{"serials": []string{"S2"}, "host_name": "n2.example.com", "fields": map[string]string{"serial": "S2"}}}
	result(2, s2)
	code, out = manager(http.MethodGet, "/bmc/endpoints/2", nil, func(c echo.Context) error { return a.GetBmcEndpoint(c, 2) })
	if ep := out["endpoint"].(map[string]any); ep["node_id"] != "" || ep["state"] != "unmatched" {
		t.Fatalf("not matched by host name: %v", ep)
	}
	if _, err := pool.Exec("UPDATE nodes SET serial = 'S2' WHERE node_id = ?", bmcNode2); err != nil {
		t.Fatal(err)
	}
	result(2, s2)
	code, out = manager(http.MethodGet, "/bmc/endpoints/2", nil, func(c echo.Context) error { return a.GetBmcEndpoint(c, 2) })
	// matched, nothing to approve: the node has the serial already
	if ep := out["endpoint"].(map[string]any); ep["node_id"] != bmcNode2 || ep["state"] != "ok" {
		t.Fatalf("matched by serial: %v", ep)
	}
	result(2, map[string]any{"error": map[string]any{"kind": "auth_failed", "message": "401"},
		// the inventory failed, the health read all the same is kept
		"health": map[string]any{"rollup": "Warning", "components": []map[string]string{
			{"kind": "fan", "name": "Fan 1", "path": "/t#0", "health": "Warning", "state": "Enabled"}}}})
	code, out = manager(http.MethodGet, "/bmc/endpoints/2", nil, func(c echo.Context) error { return a.GetBmcEndpoint(c, 2) })
	if ep := out["endpoint"].(map[string]any); ep["state"] != "auth_failed" || ep["last_error"] != "401" || ep["health"] != "Warning" {
		t.Fatalf("error: %v", ep)
	}

	// a NodeManager sees the BMC of the apps it is responsible for only, and
	// does not declare one on a node of another app
	code, out = bmcCall(t, "9", "nm@example.com", []string{"NodeManager", "TeamA"}, http.MethodGet, "/bmc/endpoints", nil,
		func(c echo.Context) error { return a.GetBmcEndpoints(c, server.GetBmcEndpointsParams{}) })
	if l, _ := out["data"].([]any); code != http.StatusOK || len(l) != 1 {
		t.Fatalf("NodeManager list: %d %v", code, out)
	}
	// a list as the others: filtered, sorted, its props chosen
	props, order, filter := "address,state,nodename", "-address", server.InQueryFilter{"state:!unmatched"}
	code, out = manager(http.MethodGet, "/bmc/endpoints", nil, func(c echo.Context) error {
		return a.GetBmcEndpoints(c, server.GetBmcEndpointsParams{Props: &props, Orderby: &order, Filter: &filter})
	})
	if l, _ := json.Marshal(out["data"]); code != http.StatusOK ||
		string(l) != `[{"address":"ilo-n1","nodename":"n1","state":"mismatch"},{"address":"idrac-x","nodename":"n2","state":"auth_failed"}]` {
		t.Fatalf("filtered and sorted list: %d %s", code, l)
	}
	// a serial borne by two nodes of the same name: ambiguous, the candidates
	// listed, by the scope of the caller. A NodeManager declares a BMC without
	// node, sees it until matched, and chooses its node.
	if _, err := pool.Exec("INSERT INTO nodes (node_id, nodename, app, serial, model) VALUES (?, 'n3', 'A', 'DUP', 'M3'), (?, 'n3', 'B', 'DUP', 'M4')",
		bmcNode3, bmcNode4); err != nil {
		t.Fatal(err)
	}
	nm := func(method, target string, body any, h func(c echo.Context) error) (int, map[string]any) {
		return bmcCall(t, "9", "nm@example.com", []string{"NodeManager", "TeamA"}, method, target, body, h)
	}
	code, out = nm(http.MethodPost, "/bmc/endpoints", map[string]any{"address": "idrac-dup"},
		func(c echo.Context) error { return a.PostBmcEndpoints(c) })
	expect(code, http.StatusCreated, out, "a NodeManager declares a BMC without node")
	dupID := int(out["id"].(float64))
	code, out = manager(http.MethodPost, fmt.Sprintf("/bmc/endpoints/%d", dupID), map[string]any{"address": "idrac-dup", "poller_id": 1},
		func(c echo.Context) error { return a.PostBmcEndpoint(c, dupID) })
	expect(code, http.StatusOK, out, "assign the poller")
	result(dupID, map[string]any{"inventory": map[string]any{"serials": []string{"DUP"}, "host_name": "", "fields": map[string]string{"serial": "DUP"}}})
	candidates := func(out map[string]any) []string {
		l, _ := out["candidates"].([]any)
		var names []string
		for _, c := range l {
			m := c.(map[string]any)
			names = append(names, fmt.Sprintf("%s/%s/%s", m["nodename"], m["app"], m["model"]))
		}
		return names
	}
	code, out = manager(http.MethodGet, "/bmc/endpoints/dup", nil, func(c echo.Context) error { return a.GetBmcEndpoint(c, dupID) })
	if ep := out["endpoint"].(map[string]any); ep["state"] != "ambiguous" || ep["node_id"] != "" ||
		!slices.Equal(candidates(out), []string{"n3/A/M3", "n3/B/M4"}) {
		t.Fatalf("ambiguous: %v %v", ep, candidates(out))
	}
	code, out = nm(http.MethodGet, "/bmc/endpoints/dup", nil, func(c echo.Context) error { return a.GetBmcEndpoint(c, dupID) })
	if code != http.StatusOK || !slices.Equal(candidates(out), []string{"n3/A/M3"}) {
		t.Fatalf("the NodeManager who declared it: %d %v", code, candidates(out))
	}
	code, _ = bmcCall(t, "8", "other-nm@example.com", []string{"NodeManager", "TeamA"}, http.MethodGet, "/bmc/endpoints/dup", nil,
		func(c echo.Context) error { return a.GetBmcEndpoint(c, dupID) })
	expect(code, http.StatusNotFound, nil, "a BMC without node, declared by another NodeManager")
	code, out = nm(http.MethodPost, "/bmc/endpoints/dup", map[string]any{"address": "idrac-dup", "node_id": bmcNode4},
		func(c echo.Context) error { return a.PostBmcEndpoint(c, dupID) })
	expect(code, http.StatusForbidden, out, "choose a node of another app")
	// a NodeManager neither sets nor clears the poller and the credentials
	code, out = nm(http.MethodPost, "/bmc/endpoints/dup", map[string]any{"address": "idrac-dup", "node_id": bmcNode3, "credential_id": 1},
		func(c echo.Context) error { return a.PostBmcEndpoint(c, dupID) })
	expect(code, http.StatusOK, out, "choose the node")
	if out["poller_name"] != "pa1" || out["credential_id"] != nil || out["state"] != "new" || out["last_error"] != "" {
		t.Fatalf("the poller and credentials kept: %v", out)
	}
	result(dupID, map[string]any{"inventory": map[string]any{"serials": []string{"DUP"}, "host_name": "", "fields": map[string]string{"serial": "DUP"}}})
	code, out = nm(http.MethodGet, "/bmc/endpoints/dup", nil, func(c echo.Context) error { return a.GetBmcEndpoint(c, dupID) })
	if ep := out["endpoint"].(map[string]any); ep["state"] != "ok" || ep["node_id"] != bmcNode3 {
		t.Fatalf("the node chosen: %v", ep)
	}
	code, _ = bmcCall(t, "9", "nm@example.com", []string{"NodeManager", "TeamA"}, http.MethodPost, "/bmc/endpoints",
		map[string]any{"address": "idrac-y", "node_id": bmcNode2}, func(c echo.Context) error { return a.PostBmcEndpoints(c) })
	expect(code, http.StatusForbidden, nil, "declare on a node of another app")
	code, _ = bmcCall(t, "9", "nm@example.com", []string{"NodeManager", "TeamA"}, http.MethodGet, "/bmc/credentials", nil,
		func(c echo.Context) error { return a.GetBmcCredentials(c) })
	expect(code, http.StatusForbidden, nil, "credentials read by a NodeManager")

	// rules: off stops a property
	code, out = manager(http.MethodPut, "/bmc/rules", map[string]any{"rules": map[string]string{"power_supply_nb": "off"}},
		func(c echo.Context) error { return a.PutBmcRules(c) })
	expect(code, http.StatusOK, out, "set the rules")
	code, out = manager(http.MethodPut, "/bmc/rules", map[string]any{"rules": map[string]string{"nodename": "owned"}},
		func(c echo.Context) error { return a.PutBmcRules(c) })
	expect(code, http.StatusBadRequest, out, "a rule on a property a BMC does not set")

	// disabled: not found
	viper.Set("bmc.enable", false)
	code, _ = manager(http.MethodGet, "/bmc/endpoints", nil, func(c echo.Context) error { return a.GetBmcEndpoints(c, server.GetBmcEndpointsParams{}) })
	expect(code, http.StatusNotFound, nil, "disabled")
	code, out = manager(http.MethodGet, "/bmc/status", nil, func(c echo.Context) error { return a.GetBmcStatus(c) })
	if code != http.StatusOK || out["enabled"] != false {
		t.Fatalf("status %d %v", code, out)
	}
}

// TestBMCDiscovery checks a Manager declares a discovery, its range checked,
// the poller gets it to run, and its result declares the BMC found but those
// of an address declared already, with the settings of the discovery, the
// count of the BMC of no node told.
func TestBMCDiscovery(t *testing.T) {
	a, pool := bmcTestAPI(t)
	manager := func(method, target string, body any, h func(c echo.Context) error) (int, map[string]any) {
		return bmcCall(t, "1", "manager@example.com", []string{"Manager"}, method, target, body, h)
	}
	poller := func(method, target string, body any, h func(c echo.Context) error) (int, map[string]any) {
		return bmcCall(t, "7", "poller@example.com", []string{"Everybody"}, method, target, body, h)
	}
	expect := func(code, want int, out map[string]any, what string) {
		t.Helper()
		if code != want {
			t.Fatalf("%s: %d %v, want %d", what, code, out, want)
		}
	}
	code, out := manager(http.MethodPost, "/bmc/credentials", map[string]any{"name": "ilo", "username": "ro", "password": "pw"},
		func(c echo.Context) error { return a.PostBmcCredentials(c) })
	expect(code, http.StatusCreated, out, "credentials")
	code, out = manager(http.MethodPost, "/bmc/pollers", map[string]any{"name": "pa1", "user_id": 7},
		func(c echo.Context) error { return a.PostBmcPollers(c) })
	expect(code, http.StatusCreated, out, "poller")
	code, out = manager(http.MethodPost, "/bmc/endpoints", map[string]any{"address": "10.0.0.2", "poller_id": 1},
		func(c echo.Context) error { return a.PostBmcEndpoints(c) })
	expect(code, http.StatusCreated, out, "a BMC declared already")

	for _, tc := range []struct {
		body map[string]any
		want int
	}{
		{map[string]any{"addresses": "10.0.0.0/16", "poller_id": 1}, http.StatusBadRequest},
		{map[string]any{"addresses": "nope", "poller_id": 1}, http.StatusBadRequest},
		{map[string]any{"addresses": "10.0.0.0/29", "every_s": 60}, http.StatusBadRequest},
		{map[string]any{"addresses": "10.0.0.0/29", "port": 0}, http.StatusBadRequest},
	} {
		code, out = manager(http.MethodPost, "/bmc/discoveries", tc.body, func(c echo.Context) error { return a.PostBmcDiscoveries(c) })
		expect(code, tc.want, out, fmt.Sprint(tc.body))
	}
	code, _ = bmcCall(t, "9", "nm@example.com", []string{"NodeManager", "TeamA"}, http.MethodPost, "/bmc/discoveries",
		map[string]any{"addresses": "10.0.0.0/29"}, func(c echo.Context) error { return a.PostBmcDiscoveries(c) })
	expect(code, http.StatusForbidden, nil, "a discovery by a NodeManager")
	code, out = manager(http.MethodPost, "/bmc/discoveries", map[string]any{"addresses": "10.0.0.0/29", "poller_id": 1, "credential_id": 1,
		"insecure": false, "every_s": 86400}, func(c echo.Context) error { return a.PostBmcDiscoveries(c) })
	expect(code, http.StatusCreated, out, "a discovery")
	if out["port"] != float64(443) || out["scheme"] != "https" || out["run_requested"] == nil {
		t.Fatalf("discovery %v", out)
	}

	// the poller gets it, at once
	code, out = poller(http.MethodGet, "/bmc/poller/tasks", nil, func(c echo.Context) error { return a.GetBmcPollerTasks(c) })
	if l, _ := out["discoveries"].([]any); code != http.StatusOK || len(l) != 1 || out["discovery_max"] != float64(bmc.DefaultDiscoveryMax) {
		t.Fatalf("tasks %d %v", code, out)
	}
	code, out = poller(http.MethodPost, "/bmc/poller/discoveries/1/result", map[string]any{"probed": 6, "found": []map[string]string{
		{"address": "10.0.0.1", "vendor": "HPE", "product": "ProLiant"},
		{"address": "https://10.0.0.1:443", "vendor": "HPE", "product": "ProLiant"},
		{"address": "https://10.0.0.2", "vendor": "Dell", "product": "iDRAC"},
		{"address": "10.0.0.3", "vendor": "Dell", "product": "iDRAC"},
	}}, func(c echo.Context) error { return a.PostBmcPollerDiscoveryResult(c, 1) })
	expect(code, http.StatusNoContent, out, "the result")
	rows, err := pool.Query("SELECT address, COALESCE(credential_id, 0), COALESCE(poller_id, 0), insecure, created_by FROM bmc_endpoints ORDER BY id")
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for rows.Next() {
		var address, by string
		var cred, pol int
		var insecure bool
		_ = rows.Scan(&address, &cred, &pol, &insecure, &by)
		got = append(got, fmt.Sprintf("%s %d %d %v %s", address, cred, pol, insecure, by))
	}
	_ = rows.Close()
	if want := []string{"10.0.0.2 0 1 true manager@example.com", "10.0.0.1 1 1 false discovery:1", "10.0.0.3 1 1 false discovery:1"}; !slices.Equal(got, want) {
		t.Fatalf("endpoints %q\nwant %q", got, want)
	}
	code, out = manager(http.MethodGet, "/bmc/discoveries", nil, func(c echo.Context) error { return a.GetBmcDiscoveries(c) })
	if d := out["data"].([]any)[0].(map[string]any); d["probed"] != float64(6) || d["found"] != float64(4) || d["declared"] != float64(2) ||
		d["run_requested"] != nil || d["last_run"] == nil {
		t.Fatalf("discovery after its run %v", d)
	}
	// run: not again before its interval, but on request
	code, out = poller(http.MethodGet, "/bmc/poller/tasks", nil, func(c echo.Context) error { return a.GetBmcPollerTasks(c) })
	if l, _ := out["discoveries"].([]any); len(l) != 0 {
		t.Fatalf("run again %v", out)
	}
	code, out = manager(http.MethodPost, "/bmc/discoveries/1/run", nil, func(c echo.Context) error { return a.PostBmcDiscoveryRun(c, 1) })
	expect(code, http.StatusOK, out, "run")
	code, out = poller(http.MethodGet, "/bmc/poller/tasks", nil, func(c echo.Context) error { return a.GetBmcPollerTasks(c) })
	if l, _ := out["discoveries"].([]any); len(l) != 1 {
		t.Fatalf("run on request %v", out)
	}
	// a failure is recorded
	code, out = poller(http.MethodPost, "/bmc/poller/discoveries/1/result", map[string]any{"probed": 0, "found": []any{}, "error": "boom"},
		func(c echo.Context) error { return a.PostBmcPollerDiscoveryResult(c, 1) })
	expect(code, http.StatusNoContent, out, "a failed run")
	code, out = manager(http.MethodGet, "/bmc/discoveries", nil, func(c echo.Context) error { return a.GetBmcDiscoveries(c) })
	if d := out["data"].([]any)[0].(map[string]any); d["last_error"] != "boom" {
		t.Fatalf("failed run %v", d)
	}

	// the BMC of no node, once read
	if _, err := pool.Exec("UPDATE bmc_endpoints SET state = 'unmatched'"); err != nil {
		t.Fatal(err)
	}
	code, out = manager(http.MethodGet, "/bmc/status", nil, func(c echo.Context) error { return a.GetBmcStatus(c) })
	if code != http.StatusOK || out["unattached"] != float64(3) {
		t.Fatalf("status %d %v", code, out)
	}
	code, out = bmcCall(t, "9", "nm@example.com", []string{"NodeManager", "TeamA"}, http.MethodGet, "/bmc/status", nil,
		func(c echo.Context) error { return a.GetBmcStatus(c) })
	if out["unattached"] != float64(0) {
		t.Fatalf("status of a NodeManager %v", out)
	}
	code, _ = manager(http.MethodDelete, "/bmc/discoveries/1", nil, func(c echo.Context) error { return a.DeleteBmcDiscovery(c, 1) })
	expect(code, http.StatusNoContent, nil, "delete")

	// the node of a BMC of a server without agent: a new node, though one of
	// that name exists, the existing one left as it is
	code, out = manager(http.MethodPost, "/bmc/endpoints/2/node", map[string]any{"nodename": "n1", "app": "B"},
		func(c echo.Context) error { return a.PostBmcEndpointNode(c, 2) })
	expect(code, http.StatusCreated, out, "create the node")
	newID, _ := out["node_id"].(string)
	if newID == "" || newID == bmcNode1 || out["refresh_requested"] == nil || out["state"] != "new" {
		t.Fatalf("attached to the node created: %v", out)
	}
	var app, serial string
	_ = pool.QueryRow("SELECT app, serial FROM nodes WHERE node_id = ?", bmcNode1).Scan(&app, &serial)
	if app != "A" || serial != "S1" {
		t.Fatalf("the node of the same name changed: %s %s", app, serial)
	}
	var n int
	_ = pool.QueryRow("SELECT COUNT(*) FROM nodes WHERE nodename = 'n1'").Scan(&n)
	if n != 2 {
		t.Fatalf("%d nodes n1", n)
	}
	code, out = manager(http.MethodPost, "/bmc/endpoints/2/node", map[string]any{"nodename": "n9", "app": "B"},
		func(c echo.Context) error { return a.PostBmcEndpointNode(c, 2) })
	expect(code, http.StatusConflict, out, "a BMC attached already")
	// a NodeManager, for the BMC they declared, in the apps they are responsible for
	nm := func(method, target string, body any, h func(c echo.Context) error) (int, map[string]any) {
		return bmcCall(t, "9", "nm@example.com", []string{"NodeManager", "TeamA"}, method, target, body, h)
	}
	code, out = nm(http.MethodPost, "/bmc/endpoints", map[string]any{"address": "idrac-nm"}, func(c echo.Context) error { return a.PostBmcEndpoints(c) })
	expect(code, http.StatusCreated, out, "declare")
	nmID := int(out["id"].(float64))
	if _, err := pool.Exec("UPDATE bmc_endpoints SET state = 'unmatched' WHERE id = ?", nmID); err != nil {
		t.Fatal(err)
	}
	code, out = nm(http.MethodPost, "/bmc/endpoints/nm/node", map[string]any{"nodename": "srv1", "app": "B"},
		func(c echo.Context) error { return a.PostBmcEndpointNode(c, nmID) })
	expect(code, http.StatusForbidden, out, "a node of another app")
	code, out = nm(http.MethodPost, "/bmc/endpoints/3/node", map[string]any{"nodename": "srv1", "app": "A"},
		func(c echo.Context) error { return a.PostBmcEndpointNode(c, 3) })
	expect(code, http.StatusNotFound, out, "a BMC another declared")
	code, out = nm(http.MethodPost, "/bmc/endpoints/nm/node", map[string]any{"nodename": "srv 1", "app": "A"},
		func(c echo.Context) error { return a.PostBmcEndpointNode(c, nmID) })
	expect(code, http.StatusBadRequest, out, "a bad name")
	code, out = nm(http.MethodPost, "/bmc/endpoints/nm/node", map[string]any{"nodename": "srv1", "app": "A"},
		func(c echo.Context) error { return a.PostBmcEndpointNode(c, nmID) })
	expect(code, http.StatusCreated, out, "a NodeManager creates the node")
}
