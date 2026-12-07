package serverhandlers

import (
	"encoding/json"
	"fmt"
	"net/http"
	"testing"
	"time"

	"github.com/labstack/echo/v4"
	"github.com/spf13/viper"

	"github.com/opensvc/oc3/server"
)

func TestBMCEvents(t *testing.T) {
	a, pool := bmcTestAPI(t)
	// the health apart, in TestBMCFlow
	viper.Set("bmc.health_interval", "0")
	t.Cleanup(func() { viper.Set("bmc.health_interval", nil) })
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
	code, out := manager(http.MethodPost, "/bmc/pollers", map[string]any{"name": "pa1", "site": "PA1", "user_id": 7},
		func(c echo.Context) error { return a.PostBmcPollers(c) })
	expect(code, http.StatusCreated, out, "create the poller")
	code, out = manager(http.MethodPost, "/bmc/endpoints", map[string]any{"address": "ilo-n1", "node_id": bmcNode1, "poller_id": 1},
		func(c echo.Context) error { return a.PostBmcEndpoints(c) })
	expect(code, http.StatusCreated, out, "declare the BMC")
	tasks := func() []any {
		t.Helper()
		code, out := poller(http.MethodGet, "/bmc/poller/tasks", nil, func(c echo.Context) error { return a.GetBmcPollerTasks(c) })
		expect(code, http.StatusOK, out, "tasks")
		if out["events_interval_s"] != float64(900) {
			t.Fatalf("events interval %v", out["events_interval_s"])
		}
		l, _ := out["data"].([]any)
		return l
	}
	result := func(body any) {
		t.Helper()
		code, out := poller(http.MethodPost, "/bmc/poller/tasks/1/result", body,
			func(c echo.Context) error { return a.PostBmcPollerTaskResult(c, 1) })
		expect(code, http.StatusNoContent, out, "result")
	}

	// a first read: the entries of the last 30 days, no cursor
	l := tasks()
	if len(l) != 1 || l[0].(map[string]any)["events"] != true {
		t.Fatalf("tasks %v", l)
	}
	from, _ := time.Parse(time.RFC3339, l[0].(map[string]any)["events_from"].(string))
	if d := time.Since(from); d < 29*24*time.Hour || d > 31*24*time.Hour {
		t.Fatalf("events from %v", from)
	}
	if since, _ := l[0].(map[string]any)["events_since"].(map[string]any); len(since) != 0 {
		t.Fatalf("events since %v", since)
	}
	entry := func(id, created, severity string, repaired bool) map[string]any {
		return map[string]any{"log": "iml", "entry_id": id, "created": created, "severity": severity,
			"message_id": "iLOEvents.2.1.X", "message": "event " + id + " é", "sensor": "Main Memory", "repaired": repaired}
	}
	result(map[string]any{"inventory": map[string]any{"serials": []string{"S1"}, "host_name": "", "fields": map[string]string{}},
		"events": []any{
			entry("1", "2026-11-03T22:41:17Z", "Warning", false),
			entry("2", "2026-11-12T02:30:09+01:00", "Critical", false),
			entry("3", "2026-11-12T03:00:00Z", "Bogus", false),
			map[string]any{"log": "iel", "entry_id": "9", "created": "2026-11-12T03:00:00Z", "severity": "OK"},
		}})
	count := func() (n int) {
		t.Helper()
		_ = pool.QueryRow("SELECT COUNT(*) FROM bmc_events").Scan(&n)
		return
	}
	if n := count(); n != 3 {
		t.Fatalf("%d events kept: the IEL one dropped", n)
	}
	// read again: the entries kept once, a repair recorded
	result(map[string]any{"events": []any{entry("1", "2026-11-03T22:41:17Z", "Warning", true), entry("3", "2026-11-12T03:00:00Z", "OK", false)}})
	if n := count(); n != 3 {
		t.Fatalf("%d events after a read again", n)
	}
	var repaired bool
	_ = pool.QueryRow("SELECT repaired FROM bmc_events WHERE entry_id = '1'").Scan(&repaired)
	if !repaired {
		t.Errorf("the repair is not recorded")
	}
	// the next read is not due before the interval, then asks since the
	// newest entry kept of each log
	if l := tasks(); len(l) != 0 {
		t.Fatalf("tasks after a read %v", l)
	}
	if _, err := pool.Exec("UPDATE bmc_endpoints SET last_events = NOW() - INTERVAL 20 MINUTE"); err != nil {
		t.Fatal(err)
	}
	l = tasks()
	if len(l) != 1 || l[0].(map[string]any)["events"] != true || l[0].(map[string]any)["inventory"] != false || l[0].(map[string]any)["health"] != false {
		t.Fatalf("events task %v", l)
	}
	since, _ := l[0].(map[string]any)["events_since"].(map[string]any)
	if at, _ := time.Parse(time.RFC3339, fmt.Sprint(since["iml"])); len(since) != 1 || !at.Equal(time.Date(2026, 11, 12, 3, 0, 0, 0, time.UTC)) {
		t.Fatalf("events since %v", since)
	}
	// a read failed: tried again at the next interval only
	result(map[string]any{"events_error": "GET /redfish/v1/Systems/1/LogServices: 500"})
	if l := tasks(); len(l) != 0 {
		t.Fatalf("tasks after a read failed %v", l)
	}

	// listed, the newest first, to the Manager and to the team responsible
	// for the node only
	list := func(userID, email string, groups []string, params server.GetBmcEventsParams) (int, []any) {
		code, out := bmcCall(t, userID, email, groups, http.MethodGet, "/bmc/events", nil,
			func(c echo.Context) error { return a.GetBmcEvents(c, params) })
		l, _ := out["data"].([]any)
		return code, l
	}
	props := "entry_id,created,severity,nodename,address,log,message,repaired"
	code, rows := list("1", "manager@example.com", []string{"Manager"}, server.GetBmcEventsParams{Props: &props})
	if b, _ := json.Marshal(rows); code != http.StatusOK || len(rows) != 3 || rows[0].(map[string]any)["entry_id"] != "3" ||
		rows[1].(map[string]any)["severity"] != "Critical" || rows[2].(map[string]any)["repaired"] != true ||
		rows[0].(map[string]any)["severity"] != "OK" || rows[0].(map[string]any)["nodename"] != "n1" {
		t.Fatalf("list %d %s", code, b)
	}
	filter := server.InQueryFilter{"severity:Critical"}
	if code, rows = list("1", "manager@example.com", []string{"Manager"}, server.GetBmcEventsParams{Props: &props, Filter: &filter}); code != http.StatusOK || len(rows) != 1 {
		t.Fatalf("filtered list %d %v", code, rows)
	}
	if code, rows = list("9", "nm@example.com", []string{"NodeManager", "TeamA"}, server.GetBmcEventsParams{}); code != http.StatusOK || len(rows) != 3 {
		t.Fatalf("list of the responsible team %d %v", code, rows)
	}
	if code, rows = list("8", "other-nm@example.com", []string{"NodeManager"}, server.GetBmcEventsParams{}); code != http.StatusOK || len(rows) != 0 {
		t.Fatalf("list of another team %d %v", code, rows)
	}

	// deleted with the BMC
	code, _ = manager(http.MethodDelete, "/bmc/endpoints/1", nil, func(c echo.Context) error { return a.DeleteBmcEndpoint(c, 1) })
	expect(code, http.StatusNoContent, nil, "delete the BMC")
	if n := count(); n != 0 {
		t.Fatalf("%d events left", n)
	}
}
