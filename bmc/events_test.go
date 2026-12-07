package bmc

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func mockupEvents(t *testing.T, mockup string, since map[string]time.Time, from time.Time) []Event {
	t.Helper()
	srv := mockupServer(t, mockup, "root", "calvin")
	c, err := NewRedfishClient(srv.URL, "root", "calvin", TLSOptions{Insecure: true}, 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	events, err := CollectEvents(context.Background(), c, since, from)
	if err != nil {
		t.Fatal(err)
	}
	return events
}

func eventLines(l []Event) []string {
	s := make([]string, len(l))
	for i, e := range l {
		s[i] = e.Log + " " + e.EntryID + " " + e.Created.Format(time.RFC3339) + " " + e.Severity + " " + e.Sensor
		if e.Repaired {
			s[i] += " repaired"
		}
	}
	return s
}

func TestCollectEvents(t *testing.T) {
	from := time.Date(2026, 11, 1, 0, 0, 0, 0, time.UTC)
	// the iLO lists the links of its IML entries, the oldest first; its
	// IEL is not read
	got := eventLines(mockupEvents(t, "ilo5", nil, from))
	want := []string{
		"iml 6 2026-11-21T14:02:36Z Warning Network",
		"iml 5 2026-11-12T02:34:51Z OK POST Message",
		"iml 4 2026-11-12T02:30:09Z Critical System Error",
		"iml 3 2026-11-04T09:05:44Z OK Power",
		"iml 2 2026-11-03T22:41:17Z Warning Main Memory repaired",
	}
	if strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Errorf("ilo5:\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
	// the cursor of the log: the entries since, that of the cursor again
	got = eventLines(mockupEvents(t, "ilo5", map[string]time.Time{LogIML: time.Date(2026, 11, 12, 2, 34, 51, 0, time.UTC)}, from))
	if len(got) != 2 || !strings.HasPrefix(got[1], "iml 5 ") {
		t.Errorf("ilo5 since: %v", got)
	}
	// the iDRAC lists its SEL expanded, the newest first, its dates with
	// their offset; its Lifecycle log is not read
	got = eventLines(mockupEvents(t, "idrac9-mx", nil, from))
	want = []string{
		"sel 4 2026-11-22T16:41:09Z Critical Drive Slot",
		"sel 3 2026-11-14T05:58:33Z Warning Power Supply",
		"sel 2 2026-11-14T05:58:31Z Critical Power Supply",
	}
	if strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Errorf("idrac9-mx:\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
}

// A log listing the newest first, in pages: read until a page older than
// the cursor; a BMC refusing the expansion read without it.
func TestCollectEventsPages(t *testing.T) {
	entries := func(ids ...int) []map[string]any {
		l := []map[string]any{}
		for _, id := range ids {
			l = append(l, map[string]any{"Id": string(rune('0' + id)),
				"Created": time.Date(2026, 11, id, 0, 0, 0, 0, time.UTC).Format(time.RFC3339), "Severity": "Warning"})
		}
		return l
	}
	var paths []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		paths = append(paths, r.URL.RequestURI())
		var body any
		switch r.URL.Path {
		case "/redfish/v1/":
			body = map[string]any{"Managers": map[string]string{"@odata.id": "/redfish/v1/Managers"}}
		case "/redfish/v1/Managers":
			body = map[string]any{"Members": []map[string]string{{"@odata.id": "/redfish/v1/Managers/1"}}}
		case "/redfish/v1/Managers/1":
			body = map[string]any{"LogServices": map[string]string{"@odata.id": "/redfish/v1/Managers/1/LogServices"}}
		case "/redfish/v1/Managers/1/LogServices":
			body = map[string]any{"Members": []map[string]string{{"@odata.id": "/redfish/v1/Managers/1/LogServices/SEL"}}}
		case "/redfish/v1/Managers/1/LogServices/SEL":
			body = map[string]any{"Id": "SEL", "Entries": map[string]string{"@odata.id": "/redfish/v1/Managers/1/LogServices/SEL/Entries"}}
		case "/redfish/v1/Managers/1/LogServices/SEL/Entries":
			if r.URL.Query().Has("$expand") {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			switch r.URL.Query().Get("page") {
			case "":
				body = map[string]any{"Members": entries(9, 8), "Members@odata.nextLink": "/redfish/v1/Managers/1/LogServices/SEL/Entries?page=2"}
			case "2":
				body = map[string]any{"Members": entries(7, 4), "Members@odata.nextLink": "/redfish/v1/Managers/1/LogServices/SEL/Entries?page=3"}
			case "3":
				body = map[string]any{"Members": entries(3, 2), "Members@odata.nextLink": "/redfish/v1/Managers/1/LogServices/SEL/Entries?page=4"}
			default:
				t.Errorf("page %s read", r.URL.Query().Get("page"))
				body = map[string]any{"Members": entries(1)}
			}
		default:
			http.NotFound(w, r)
			return
		}
		_ = json.NewEncoder(w).Encode(body)
	}))
	defer srv.Close()
	c, err := NewRedfishClient(srv.URL, "", "", TLSOptions{}, 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	events, err := CollectEvents(context.Background(), c, map[string]time.Time{LogSEL: time.Date(2026, 11, 5, 0, 0, 0, 0, time.UTC)}, time.Time{})
	if err != nil {
		t.Fatal(err)
	}
	var ids []string
	for _, e := range events {
		ids = append(ids, e.EntryID)
	}
	if strings.Join(ids, ",") != "9,8,7" {
		t.Errorf("events %v, requests %v", ids, paths)
	}
}
