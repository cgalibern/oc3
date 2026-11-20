package bmc

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"
)

// mockupServer serves a mockup tree of testdata/mockups as a BMC does, behind
// basic auth: the resource /redfish/v1/X is the file redfish/v1/X/index.json,
// with or without the trailing slash of the iLO ids.
func mockupServer(t *testing.T, mockup, user, password string) *httptest.Server {
	t.Helper()
	root := filepath.Join("testdata", "mockups", mockup)
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if u, p, ok := r.BasicAuth(); !ok || u != user || p != password {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		b, err := os.ReadFile(filepath.Join(root, filepath.Clean(strings.Trim(r.URL.Path, "/")), "index.json"))
		if err != nil {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(b)
	}))
	t.Cleanup(srv.Close)
	return srv
}

func collectMockup(t *testing.T, mockup string) *Inventory {
	t.Helper()
	srv := mockupServer(t, mockup, "root", "calvin")
	c, err := NewRedfishClient(srv.URL, "root", "calvin", TLSOptions{Insecure: true}, 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	inv, err := Collect(context.Background(), c)
	if err != nil {
		t.Fatal(err)
	}
	return inv
}

// TestCollect checks the inventory read from an iLO 5 (Power resource, ids
// with a trailing slash), an iDRAC 9 (service tag in the SKU, PowerSubsystem,
// chassis location completed by the server topology attributes) and an MX
// sled (enclosure and slot).
func TestCollect(t *testing.T) {
	for _, tc := range []struct {
		mockup  string
		serials []string
		host    string
		fields  map[string]string
	}{
		{"ilo5", []string{"CZJ8170ABC"}, "pa1-billing-db01.example.com", map[string]string{
			FieldSerial: "CZJ8170ABC", FieldModel: "ProLiant DL380 Gen10", FieldManufacturer: "HPE",
			FieldBiosVersion: "U30 v2.68 (07/07/2022)", FieldAssetName: "PA1-ASSET-0042",
			FieldPowerSupplyNb: "2", FieldSPVersion: "iLO 5 v2.72",
		}},
		{"idrac9", []string{"7XK2PL3", "CNIVC0087F0123"}, "ly2-kafka01", map[string]string{
			FieldSerial: "7XK2PL3", FieldModel: "PowerEdge R740", FieldManufacturer: "Dell Inc.",
			FieldBiosVersion: "2.19.1", FieldPowerSupplyNb: "2", FieldSPVersion: "7.00.00.172",
			FieldLocCountry: "France", FieldLocCity: "Lyon", FieldLocAddr: "52 rue de la Villette",
			FieldLocZip: "69003", FieldLocBuilding: "LY2", FieldLocRoom: "Salle 2", FieldLocRack: "B12",
		}},
		{"idrac9-mx", []string{"9MXQ2N3", "CNFCP0091A0042"}, "pa1-esx07.example.com", map[string]string{
			FieldSerial: "9MXQ2N3", FieldModel: "PowerEdge MX740c", FieldManufacturer: "Dell Inc.",
			FieldBiosVersion: "2.20.0", FieldSPVersion: "6.10.80.00",
			FieldEnclosure: "MX7000-PA1-02", FieldEnclosureSlot: "Slot 3",
		}},
	} {
		inv := collectMockup(t, tc.mockup)
		if !reflect.DeepEqual(inv.Serials, tc.serials) || inv.HostName != tc.host {
			t.Errorf("%s: serials %v host %q", tc.mockup, inv.Serials, inv.HostName)
		}
		if !reflect.DeepEqual(inv.Fields, tc.fields) {
			t.Errorf("%s:\n got %v\nwant %v", tc.mockup, inv.Fields, tc.fields)
		}
	}
}

// TestCollectUnauthorized checks wrong credentials give an error naming them.
func TestCollectUnauthorized(t *testing.T) {
	srv := mockupServer(t, "ilo5", "root", "calvin")
	c, _ := NewRedfishClient(srv.URL, "root", "wrong", TLSOptions{Insecure: true}, 5*time.Second)
	if _, err := Collect(context.Background(), c); err == nil || !strings.Contains(err.Error(), "credentials") {
		t.Fatalf("got %v", err)
	}
	// and a self-signed certificate is refused without insecure
	c, _ = NewRedfishClient(srv.URL, "root", "calvin", TLSOptions{}, 5*time.Second)
	if _, err := Collect(context.Background(), c); err == nil {
		t.Fatal("a self-signed certificate was accepted")
	}
}

// TestPlan checks an owned property is set when it differs, a filled one only
// when the node has none, and an off one never.
func TestPlan(t *testing.T) {
	inv := &Inventory{Fields: map[string]string{
		FieldPowerSupplyNb: "2", FieldAssetName: "A42", FieldSerial: "S1", FieldModel: "M1",
		FieldLocRack: "B12", FieldLocRoom: "Salle 2",
	}}
	node := map[string]any{
		"power_supply_nb": float64(1), "assetname": "A42", "serial": "S0", "model": "", "loc_rack": nil, "loc_room": "R1",
	}
	rules, err := Rules(map[string]Rule{FieldLocRack: RuleOff})
	if err != nil {
		t.Fatal(err)
	}
	got := Plan(node, inv, rules)
	want := []Change{
		{Field: FieldModel, From: "", To: "M1"},
		{Field: FieldPowerSupplyNb, From: "1", To: "2"},
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %+v\nwant %+v", got, want)
	}
	if _, err := Rules(map[string]Rule{"nodename": RuleOwned}); err == nil {
		t.Error("a rule on a property the BMC does not give was accepted")
	}
	if _, err := Rules(map[string]Rule{FieldSerial: "always"}); err == nil {
		t.Error("an unknown rule was accepted")
	}
}

// fakeCollector serves the nodes as the API of the collector does, and
// records the updates.
type fakeCollector struct {
	mu      sync.Mutex
	nodes   []map[string]any
	updates map[string]map[string]any
}

func (f *fakeCollector) handler(t *testing.T) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if u, p, ok := r.BasicAuth(); !ok || u != "bmc@example.com" || p != "secret" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		f.mu.Lock()
		defer f.mu.Unlock()
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/api/nodes":
			prop, value, _ := strings.Cut(r.URL.Query().Get("filter"), ":eq:")
			var l []map[string]any
			for _, n := range f.nodes {
				if strings.EqualFold(n[prop].(string), value) {
					l = append(l, n)
				}
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"data": l})
		case r.Method == http.MethodPost && strings.HasPrefix(r.URL.Path, "/api/nodes/"):
			var body map[string]any
			if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
				t.Error(err)
			}
			if f.updates == nil {
				f.updates = map[string]map[string]any{}
			}
			f.updates[strings.TrimPrefix(r.URL.Path, "/api/nodes/")] = body
			_ = json.NewEncoder(w).Encode(map[string]any{"data": []any{}})
		default:
			http.NotFound(w, r)
		}
	})
}

// TestSync checks the nodes are found by serial, by service tag, by host name
// and by configuration, a BMC without node or with wrong credentials fails
// alone, and a dry run changes nothing.
func TestSync(t *testing.T) {
	dir := t.TempDir()
	write := func(name, s string) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte(s+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	ilo := mockupServer(t, "ilo5", "root", "calvin")
	idrac := mockupServer(t, "idrac9", "root", "calvin")
	mx := mockupServer(t, "idrac9-mx", "root", "calvin")
	other := mockupServer(t, "ilo5", "admin", "other")
	fc := &fakeCollector{nodes: []map[string]any{
		// by serial; its agent wrote the model and the serial
		{"node_id": "n-hpe", "nodename": "pa1-billing-db01", "serial": "CZJ8170ABC", "model": "ProLiant DL380 Gen10",
			"manufacturer": "HPE", "power_supply_nb": float64(0), "assetname": ""},
		// by service tag
		{"node_id": "n-dell", "nodename": "ly2-kafka01", "serial": "7XK2PL3", "loc_room": "Salle 9"},
		// by the short host name, no serial known
		{"node_id": "n-mx", "nodename": "pa1-esx07", "serial": ""},
		// by configuration
		{"node_id": "n-cfg", "nodename": "named", "serial": "X"},
	}}
	col := httptest.NewServer(fc.handler(t))
	t.Cleanup(col.Close)
	insecure := true
	cfg := &Config{
		Collector:   CollectorConfig{URL: col.URL, User: "bmc@example.com", PasswordFile: write("collector", "secret"), Timeout: 5 * time.Second},
		Defaults:    BMCConfig{User: "root", PasswordFile: write("bmc", "calvin"), Insecure: &insecure},
		Concurrency: 2,
		BMCs: []BMCConfig{
			{Address: ilo.URL}, {Address: idrac.URL}, {Address: mx.URL},
			{Address: other.URL, Nodename: "named", User: "admin", PasswordFile: write("other", "other")},
			{Address: other.URL}, // wrong credentials
		},
	}
	s, err := NewSyncer(cfg)
	if err != nil {
		t.Fatal(err)
	}

	results := s.Sync(context.Background(), true)
	if len(fc.updates) != 0 {
		t.Fatalf("dry run updated %v", fc.updates)
	}
	by := func(r Result) string { return r.Nodename + " by " + r.By }
	for i, want := range []string{"pa1-billing-db01 by serial CZJ8170ABC", "ly2-kafka01 by serial 7XK2PL3",
		"pa1-esx07 by host name", "named by configuration"} {
		if r := results[i]; r.Err != nil || by(r) != want {
			t.Errorf("bmc %d: %s, %v, want %s", i, by(r), r.Err, want)
		}
	}
	if r := results[4]; r.Err == nil || !strings.Contains(r.Err.Error(), "credentials") {
		t.Errorf("wrong credentials: %v", r.Err)
	}

	results = s.Sync(context.Background(), false)
	if !results[0].Applied || results[4].Applied {
		t.Errorf("applied %v %v", results[0].Applied, results[4].Applied)
	}
	if got := fc.updates["n-hpe"]; !reflect.DeepEqual(got, map[string]any{
		"assetname": "PA1-ASSET-0042", "bios_version": "U30 v2.68 (07/07/2022)", "power_supply_nb": float64(2), "sp_version": "iLO 5 v2.72",
	}) {
		t.Errorf("hpe update %v", got)
	}
	// the room an operator set is kept, the rest of the location filled
	if got := fc.updates["n-dell"]; got["loc_room"] != nil || got["loc_rack"] != "B12" || got["loc_city"] != "Lyon" {
		t.Errorf("dell update %v", got)
	}
	if got := fc.updates["n-mx"]; got["serial"] != "9MXQ2N3" || got["enclosure"] != "MX7000-PA1-02" || got["enclosureslot"] != "Slot 3" {
		t.Errorf("mx update %v", got)
	}
}

// TestPoll checks a poller tells the collector it runs, reads the BMC of its
// tasks and sends their inventories, or why they failed: credentials
// refused, BMC unreachable.
func TestPoll(t *testing.T) {
	idrac := mockupServer(t, "idrac9", "root", "calvin")
	rack := mockupServer(t, "rackmount1", "root", "calvin")
	var (
		mu        sync.Mutex
		heartbeat string
		results   = map[string]map[string]any{}
	)
	col := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if u, p, ok := r.BasicAuth(); !ok || u != "poller@example.com" || p != "secret" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		mu.Lock()
		defer mu.Unlock()
		switch {
		case r.URL.Path == "/api/bmc/poller/heartbeat":
			var body map[string]string
			_ = json.NewDecoder(r.Body).Decode(&body)
			heartbeat = body["version"]
			_ = json.NewEncoder(w).Encode(map[string]any{"id": 1})
		case r.URL.Path == "/api/bmc/poller/tasks":
			_ = json.NewEncoder(w).Encode(map[string]any{"data": []map[string]any{
				{"endpoint_id": 1, "address": idrac.URL, "insecure": true, "username": "root", "password": "calvin", "inventory": true, "health": true},
				{"endpoint_id": 4, "address": rack.URL, "insecure": true, "username": "root", "password": "calvin", "health": true},
				{"endpoint_id": 2, "address": idrac.URL, "insecure": true, "username": "root", "password": "wrong"},
				{"endpoint_id": 3, "address": "https://127.0.0.1:1", "insecure": true},
			}})
		case strings.HasPrefix(r.URL.Path, "/api/bmc/poller/tasks/"):
			var body map[string]any
			_ = json.NewDecoder(r.Body).Decode(&body)
			results[strings.Split(r.URL.Path, "/")[5]] = body
			w.WriteHeader(http.StatusNoContent)
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(col.Close)
	dir := t.TempDir()
	pw := filepath.Join(dir, "pw")
	if err := os.WriteFile(pw, []byte("secret\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	p, err := NewPoller(&PollerConfig{
		Collector:   CollectorConfig{URL: col.URL, User: "poller@example.com", PasswordFile: pw, Timeout: 5 * time.Second},
		Concurrency: 2, Timeout: 5 * time.Second,
	}, "oc3-bmc test")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := p.Poll(context.Background()); err != nil {
		t.Fatal(err)
	}
	if heartbeat != "oc3-bmc test" {
		t.Errorf("heartbeat %q", heartbeat)
	}
	inv, _ := results["1"]["inventory"].(map[string]any)
	if fields, _ := inv["fields"].(map[string]any); fields["serial"] != "7XK2PL3" || fields["loc_rack"] != "B12" {
		t.Errorf("result 1 %v", results["1"])
	}
	if h, _ := results["1"]["health"].(map[string]any); h["rollup"] != "OK" {
		t.Errorf("health 1 %v", results["1"]["health"])
	}
	if _, ok := results["4"]["inventory"]; ok {
		t.Errorf("result 4: an inventory not asked for")
	}
	if h, _ := results["4"]["health"].(map[string]any); h["rollup"] != "Critical" {
		t.Errorf("health 4 %v", results["4"])
	}
	kind := func(id string) any {
		e, _ := results[id]["error"].(map[string]any)
		return e["kind"]
	}
	if kind("2") != "auth_failed" || kind("3") != "unreachable" {
		t.Errorf("errors %v %v", results["2"], results["3"])
	}
}

// TestCollectHealth checks the health read from a server with a degraded
// memory (read through its summary), power supply, RAID drive (read through
// the storage rollup) and SATA drive, the absent components left out, and
// from an iDRAC in good health.
func TestCollectHealth(t *testing.T) {
	health := func(mockup string) *Health {
		srv := mockupServer(t, mockup, "root", "calvin")
		c, err := NewRedfishClient(srv.URL, "root", "calvin", TLSOptions{Insecure: true}, 5*time.Second)
		if err != nil {
			t.Fatal(err)
		}
		h, err := CollectHealth(context.Background(), c)
		if err != nil {
			t.Fatal(err)
		}
		return h
	}
	h := health("rackmount1")
	if h.Rollup != HealthCritical {
		t.Errorf("rollup %s", h.Rollup)
	}
	var degradedOnes []string
	kinds := map[string]int{}
	for _, cp := range h.Components {
		kinds[cp.Kind]++
		if cp.Health != HealthOK {
			degradedOnes = append(degradedOnes, cp.Health+" "+cp.Kind+" "+cp.Name)
		}
	}
	want := []string{
		"Critical memory DIMM Slot 2",
		"Critical drive Drive 1I:1:2",
		"Warning power_supply Power Supply Bay",
		"Warning drive SATA Bay 2",
	}
	if !reflect.DeepEqual(degradedOnes, want) {
		t.Errorf("degraded %q\nwant %q", degradedOnes, want)
	}
	// the processors summary is OK: not read; DIMM4 absent; 2 fans, 2 temperatures
	if kinds[KindProcessor] != 0 || kinds[KindMemory] != 3 || kinds[KindFan] != 2 || kinds[KindTemperature] != 2 {
		t.Errorf("kinds %v", kinds)
	}
	// the iLO 5 links a Thermal resource it does not serve: left out
	if h := health("ilo5"); h.Rollup != HealthOK || len(h.Components) == 0 {
		t.Errorf("ilo5 %+v", h)
	}
	h = health("idrac9")
	if h.Rollup != HealthOK {
		t.Errorf("idrac9 %+v", h)
	}
	// unnamed components are named after their path
	var names []string
	for _, cp := range h.Components {
		names = append(names, cp.Name)
	}
	if want := []string{"System.Embedded.1", "PSU.Slot.1", "PSU.Slot.2", "System.Embedded.1"}; !reflect.DeepEqual(names, want) {
		t.Errorf("names %q, want %q", names, want)
	}
}
