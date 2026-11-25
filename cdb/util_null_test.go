package cdb

import "testing"

type fakeRows struct {
	rows [][]any
	i    int
}

func (r *fakeRows) Next() bool { r.i++; return r.i <= len(r.rows) }
func (r *fakeRows) Err() error { return nil }
func (r *fakeRows) Scan(dest ...any) error {
	for k, v := range r.rows[r.i-1] {
		*(dest[k].(*any)) = v
	}
	return nil
}

// A NULL integer stays nil, an integer one parses: the client tells a datum
// never reported from a 0.
func TestScanRowsToMapsNullInt(t *testing.T) {
	rows := &fakeRows{rows: [][]any{{nil, []byte("0"), []byte("8")}}}
	got, err := scanRowsToMaps(rows, []string{"cpu_cores", "cpu_dies", "mem_slots"},
		map[string]string{"cpu_cores": "int64", "cpu_dies": "int64", "mem_slots": "int64"})
	if err != nil {
		t.Fatal(err)
	}
	if v, ok := got[0]["cpu_cores"]; !ok || v != nil {
		t.Errorf("cpu_cores = %#v, want nil", v)
	}
	if v := got[0]["cpu_dies"]; v != int64(0) {
		t.Errorf("cpu_dies = %#v, want 0", v)
	}
	if v := got[0]["mem_slots"]; v != int64(8) {
		t.Errorf("mem_slots = %#v, want 8", v)
	}
}
