package compobj

import (
	"archive/tar"
	"bytes"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"testing"
)

func TestWriteArchive(t *testing.T) {
	bin := filepath.Join(t.TempDir(), BinaryName("linux-amd64"))
	if err := os.WriteFile(bin, []byte("ELF"), 0o755); err != nil {
		t.Fatal(err)
	}
	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)
	m, err := WriteArchive(tw, "compliance", bin, "linux-amd64", "abc", nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	entries := map[string]*tar.Header{}
	var manifest []byte
	r := tar.NewReader(&buf)
	for {
		h, err := r.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			t.Fatal(err)
		}
		entries[h.Name] = h
		if h.Name == "compliance/com.opensvc/manifest.json" {
			manifest, _ = io.ReadAll(r)
		}
	}
	if h := entries["compliance/com.opensvc/compobj"]; h == nil || h.Mode != 0o755 || h.Uid != 0 || h.Size != 3 {
		t.Errorf("compobj entry: %+v", h)
	}
	if h := entries["compliance/com.opensvc/sysctl"]; h == nil || h.Typeflag != tar.TypeSymlink || h.Linkname != "compobj" {
		t.Errorf("sysctl entry: %+v", h)
	}
	var got Manifest
	if err := json.Unmarshal(manifest, &got); err != nil {
		t.Fatal(err)
	}
	if got.Commit != "abc" || got.Platform != "linux-amd64" || got.API != APILevel || got.SHA256 != m.SHA256 || len(got.Classes) == 0 {
		t.Errorf("manifest %+v", got)
	}
	if ValidPlatform("solaris-amd64") || !ValidPlatform("linux-arm64") {
		t.Error("ValidPlatform")
	}
}
