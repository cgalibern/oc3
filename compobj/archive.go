package compobj

import (
	"archive/tar"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path"
	"sort"
	"time"
)

// Platforms are the platforms compobj is built for, <goos>-<goarch>, as the
// agents ask for the archive of theirs.
var Platforms = []string{"linux-amd64", "linux-arm64"}

// ArchiveDir is the directory of the archive of the modules holding the
// engine, its classes and one symlink a class, where the agent runs them.
const ArchiveDir = "com.opensvc"

// ValidPlatform tells a platform compobj is built for.
func ValidPlatform(s string) bool {
	for _, p := range Platforms {
		if p == s {
			return true
		}
	}
	return false
}

// BinaryName is the name of the binary of a platform, in the directory the
// collector keeps them in.
func BinaryName(platform string) string { return "compobj." + platform }

// Manifest says what an archive brings, in com.opensvc/manifest.json.
type Manifest struct {
	Commit   string `json:"commit"`
	Platform string `json:"platform"`
	API      int    `json:"api"`
	SHA256   string `json:"sha256"`
	// Classes are the names the archive has a symlink of: the classes and
	// their aliases, builtin or of the collector.
	Classes []string `json:"classes"`
	// Custom are the classes of the collector brought, in classes/.
	Custom []string `json:"custom,omitempty"`
	// Skipped are the classes of the collector left out, and why.
	Skipped map[string]string `json:"skipped,omitempty"`
}

// WriteArchive adds to tw, under root (as "compliance/"), the engine binary
// of the platform, the classes of the collector (custom, by name) it
// accepts in classes/, one symlink to the binary a class and alias, and the
// manifest.
func WriteArchive(tw *tar.Writer, root, binary, platform, commit string, custom map[string][]byte) (*Manifest, error) {
	f, err := os.Open(binary)
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	st, err := f.Stat()
	if err != nil {
		return nil, err
	}
	e := &Engine{Host: NewMockHost(), Classes: Builtin}
	names, err := e.List()
	if err != nil {
		return nil, err
	}
	m := &Manifest{Commit: commit, Platform: platform, API: APILevel}
	for _, n := range names {
		i, err := e.Info(n)
		if err != nil {
			return nil, fmt.Errorf("class %s: %w", n, err)
		}
		m.Classes = append(m.Classes, i.Class)
		m.Classes = append(m.Classes, i.Aliases...)
	}
	usable, skipped := Usable(custom)
	for _, n := range sortedKeys(usable) {
		m.Custom = append(m.Custom, n)
		m.Classes = append(m.Classes, n)
		m.Classes = append(m.Classes, usable[n].Aliases...)
	}
	if len(skipped) > 0 {
		m.Skipped = skipped
	}
	now := time.Now()
	dir := path.Join(root, ArchiveDir) + "/"
	hdr := func(h *tar.Header) *tar.Header {
		h.Uname, h.Gname, h.ModTime = "root", "root", now
		return h
	}
	if err := tw.WriteHeader(hdr(&tar.Header{Typeflag: tar.TypeDir, Name: dir, Mode: 0o755})); err != nil {
		return nil, err
	}
	if err := tw.WriteHeader(hdr(&tar.Header{Typeflag: tar.TypeReg, Name: dir + "compobj", Mode: 0o755, Size: st.Size()})); err != nil {
		return nil, err
	}
	sum := sha256.New()
	n, err := io.Copy(io.MultiWriter(tw, sum), f)
	if err != nil {
		return nil, err
	}
	if n != st.Size() {
		return nil, fmt.Errorf("%s changed while archived", binary)
	}
	m.SHA256 = hex.EncodeToString(sum.Sum(nil))
	if len(m.Custom) > 0 {
		if err := tw.WriteHeader(hdr(&tar.Header{Typeflag: tar.TypeDir, Name: dir + "classes/", Mode: 0o755})); err != nil {
			return nil, err
		}
		for _, n := range m.Custom {
			b := custom[n]
			if err := tw.WriteHeader(hdr(&tar.Header{Typeflag: tar.TypeReg, Name: dir + "classes/" + n + ".lua", Mode: 0o644, Size: int64(len(b))})); err != nil {
				return nil, err
			}
			if _, err := tw.Write(b); err != nil {
				return nil, err
			}
		}
	}
	for _, c := range m.Classes {
		if err := tw.WriteHeader(hdr(&tar.Header{Typeflag: tar.TypeSymlink, Name: dir + c, Linkname: "compobj", Mode: 0o777})); err != nil {
			return nil, err
		}
	}
	b, err := json.MarshalIndent(m, "", "  ")
	if err != nil {
		return nil, err
	}
	b = append(b, '\n')
	if err := tw.WriteHeader(hdr(&tar.Header{Typeflag: tar.TypeReg, Name: dir + "manifest.json", Mode: 0o644, Size: int64(len(b))})); err != nil {
		return nil, err
	}
	if _, err := tw.Write(b); err != nil {
		return nil, err
	}
	return m, nil
}

func sortedKeys[V any](m map[string]V) []string {
	l := make([]string, 0, len(m))
	for k := range m {
		l = append(l, k)
	}
	sort.Strings(l)
	return l
}
