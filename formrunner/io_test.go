package formrunner

import (
	"context"
	"net/netip"
	"strings"
	"testing"
	"time"
)

// A script reads its input on stdin, the files it is given in its working
// directory, and writes its result on fd 3.
func TestRunStdinFilesResult(t *testing.T) {
	var l lines
	var result []byte
	script := `read -r line; echo "stdin $line"
echo "secret $(cat "$SECRETS")"
ls -l "$SECRETS" | cut -c1-10
printf '{"id": 42}' >&3
`
	code, err := Run(context.Background(), Spec{
		Command: ContentCommand("io", "sh", []byte(script)),
		Env:     map[string]string{"SECRETS": WorkdirVar + "/s.json"},
		Stdin:   []byte(`{"data":1}` + "\n"),
		Files:   map[string][]byte{"s.json": []byte(`{"k":"v"}`)},
		Result:  &result,
		Timeout: 10 * time.Second,
	}, l.add)
	if err != nil || code != 0 {
		t.Fatalf("code %d err %v stderr %q", code, err, l.err)
	}
	if got := strings.Join(l.out, ""); got != "stdin {\"data\":1}\nsecret {\"k\":\"v\"}\n-r--------\n" {
		t.Errorf("stdout %q", got)
	}
	if string(result) != `{"id": 42}` {
		t.Errorf("result %q", result)
	}
}

func TestRunResultTooLarge(t *testing.T) {
	var l lines
	var result []byte
	code, err := Run(context.Background(), Spec{
		Command: ContentCommand("big", "sh", []byte("head -c 2000000 /dev/zero >&3\n")),
		Result:  &result,
		Timeout: 10 * time.Second,
	}, l.add)
	if err != nil || code != 0 || result != nil {
		t.Fatalf("code %d err %v result %d bytes", code, err, len(result))
	}
	if len(l.err) != 1 || !strings.Contains(l.err[0], "larger") {
		t.Errorf("stderr %q", l.err)
	}
	if _, err := Run(context.Background(), Spec{Command: ContentCommand("x", "sh", []byte("true")), Files: map[string][]byte{"../x": nil}, Timeout: time.Second}, l.add); err == nil {
		t.Errorf("a file out of the working directory accepted")
	}
}

func TestParseHost(t *testing.T) {
	for s, want := range map[string]string{
		"api.example.com":      "api.example.com",
		"API.example.com:8443": "api.example.com:8443",
		"*.example.com":        "*.example.com",
		"10.1.2.3:22":          "10.1.2.3:22",
		"[fd00::1]:443":        "fd00::1:443",
		"":                     "",
		"*":                    "",
		"*.10.1.2.3":           "",
		"a/b":                  "",
		"x:0":                  "",
		"x:http":               "",
		"x.example.com.":       "",
	} {
		h, err := ParseHost(s)
		switch {
		case want == "" && err == nil:
			t.Errorf("%q accepted: %+v", s, h)
		case want != "" && (err != nil || strings.Replace(h.String(), "[fd00::1]", "fd00::1", 1) != want):
			t.Errorf("%q: %+v %v", s, h, err)
		}
	}
	h, _ := ParseHost("*.example.com")
	for target, ok := range map[string]bool{"a.example.com:443": true, "a.b.example.com:80": true, "example.com:443": false, "a.example.com:22": false, "aexample.com:443": false} {
		host, port, _ := strings.Cut(target, ":")
		p := map[string]int{"443": 443, "80": 80, "22": 22}[port]
		if h.allows(host, p) != ok {
			t.Errorf("*.example.com allows %s: %v", target, !ok)
		}
	}
}

func TestParseProcAddr(t *testing.T) {
	ap, ok := parseProcAddr("0100007F:0C38")
	if !ok || ap != netip.MustParseAddrPort("127.0.0.1:3128") {
		t.Errorf("%v %v", ap, ok)
	}
	ap, ok = parseProcAddr("00000000000000000000000001000000:01BB")
	if !ok || ap != netip.MustParseAddrPort("[::1]:443") {
		t.Errorf("%v %v", ap, ok)
	}
}
