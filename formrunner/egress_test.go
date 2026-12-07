package formrunner

import (
	"context"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"os/exec"
	"strings"
	"testing"
	"time"
)

// A script reaches a host of its grant through the proxy, and only those.
func TestEgressProxy(t *testing.T) {
	if _, err := exec.LookPath("curl"); err != nil {
		t.Skip("no curl")
	}
	sb := testSandbox(t, 3)
	target := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write([]byte("hello from target\n")) })}
	tl, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go func() { _ = target.Serve(tl) }()
	t.Cleanup(func() { _ = target.Close() })
	pl, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	listen := pl.Addr().String()
	_ = pl.Close()
	e := &Egress{Listen: listen, UIDBase: testUID, Slots: 4, Log: slog.Default()}
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	go func() { _ = e.Serve(ctx) }()
	time.Sleep(100 * time.Millisecond)
	tport := tl.Addr().(*net.TCPAddr).Port

	curl := func(url string) (string, error) {
		var l lines
		script := fmt.Sprintf("curl -s -S -m 5 -o - -w ' %%{http_code}' -x http://%s %s\n", listen, url)
		code, err := Run(context.Background(), Spec{Command: ContentCommand("curl", "sh", []byte(script)), Timeout: 10 * time.Second, Sandbox: sb}, l.add)
		return strings.Join(l.out, "") + strings.Join(l.err, ""), func() error {
			if err != nil {
				return err
			}
			if code != 0 {
				return fmt.Errorf("code %d", code)
			}
			return nil
		}()
	}
	// no grant: refused
	if out, _ := curl(fmt.Sprintf("http://127.0.0.1:%d/", tport)); !strings.Contains(out, "403") {
		t.Errorf("no grant: %q", out)
	}
	// granted, but a loopback address only in the networks
	if err := e.Set(3, Grant{Job: "j", Script: "curl", Hosts: []HostRule{{Host: "127.0.0.1", Port: tport}}}); err != nil {
		t.Fatal(err)
	}
	if out, _ := curl(fmt.Sprintf("http://127.0.0.1:%d/", tport)); !strings.Contains(out, "502") {
		t.Errorf("loopback without its network: %q", out)
	}
	if err := e.Set(3, Grant{Job: "j", Script: "curl", Hosts: []HostRule{{Host: "127.0.0.1", Port: tport}}, Networks: []string{"127.0.0.0/8"}}); err != nil {
		t.Fatal(err)
	}
	if out, err := curl(fmt.Sprintf("http://127.0.0.1:%d/", tport)); err != nil || !strings.Contains(out, "hello from target") || !strings.Contains(out, "200") {
		t.Errorf("granted: %q %v", out, err)
	}
	// another port of the same host is not
	if out, _ := curl(fmt.Sprintf("http://127.0.0.1:%d/", tport+1)); !strings.Contains(out, "403") {
		t.Errorf("another port: %q", out)
	}
	e.Clear(3)
	if out, _ := curl(fmt.Sprintf("http://127.0.0.1:%d/", tport)); !strings.Contains(out, "403") {
		t.Errorf("cleared: %q", out)
	}
}
