package formrunner

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"os"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/opensvc/oc3/util/egress"
)

// The scripts reach the network only through the egress proxy of their
// runner, a firewall rejecting anything else of their uids
// (firewall_linux.go): the proxy lets a script connect to the hosts its
// manifest declares, at the addresses the egress policy allows, the private
// ones only in the networks it declares too.

// HostRule is a host a script may connect to: a name, or *.domain for its
// subdomains, and a port, or 80 and 443 when none.
type HostRule struct {
	Host string `json:"host"`
	Port int    `json:"port,omitempty"`
}

// ParseHost reads a host of a manifest: name, name:port, *.domain or
// *.domain:port.
func ParseHost(s string) (HostRule, error) {
	s = strings.ToLower(strings.TrimSpace(s))
	host, port := s, 0
	if h, p, err := net.SplitHostPort(s); err == nil {
		n, err := strconv.Atoi(p)
		if err != nil || n <= 0 || n > 65535 {
			return HostRule{}, fmt.Errorf("invalid port in %q", s)
		}
		host, port = h, n
	}
	name := strings.TrimPrefix(host, "*.")
	if name == "" || strings.ContainsAny(name, "*/@ ") || strings.HasPrefix(name, ".") || strings.HasSuffix(name, ".") {
		return HostRule{}, fmt.Errorf("invalid host %q: a name, or *.domain, and an optional :port", s)
	}
	if _, err := netip.ParseAddr(name); err == nil && name != host {
		return HostRule{}, fmt.Errorf("invalid host %q: no wildcard on an address", s)
	}
	return HostRule{Host: host, Port: port}, nil
}

// String is the host as a manifest has it.
func (h HostRule) String() string {
	if h.Port == 0 {
		return h.Host
	}
	return net.JoinHostPort(h.Host, strconv.Itoa(h.Port))
}

func (h HostRule) allows(host string, port int) bool {
	switch {
	case h.Port == 0 && port != 80 && port != 443:
		return false
	case h.Port != 0 && port != h.Port:
		return false
	}
	if d, ok := strings.CutPrefix(h.Host, "*."); ok {
		return strings.HasSuffix(host, "."+d)
	}
	return host == h.Host
}

// Grant is what the script of a slot may reach.
type Grant struct {
	Job      string
	Script   string
	Hosts    []HostRule
	Networks []string
}

// Egress is the egress proxy of a runner.
type Egress struct {
	// Listen is the address of the proxy, on the loopback.
	Listen  string
	UIDBase int
	Slots   int
	Log     *slog.Logger

	mu     sync.Mutex
	grants map[int]*grant
}

type grant struct {
	Grant
	hosts  []HostRule
	policy egress.Policy
}

// Set gives the script of the slot its grant, until Clear.
func (e *Egress) Set(slot int, g Grant) error {
	prefixes, err := egress.ParsePrefixes(g.Networks)
	if err != nil {
		return err
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.grants == nil {
		e.grants = map[int]*grant{}
	}
	e.grants[slot] = &grant{Grant: g, hosts: g.Hosts, policy: egress.Policy{Allowed: prefixes}}
	return nil
}

// Clear takes the grant of the slot back.
func (e *Egress) Clear(slot int) {
	e.mu.Lock()
	defer e.mu.Unlock()
	delete(e.grants, slot)
}

// URL is the proxy url a script is given.
func (e *Egress) URL() string { return "http://" + e.Listen }

// Serve runs the proxy until ctx ends.
func (e *Egress) Serve(ctx context.Context) error {
	l, err := net.Listen("tcp", e.Listen)
	if err != nil {
		return err
	}
	srv := &http.Server{Handler: e, ReadHeaderTimeout: 10 * time.Second}
	go func() {
		<-ctx.Done()
		_ = srv.Close()
	}()
	if err := srv.Serve(l); !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	return nil
}

// grantOf returns the grant of the script connected from addr, by the uid
// of its socket.
func (e *Egress) grantOf(remote string) (*grant, int, error) {
	ap, err := netip.ParseAddrPort(remote)
	if err != nil {
		return nil, -1, err
	}
	uid, err := socketUID(ap)
	if err != nil {
		return nil, -1, err
	}
	slot := uid - e.UIDBase
	if slot < 0 || slot >= e.Slots {
		return nil, -1, fmt.Errorf("uid %d is no slot", uid)
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	g, ok := e.grants[slot]
	if !ok {
		return nil, slot, fmt.Errorf("no script runs on slot %d", slot)
	}
	return g, slot, nil
}

func (e *Egress) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	g, slot, err := e.grantOf(r.RemoteAddr)
	if err != nil {
		e.Log.Warn("form egress refused", "remote", r.RemoteAddr, "error", err)
		http.Error(w, "refused", http.StatusForbidden)
		return
	}
	log := e.Log.With("job", g.Job, "script", g.Script, "slot", slot)
	host, port, err := targetOf(r)
	if err != nil {
		log.Warn("form egress refused", "error", err)
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	allowed := false
	for _, h := range g.hosts {
		if h.allows(host, port) {
			allowed = true
			break
		}
	}
	target := net.JoinHostPort(host, strconv.Itoa(port))
	if !allowed {
		log.Warn("form egress refused", "target", target, "error", "not a host of the manifest")
		http.Error(w, "the manifest of the script does not declare "+target, http.StatusForbidden)
		return
	}
	dial := e.dialer(g.policy)
	if r.Method == http.MethodConnect {
		e.tunnel(w, r, dial, target, log)
		return
	}
	// a plain http request, its url absolute
	tr := &http.Transport{Proxy: nil, DialContext: dial, ResponseHeaderTimeout: time.Minute}
	defer tr.CloseIdleConnections()
	out := r.Clone(r.Context())
	out.RequestURI = ""
	for _, h := range []string{"Proxy-Connection", "Proxy-Authorization", "Connection", "Keep-Alive", "Te", "Trailer", "Upgrade"} {
		out.Header.Del(h)
	}
	resp, err := tr.RoundTrip(out)
	if err != nil {
		log.Warn("form egress failed", "target", target, "error", err)
		http.Error(w, err.Error(), http.StatusBadGateway)
		return
	}
	defer func() { _ = resp.Body.Close() }()
	log.Info("form egress", "target", target, "method", r.Method, "status", resp.StatusCode)
	for k, v := range resp.Header {
		w.Header()[k] = v
	}
	w.WriteHeader(resp.StatusCode)
	_, _ = io.Copy(w, resp.Body)
}

// tunnel connects the script to target, for a CONNECT.
func (e *Egress) tunnel(w http.ResponseWriter, r *http.Request, dial dialFunc, target string, log *slog.Logger) {
	up, err := dial(r.Context(), "tcp", target)
	if err != nil {
		log.Warn("form egress failed", "target", target, "error", err)
		http.Error(w, err.Error(), http.StatusBadGateway)
		return
	}
	hj, ok := w.(http.Hijacker)
	if !ok {
		_ = up.Close()
		http.Error(w, "no tunnel", http.StatusInternalServerError)
		return
	}
	down, buf, err := hj.Hijack()
	if err != nil {
		_ = up.Close()
		return
	}
	log.Info("form egress", "target", target, "method", "CONNECT")
	_, _ = down.Write([]byte("HTTP/1.1 200 Connection established\r\n\r\n"))
	done := make(chan struct{}, 2)
	go func() {
		if buf.Reader.Buffered() > 0 {
			_, _ = io.CopyN(up, buf, int64(buf.Reader.Buffered()))
		}
		_, _ = io.Copy(up, down)
		if c, ok := up.(*net.TCPConn); ok {
			_ = c.CloseWrite()
		}
		done <- struct{}{}
	}()
	go func() {
		_, _ = io.Copy(down, up)
		if c, ok := down.(*net.TCPConn); ok {
			_ = c.CloseWrite()
		}
		done <- struct{}{}
	}()
	<-done
	<-done
	_ = up.Close()
	_ = down.Close()
}

// targetOf returns the host and port a request asks for.
func targetOf(r *http.Request) (string, int, error) {
	var hostport string
	defPort := 80
	switch {
	case r.Method == http.MethodConnect:
		hostport, defPort = r.Host, 443
	case r.URL.IsAbs() && r.URL.Scheme == "http":
		hostport = r.URL.Host
	default:
		return "", 0, errors.New("a proxy request: CONNECT, or an absolute http url")
	}
	host, p, err := net.SplitHostPort(hostport)
	if err != nil {
		host, p = hostport, strconv.Itoa(defPort)
	}
	port, err := strconv.Atoi(p)
	if err != nil || port <= 0 || port > 65535 {
		return "", 0, fmt.Errorf("invalid port %q", p)
	}
	host = strings.ToLower(strings.TrimSuffix(strings.Trim(host, "[]"), "."))
	if host == "" {
		return "", 0, errors.New("no host")
	}
	return host, port, nil
}

// socketUID returns the uid owning the tcp socket of the local address ap,
// from /proc/net/tcp or tcp6.
func socketUID(ap netip.AddrPort) (int, error) {
	files := []string{"/proc/net/tcp", "/proc/net/tcp6"}
	if ap.Addr().Is6() && !ap.Addr().Is4In6() {
		files = files[1:]
	}
	for _, f := range files {
		b, err := os.ReadFile(f)
		if err != nil {
			continue
		}
		for _, line := range strings.Split(string(b), "\n")[1:] {
			fields := strings.Fields(line)
			if len(fields) < 8 {
				continue
			}
			local, ok := parseProcAddr(fields[1])
			if !ok || local.Port() != ap.Port() || local.Addr().Unmap() != ap.Addr().Unmap() {
				continue
			}
			return strconv.Atoi(fields[7])
		}
	}
	return -1, fmt.Errorf("no socket of %s", ap)
}

// parseProcAddr reads an address of /proc/net/tcp: hex, in host order by
// 32 bits words, then the port.
func parseProcAddr(s string) (netip.AddrPort, bool) {
	a, p, ok := strings.Cut(s, ":")
	if !ok {
		return netip.AddrPort{}, false
	}
	port, err := strconv.ParseUint(p, 16, 16)
	if err != nil {
		return netip.AddrPort{}, false
	}
	raw, err := hex.DecodeString(a)
	if err != nil || (len(raw) != 4 && len(raw) != 16) {
		return netip.AddrPort{}, false
	}
	// each 32 bits word is little endian on the hosts oc3 runs on
	for i := 0; i < len(raw); i += 4 {
		raw[i], raw[i+1], raw[i+2], raw[i+3] = raw[i+3], raw[i+2], raw[i+1], raw[i]
	}
	addr, ok := netip.AddrFromSlice(raw)
	if !ok {
		return netip.AddrPort{}, false
	}
	return netip.AddrPortFrom(addr, uint16(port)), true
}

type dialFunc func(ctx context.Context, network, address string) (net.Conn, error)

// dialer returns how the proxy connects to a host: its name resolved as a
// fully qualified one, the search domains of the runner never completing it
// into a name of the cluster, by all the nameservers at once, the first
// answer kept, a nameserver out of reach not delaying it; then each address
// tried, as the policy allows.
func (e *Egress) dialer(policy egress.Policy) dialFunc {
	d := policy.Dialer(10 * time.Second)
	return func(ctx context.Context, network, address string) (net.Conn, error) {
		host, port, err := net.SplitHostPort(address)
		if err != nil {
			return nil, err
		}
		var addrs []netip.Addr
		if a, err := netip.ParseAddr(host); err == nil {
			addrs = []netip.Addr{a}
		} else if addrs, err = lookup(ctx, host); err != nil {
			return nil, err
		}
		var errs []error
		for _, a := range addrs {
			conn, err := d.DialContext(ctx, network, net.JoinHostPort(a.String(), port))
			if err == nil {
				return conn, nil
			}
			errs = append(errs, err)
			if ctx.Err() != nil {
				break
			}
		}
		return nil, errors.Join(errs...)
	}
}

// nameservers are those of the runner, read once.
var nameservers = sync.OnceValue(func() []string {
	b, err := os.ReadFile("/etc/resolv.conf")
	if err != nil {
		return nil
	}
	var l []string
	for _, line := range strings.Split(string(b), "\n") {
		if f := strings.Fields(line); len(f) >= 2 && f[0] == "nameserver" {
			l = append(l, net.JoinHostPort(f[1], "53"))
		}
	}
	return l
})

// lookup resolves the name, fully qualified, asking every nameserver at once:
// the addresses of the first answer, IPv4 first.
func lookup(ctx context.Context, host string) ([]netip.Addr, error) {
	fqdn := strings.TrimSuffix(host, ".") + "."
	servers := nameservers()
	if len(servers) == 0 {
		return net.DefaultResolver.LookupNetIP(ctx, "ip", fqdn)
	}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	type answer struct {
		addrs []netip.Addr
		err   error
	}
	answers := make(chan answer, len(servers))
	for _, ns := range servers {
		r := &net.Resolver{PreferGo: true, Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, network, ns)
		}}
		go func() {
			a, err := r.LookupNetIP(ctx, "ip", fqdn)
			answers <- answer{a, err}
		}()
	}
	var errs []error
	for range servers {
		a := <-answers
		if a.err == nil && len(a.addrs) > 0 {
			sort.SliceStable(a.addrs, func(i, j int) bool { return a.addrs[i].Unmap().Is4() && !a.addrs[j].Unmap().Is4() })
			return a.addrs, nil
		}
		errs = append(errs, a.err)
	}
	return nil, errors.Join(errs...)
}
