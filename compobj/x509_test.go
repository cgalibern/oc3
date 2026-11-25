package compobj

import (
	"bufio"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"testing"
	"time"
)

// A self-signed RSA 1024 SHA1 certificate made by openssl, CN=old.example.com,
// 2020-01-01 to 2021-01-01: Go refuses to verify its signature itself.
const oldSHA1PEM = `-----BEGIN CERTIFICATE-----
MIICEDCCAXmgAwIBAgIULHPLpn6tx0j+PHAJOsZQRSeT1SUwDQYJKoZIhvcNAQEF
BQAwGjEYMBYGA1UEAwwPb2xkLmV4YW1wbGUuY29tMB4XDTIwMDEwMTAwMDAwMFoX
DTIxMDEwMTAwMDAwMFowGjEYMBYGA1UEAwwPb2xkLmV4YW1wbGUuY29tMIGfMA0G
CSqGSIb3DQEBAQUAA4GNADCBiQKBgQCX6H2euTZjgqh2+1e3t8/c9TGlwgY9QPuH
EDbxZvrCfQ8fHl7qTzk9kwC2d3DQZAtCafIZNaE+MGTqIituLikRcO3rh/R+Tc3E
CqobCRBJuLtPFRuhwPmR5l5IWorTIX06Qso03fQxzFZa82cNI/B41fq4msUqG59E
sq+g+Y1MGQIDAQABo1MwUTAdBgNVHQ4EFgQUFdhp5jt6LdsU354euiCc2pm7RZQw
HwYDVR0jBBgwFoAUFdhp5jt6LdsU354euiCc2pm7RZQwDwYDVR0TAQH/BAUwAwEB
/zANBgkqhkiG9w0BAQUFAAOBgQAhVQabs9pCtzl5BgjmYfL9gTr3z9owOIZrXR5l
HGZyYHfIrq5BrGAxFqOUp4BvQgK2V63F6Bq4G+moJx6hiavymzkvLBazjLrCJWVQ
dZrAkuFKzmcsaTN+HiE1dmw8D4qcYMIqmfZpkt7XzmNycHv7k+f5t7iNYUB99J3y
SzHLWg==
-----END CERTIFICATE-----
`

type testCert struct {
	der  []byte
	cert *x509.Certificate
	key  any
}

// makeCert returns a certificate of the template, signed by the parent, or
// self-signed without parent.
func makeCert(t *testing.T, tmpl *x509.Certificate, key any, parent *testCert) testCert {
	t.Helper()
	pub := key.(crypto.Signer).Public()
	signer, signKey := tmpl, key
	if parent != nil {
		signer, signKey = parent.cert, parent.key
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, signer, pub, signKey)
	if err != nil {
		t.Fatal(err)
	}
	c, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return testCert{der: der, cert: c, key: key}
}

func pemOf(ders ...[]byte) []byte {
	var b []byte
	for _, d := range ders {
		b = append(b, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: d})...)
	}
	return b
}

func testChain(t *testing.T) (root, leaf testCert) {
	rootKey, _ := rsa.GenerateKey(rand.Reader, 2048)
	root = makeCert(t, &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "Test Root", Organization: []string{"Test"}},
		NotBefore: time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC), NotAfter: time.Date(2036, 1, 1, 0, 0, 0, 0, time.UTC),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign,
	}, rootKey, nil)
	leafKey, _ := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	u, _ := url.Parse("https://www.example.com/")
	leaf = makeCert(t, &x509.Certificate{
		SerialNumber: big.NewInt(0xbeef), Subject: pkix.Name{CommonName: "www.example.com"},
		NotBefore: time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC), NotAfter: time.Date(2026, 3, 1, 12, 0, 0, 0, time.UTC),
		DNSNames: []string{"www.example.com"}, IPAddresses: []net.IP{net.ParseIP("192.0.2.1"), net.ParseIP("2001:db8::1")},
		EmailAddresses: []string{"admin@example.com"}, URIs: []*url.URL{u},
	}, leafKey, &root)
	return root, leaf
}

func TestParseCerts(t *testing.T) {
	root, leaf := testChain(t)
	data := append([]byte("-----BEGIN PRIVATE KEY-----\nMIGk\n-----END PRIVATE KEY-----\n"), pemOf(leaf.der, root.der)...)
	l, err := ParseCerts(data, false)
	if err != nil || len(l) != 1 || string(l[0]) != string(leaf.der) {
		t.Fatalf("first: %d %v", len(l), err)
	}
	l, err = ParseCerts(data, true)
	if err != nil || len(l) != 2 || string(l[1]) != string(root.der) {
		t.Fatalf("all: %d %v", len(l), err)
	}
	l, err = ParseCerts(leaf.der, true)
	if err != nil || len(l) != 1 || string(l[0]) != string(leaf.der) {
		t.Fatalf("der: %d %v", len(l), err)
	}
	// a TRUSTED CERTIFICATE holds trust settings after the certificate
	trusted := pem.EncodeToMemory(&pem.Block{Type: "TRUSTED CERTIFICATE",
		Bytes: append(append([]byte{}, root.der...), 0x30, 0x0c, 0x30, 0x0a, 0x06, 0x08, 0x2b, 6, 1, 5, 5, 7, 3, 1)})
	l, err = ParseCerts(trusted, false)
	if err != nil || string(l[0]) != string(root.der) {
		t.Fatalf("trusted: %v", err)
	}
	for _, bad := range []string{"-----BEGIN PRIVATE KEY-----\nMIGk\n-----END PRIVATE KEY-----\n", "hello", ""} {
		if _, err := ParseCerts([]byte(bad), true); err == nil {
			t.Errorf("%q: no error", bad)
		}
	}
}

func TestCertInfo(t *testing.T) {
	root, leaf := testChain(t)
	m, err := CertInfo(leaf.der)
	if err != nil {
		t.Fatal(err)
	}
	for k, want := range map[string]any{
		"subject": "CN=www.example.com", "issuer": "CN=Test Root,O=Test",
		"not_after": time.Date(2026, 3, 1, 12, 0, 0, 0, time.UTC).Unix(), "not_after_date": "2026-03-01 12:00:00 UTC",
		"serial": "BEEF", "key_type": "ec", "key_bits": 384, "curve": "P-384",
		"signature_algorithm": "sha256WithRSAEncryption", "signature_algorithm_go": "SHA256-RSA",
		"is_ca": false, "self_signed": false, "self_issued": false,
	} {
		if m[k] != want {
			t.Errorf("%s: %v (%T), want %v (%T)", k, m[k], m[k], want, want)
		}
	}
	for k, want := range map[string]string{"dns_names": "www.example.com", "ip_addresses": "192.0.2.1 2001:db8::1",
		"emails": "admin@example.com", "uris": "https://www.example.com/"} {
		var l []string
		for _, v := range m[k].([]any) {
			l = append(l, v.(string))
		}
		if strings.Join(l, " ") != want {
			t.Errorf("%s: %v", k, l)
		}
	}
	m, _ = CertInfo(root.der)
	if m["self_signed"] != true || m["is_ca"] != true || m["key_type"] != "rsa" || m["key_bits"] != 2048 {
		t.Errorf("root: %v", m)
	}

	// self-signed by the signature, without CA constraints
	_, edKey, _ := ed25519.GenerateKey(rand.Reader)
	ed := makeCert(t, &x509.Certificate{SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: "ed"},
		NotBefore: time.Now(), NotAfter: time.Now().Add(time.Hour)}, edKey, nil)
	m, _ = CertInfo(ed.der)
	if m["self_signed"] != true || m["key_type"] != "ed25519" || m["key_bits"] != 256 || m["signature_algorithm"] != "ED25519" {
		t.Errorf("ed25519: %v", m)
	}
	// the same names, another key
	otherKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	issuer := makeCert(t, &x509.Certificate{SerialNumber: big.NewInt(3), Subject: pkix.Name{CommonName: "same"},
		NotBefore: time.Now(), NotAfter: time.Now().Add(time.Hour), IsCA: true, BasicConstraintsValid: true}, otherKey, nil)
	sameKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	same := makeCert(t, &x509.Certificate{SerialNumber: big.NewInt(4), Subject: pkix.Name{CommonName: "same"},
		NotBefore: time.Now(), NotAfter: time.Now().Add(time.Hour)}, sameKey, &issuer)
	m, _ = CertInfo(same.der)
	if m["self_signed"] != false || m["self_issued"] != true {
		t.Errorf("same names: %v", m)
	}
	// a SHA1 signature Go refuses, verified here
	l, err := ParseCerts([]byte(oldSHA1PEM), false)
	if err != nil {
		t.Fatal(err)
	}
	m, err = CertInfo(l[0])
	if err != nil {
		t.Fatal(err)
	}
	if m["self_signed"] != true || m["signature_algorithm"] != "sha1WithRSAEncryption" || m["signature_algorithm_go"] != "SHA1-RSA" ||
		m["key_bits"] != 1024 || m["not_after_date"] != "2021-01-01 00:00:00 UTC" {
		t.Errorf("sha1: %v", m)
	}
}

func hostPort(t *testing.T, addr string) (string, int) {
	h, p, err := net.SplitHostPort(addr)
	if err != nil {
		t.Fatal(err)
	}
	port, _ := strconv.Atoi(p)
	return h, port
}

func TestDialTLS(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	defer srv.Close()
	host, port := hostPort(t, srv.Listener.Addr().String())
	res, err := OSHost{}.DialTLS(t.Context(), TLSRequest{Host: host, Port: port, Verify: true, Timeout: 5 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Certs) == 0 || string(res.Certs[0]) != string(srv.Certificate().Raw) {
		t.Fatalf("certs: %d", len(res.Certs))
	}
	if res.Verified || !strings.Contains(res.VerifyError, "unknown authority") {
		t.Errorf("verified %v: %s", res.Verified, res.VerifyError)
	}
	if res.Version == "" || res.CipherSuite == "" {
		t.Errorf("version %q cipher %q", res.Version, res.CipherSuite)
	}
	// trusted, by its address, not by another name
	roots := x509.NewCertPool()
	roots.AddCert(srv.Certificate())
	certs := []*x509.Certificate{srv.Certificate()}
	if e := verifyChain(certs, "127.0.0.1", roots, time.Now()); e != "" {
		t.Errorf("trusted: %s", e)
	}
	if e := verifyChain(certs, "other.example.org", roots, time.Now()); !strings.Contains(e, "not other.example.org") {
		t.Errorf("another name: %s", e)
	}

	// refused, and a server not answering in time
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	h, p := hostPort(t, ln.Addr().String())
	_ = ln.Close()
	if _, err := (OSHost{}).DialTLS(t.Context(), TLSRequest{Host: h, Port: p}); err == nil || !strings.Contains(err.Error(), "refused") {
		t.Errorf("refused: %v", err)
	}
	ln, _ = net.Listen("tcp", "127.0.0.1:0")
	defer func() { _ = ln.Close() }()
	go func() {
		c, err := ln.Accept()
		if err == nil {
			time.Sleep(2 * time.Second)
			_ = c.Close()
		}
	}()
	h, p = hostPort(t, ln.Addr().String())
	start := time.Now()
	if _, err := (OSHost{}).DialTLS(t.Context(), TLSRequest{Host: h, Port: p, Timeout: 200 * time.Millisecond}); err == nil {
		t.Error("silent server: no error")
	}
	if time.Since(start) > time.Second {
		t.Errorf("silent server: the timeout is not honored, %s", time.Since(start))
	}
	ctx, cancel := context.WithTimeout(t.Context(), 100*time.Millisecond)
	defer cancel()
	go func() {
		c, err := ln.Accept()
		if err == nil {
			time.Sleep(2 * time.Second)
			_ = c.Close()
		}
	}()
	start = time.Now()
	if _, err := (OSHost{}).DialTLS(ctx, TLSRequest{Host: h, Port: p}); err == nil || time.Since(start) > time.Second {
		t.Errorf("context: %v after %s", err, time.Since(start))
	}
}

// fakeStartTLS serves one connection: the dialogue, lines the client must
// send (prefixes) and the lines to answer, then a TLS handshake.
func fakeStartTLS(t *testing.T, greeting string, steps [][2]string, raw func(c net.Conn, r *bufio.Reader) bool) (string, int, *x509.Certificate) {
	t.Helper()
	tlsCert := httptestCert(t)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer func() { _ = c.Close() }()
		_ = c.SetDeadline(time.Now().Add(5 * time.Second))
		r := bufio.NewReader(c)
		if raw != nil {
			if !raw(c, r) {
				return
			}
		} else {
			if greeting != "" {
				_, _ = c.Write([]byte(greeting))
			}
			for _, s := range steps {
				line, err := r.ReadString('\n')
				if err != nil || !strings.HasPrefix(line, s[0]) {
					_, _ = c.Write([]byte("500 unexpected " + line))
					return
				}
				_, _ = c.Write([]byte(s[1]))
			}
		}
		tc := tls.Server(c, &tls.Config{Certificates: []tls.Certificate{tlsCert}})
		_ = tc.Handshake()
	}()
	h, p := hostPort(t, ln.Addr().String())
	leaf, _ := x509.ParseCertificate(tlsCert.Certificate[0])
	return h, p, leaf
}

// httptestCert returns a certificate of the server of httptest.
func httptestCert(t *testing.T) tls.Certificate {
	srv := httptest.NewUnstartedServer(nil)
	srv.StartTLS()
	defer srv.Close()
	return srv.TLS.Certificates[0]
}

func TestStartTLS(t *testing.T) {
	for _, c := range []struct {
		proto    string
		greeting string
		steps    [][2]string
		raw      func(c net.Conn, r *bufio.Reader) bool
		err      string
	}{
		{proto: "smtp", greeting: "220-mx ESMTP\r\n220 ready\r\n",
			steps: [][2]string{{"EHLO ", "250-mx\r\n250-PIPELINING\r\n250 STARTTLS\r\n"}, {"STARTTLS", "220 go ahead\r\n"}}},
		{proto: "lmtp", greeting: "220 lmtp\r\n", steps: [][2]string{{"LHLO ", "250 STARTTLS\r\n"}, {"STARTTLS", "220 go\r\n"}}},
		{proto: "smtp", greeting: "220 mx\r\n", steps: [][2]string{{"EHLO ", "250 mx\r\n"}, {"STARTTLS", "454 TLS not available\r\n"}},
			err: "454 TLS not available"},
		{proto: "imap", greeting: "* OK IMAP4rev1 ready\r\n", steps: [][2]string{{"a001 STARTTLS", "* note\r\na001 OK Begin TLS\r\n"}}},
		{proto: "imap", greeting: "* OK ready\r\n", steps: [][2]string{{"a001 STARTTLS", "a001 BAD no\r\n"}}, err: "a001 BAD"},
		{proto: "pop3", greeting: "+OK POP3 ready\r\n", steps: [][2]string{{"STLS", "+OK Begin TLS\r\n"}}},
		{proto: "ftp", greeting: "220-Welcome\r\n220 FTP\r\n", steps: [][2]string{{"AUTH TLS", "234 AUTH TLS OK\r\n"}}},
		{proto: "nntp", greeting: "200 news\r\n", steps: [][2]string{{"STARTTLS", "382 Continue\r\n"}}},
		{proto: "sieve", greeting: "\"IMPLEMENTATION\" \"x\"\r\n\"STARTTLS\"\r\nOK \"ready\"\r\n",
			steps: [][2]string{{"STARTTLS", "OK \"Begin TLS\"\r\n"}}},
		{proto: "xmpp", raw: func(c net.Conn, r *bufio.Reader) bool {
			if _, err := r.ReadString('>'); err != nil { // the xml declaration
				return false
			}
			if _, err := r.ReadString('>'); err != nil { // the stream
				return false
			}
			_, _ = c.Write([]byte("<stream:stream from='x' version='1.0'><stream:features><starttls xmlns='urn:ietf:params:xml:ns:xmpp-tls'><required/></starttls></stream:features>"))
			if s, err := r.ReadString('>'); err != nil || !strings.Contains(s, "starttls") {
				return false
			}
			_, _ = c.Write([]byte("<proceed xmlns='urn:ietf:params:xml:ns:xmpp-tls'/>"))
			return true
		}},
		{proto: "postgres", raw: func(c net.Conn, r *bufio.Reader) bool {
			b := make([]byte, 8)
			if _, err := r.Read(b); err != nil || b[7] != 0x2f {
				return false
			}
			_, _ = c.Write([]byte("S"))
			return true
		}},
		{proto: "postgres", raw: func(c net.Conn, r *bufio.Reader) bool {
			b := make([]byte, 8)
			_, _ = r.Read(b)
			_, _ = c.Write([]byte("N"))
			return false
		}, err: "refuses TLS"},
		{proto: "ldap", raw: func(c net.Conn, r *bufio.Reader) bool {
			msg, err := readBER(r)
			if err != nil || string(msg) != string(ldapStartTLS) {
				return false
			}
			// extendedResp, resultCode success, matchedDN "", diagnostic ""
			_, _ = c.Write([]byte{0x30, 0x0c, 0x02, 0x01, 0x01, 0x78, 0x07, 0x0a, 0x01, 0x00, 0x04, 0x00, 0x04, 0x00})
			return true
		}},
		{proto: "ldap", raw: func(c net.Conn, r *bufio.Reader) bool {
			_, _ = readBER(r)
			_, _ = c.Write([]byte{0x30, 0x0c, 0x02, 0x01, 0x01, 0x78, 0x07, 0x0a, 0x01, 0x02, 0x04, 0x00, 0x04, 0x00})
			return false
		}, err: "result code 2"},
	} {
		t.Run(c.proto, func(t *testing.T) {
			h, p, leaf := fakeStartTLS(t, c.greeting, c.steps, c.raw)
			res, err := OSHost{}.DialTLS(t.Context(), TLSRequest{Host: h, Port: p, StartTLS: c.proto, ServerName: "example.com",
				Timeout: 5 * time.Second})
			if c.err != "" {
				if err == nil || !strings.Contains(err.Error(), c.err) {
					t.Fatalf("error %v, want %q", err, c.err)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if len(res.Certs) == 0 || string(res.Certs[0]) != string(leaf.Raw) {
				t.Fatalf("certs %d", len(res.Certs))
			}
		})
	}
	if _, err := (OSHost{}).DialTLS(t.Context(), TLSRequest{Host: "127.0.0.1", Port: 1, StartTLS: "mysql"}); err == nil ||
		!strings.Contains(err.Error(), "unsupported starttls mysql") {
		t.Errorf("mysql: %v", err)
	}
}

// The tls module, on the node: a file, and a server.
func TestTLSModule(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	defer srv.Close()
	host, port := hostPort(t, srv.Listener.Addr().String())
	_, leaf := testChain(t)
	m := NewMockHost()
	m.AddFile("/etc/ssl/a.pem", &MockFile{Type: "file", Content: string(pemOf(leaf.der))})
	src := `
local obj = { class = "tlsprobe", prefix = "OSVC_COMP_TLSPROBE_", api = 2 }
function obj.check(rule)
  local certs = assert(tls.cert_file("/etc/ssl/a.pem"))
  log.info("file %s %s %s %d", certs[1].subject, certs[1].dns_names[1], certs[1].curve, #certs)
  log.info("missing %s", select(2, tls.cert_file("/etc/ssl/none.pem")))
  local d = assert(tls.cert_data(fs.read("/etc/ssl/a.pem"), { all = true }))
  log.info("data %s", d[1].not_after_date)
  local res, err = tls.cert_server(rule.host, rule.port, { verify = true, timeout = 5 })
  if res == nil then log.err("server %s", err) return NOK end
  log.info("server %s verified=%s %s", res.certs[1].dns_names[1], tostring(res.verified), res.verify_error)
  log.info("starttls %s", select(2, tls.cert_server(rule.host, rule.port, { starttls = "gopher" })))
  return OK
end
return obj
`
	var out strings.Builder
	e := &Engine{Host: tlsProbeHost{MockHost: m}, Classes: Builtin, Out: &out, Err: &out}
	got := e.runSource(t.Context(), "tlsprobe.lua", []byte(src), "", ActionCheck, []any{map[string]any{"host": host, "port": port}})
	if got != ExitOK {
		t.Fatalf("got %d\n%s", got, &out)
	}
	for _, want := range []string{"file CN=www.example.com www.example.com P-384 1", "missing", "data 2026-03-01 12:00:00 UTC",
		"server example.com verified=false x509: certificate signed by unknown authority", "starttls unsupported starttls gopher"} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("output has no %q:\n%s", want, &out)
		}
	}
}

// tlsProbeHost is a mock host reaching the real servers.
type tlsProbeHost struct{ *MockHost }

func (tlsProbeHost) DialTLS(ctx context.Context, r TLSRequest) (TLSResult, error) {
	return OSHost{}.DialTLS(ctx, r)
}

// countingReader counts the bytes read from it.
type countingReader struct {
	r io.Reader
	n int
}

func (c *countingReader) Read(p []byte) (int, error) {
	n, err := c.r.Read(p)
	c.n += n
	return n, err
}

func TestStartTLSLineBounded(t *testing.T) {
	// A server sending a megabyte without a line break: refused once past
	// the limit, without reading the rest.
	src := &countingReader{r: strings.NewReader(strings.Repeat("a", 1<<20))}
	c := &startTLSConn{r: bufio.NewReader(src)}
	if _, err := c.line(); err == nil || err.Error() != "line too long" {
		t.Fatalf("got %v, want line too long", err)
	}
	if src.n > 2*maxLine {
		t.Fatalf("read %d bytes, want at most %d", src.n, 2*maxLine)
	}

	for _, tc := range []struct {
		in, want string
		err      bool
	}{
		{in: "220 ready\r\n", want: "220 ready"},
		{in: strings.Repeat("x", maxLine-1) + "\n", want: strings.Repeat("x", maxLine-1)},
		{in: strings.Repeat("x", maxLine) + "\n", err: true},
		{in: "250 partial", err: true},
	} {
		c := &startTLSConn{r: bufio.NewReader(strings.NewReader(tc.in))}
		got, err := c.line()
		if tc.err != (err != nil) || got != tc.want {
			t.Errorf("line(%.20q) = %.20q, %v", tc.in, got, err)
		}
	}
}
