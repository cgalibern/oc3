package compobj

import (
	"bufio"
	"bytes"
	"context"
	"crypto"
	"crypto/dsa" //nolint:staticcheck // the DSA keys of old certificates are reported
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/md5"
	"crypto/rsa"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/binary"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"strconv"
	"strings"
	"time"

	lua "github.com/yuin/gopher-lua"
)

type (
	// TLSRequest is a connection to a TLS server, to read the certificates
	// it presents.
	TLSRequest struct {
		Host string
		Port int
		// ServerName is sent by SNI, and the name the certificate is
		// verified against; the host when empty.
		ServerName string
		// StartTLS is the protocol negotiating TLS on a clear connection,
		// one of StartTLSProtocols; TLS from the start when empty.
		StartTLS string
		Timeout  time.Duration
		// Verify verifies the chain against the trust store of the system,
		// and the name of the server.
		Verify bool
	}

	// TLSResult is what a TLS server presents.
	TLSResult struct {
		// Certs are the certificates the server sends, DER, the leaf
		// first.
		Certs [][]byte
		// Verified tells the chain is trusted and names the server, of a
		// request with Verify; VerifyError tells why not.
		Verified    bool
		VerifyError string
		// Version and CipherSuite are those negotiated.
		Version     string
		CipherSuite string
	}
)

// The timeouts of a connection to a TLS server.
const (
	DefaultTLSTimeout = 30 * time.Second
	MaxTLSTimeout     = 2 * time.Minute
)

// maxCertFile bounds the size of a certificate file read.
const maxCertFile = 16 << 20

// StartTLSProtocols are the protocols DialTLS negotiates TLS in.
var StartTLSProtocols = map[string]func(c *startTLSConn) error{
	"smtp":        func(c *startTLSConn) error { return c.smtp("EHLO") },
	"lmtp":        func(c *startTLSConn) error { return c.smtp("LHLO") },
	"imap":        (*startTLSConn).imap,
	"pop3":        (*startTLSConn).pop3,
	"ftp":         (*startTLSConn).ftp,
	"nntp":        (*startTLSConn).nntp,
	"sieve":       (*startTLSConn).sieve,
	"postgres":    (*startTLSConn).postgres,
	"ldap":        (*startTLSConn).ldap,
	"xmpp":        func(c *startTLSConn) error { return c.xmpp("jabber:client") },
	"xmpp-server": func(c *startTLSConn) error { return c.xmpp("jabber:server") },
}

// DialTLS connects to the server, negotiates TLS, by STARTTLS when asked,
// and returns the certificates it presents. The certificates are not
// verified to connect: a server presenting an expired or untrusted
// certificate is inspected too.
func (OSHost) DialTLS(ctx context.Context, r TLSRequest) (TLSResult, error) {
	timeout := r.Timeout
	if timeout <= 0 {
		timeout = DefaultTLSTimeout
	}
	if timeout > MaxTLSTimeout {
		timeout = MaxTLSTimeout
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	var negotiate func(c *startTLSConn) error
	if r.StartTLS != "" {
		var ok bool
		if negotiate, ok = StartTLSProtocols[r.StartTLS]; !ok {
			return TLSResult{}, fmt.Errorf("unsupported starttls %s", r.StartTLS)
		}
	}
	addr := net.JoinHostPort(r.Host, strconv.Itoa(r.Port))
	var d net.Dialer
	conn, err := d.DialContext(ctx, "tcp", addr)
	if err != nil {
		return TLSResult{}, err
	}
	defer func() { _ = conn.Close() }()
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stop()
	if dl, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(dl)
	}
	name := r.ServerName
	if negotiate != nil {
		c := &startTLSConn{conn: conn, r: bufio.NewReader(conn), name: name}
		if c.name == "" {
			c.name = r.Host
		}
		if err := negotiate(c); err != nil {
			return TLSResult{}, fmt.Errorf("starttls %s: %w", r.StartTLS, err)
		}
		if c.r.Buffered() > 0 {
			return TLSResult{}, fmt.Errorf("starttls %s: unexpected data before the handshake", r.StartTLS)
		}
	}
	suites := []uint16{}
	for _, s := range tls.CipherSuites() {
		suites = append(suites, s.ID)
	}
	for _, s := range tls.InsecureCipherSuites() {
		suites = append(suites, s.ID)
	}
	tc := tls.Client(conn, &tls.Config{
		ServerName: name,
		// the certificates are verified below, after the handshake: an
		// invalid one is what the class reports
		InsecureSkipVerify: true, //nolint:gosec
		MinVersion:         tls.VersionTLS10,
		CipherSuites:       suites,
	})
	if err := tc.HandshakeContext(ctx); err != nil {
		if ctx.Err() != nil {
			return TLSResult{}, fmt.Errorf("%s: %w", addr, ctx.Err())
		}
		return TLSResult{}, err
	}
	state := tc.ConnectionState()
	_ = tc.Close()
	res := TLSResult{Version: tls.VersionName(state.Version), CipherSuite: tls.CipherSuiteName(state.CipherSuite)}
	for _, c := range state.PeerCertificates {
		res.Certs = append(res.Certs, c.Raw)
	}
	if len(res.Certs) == 0 {
		return res, fmt.Errorf("%s: no certificate presented", addr)
	}
	if r.Verify {
		verifyName := name
		if verifyName == "" {
			verifyName = r.Host
		}
		res.VerifyError = verifyChain(state.PeerCertificates, verifyName, nil, time.Now())
		res.Verified = res.VerifyError == ""
	}
	return res, nil
}

// verifyChain returns why the chain is not trusted by the roots (the
// system ones when nil) or does not name the server, "" when it is.
func verifyChain(certs []*x509.Certificate, name string, roots *x509.CertPool, now time.Time) string {
	inter := x509.NewCertPool()
	for _, c := range certs[1:] {
		inter.AddCert(c)
	}
	_, err := certs[0].Verify(x509.VerifyOptions{
		DNSName:       name,
		Intermediates: inter,
		Roots:         roots,
		CurrentTime:   now,
	})
	if err != nil {
		return err.Error()
	}
	return ""
}

// startTLSConn is a clear connection negotiating TLS.
type startTLSConn struct {
	conn net.Conn
	r    *bufio.Reader
	name string
}

func (c *startTLSConn) send(s string) error {
	_, err := io.WriteString(c.conn, s+"\r\n")
	return err
}

// maxLine is the longest line a server negotiating TLS may send.
const maxLine = 4096

// line reads a line of the server, refused beyond maxLine as soon as it gets
// there: a server sending bytes without a line break never fills the memory.
func (c *startTLSConn) line() (string, error) {
	var b []byte
	for {
		chunk, err := c.r.ReadSlice('\n')
		if len(b)+len(chunk) > maxLine {
			return "", errors.New("line too long")
		}
		b = append(b, chunk...)
		if err == bufio.ErrBufferFull {
			continue
		}
		if err != nil {
			if len(b) > 0 {
				return "", fmt.Errorf("%w after %q", err, strings.TrimSpace(string(b)))
			}
			return "", err
		}
		return strings.TrimRight(string(b), "\r\n"), nil
	}
}

// reply reads a reply of a numeric protocol, as smtp or ftp, its lines
// "250-..." up to "250 ...", and returns an error unless its code starts
// with the prefix.
func (c *startTLSConn) reply(prefix string) error {
	for i := 0; i < 1000; i++ {
		s, err := c.line()
		if err != nil {
			return err
		}
		if len(s) >= 4 && s[3] == '-' {
			continue
		}
		if !strings.HasPrefix(s, prefix) {
			return fmt.Errorf("unexpected reply %q", s)
		}
		return nil
	}
	return errors.New("reply too long")
}

func clientName() string {
	h, err := os.Hostname()
	if err != nil || h == "" {
		return "localhost"
	}
	return h
}

func (c *startTLSConn) smtp(hello string) error {
	if err := c.reply("2"); err != nil {
		return err
	}
	if err := c.send(hello + " " + clientName()); err != nil {
		return err
	}
	if err := c.reply("2"); err != nil {
		return err
	}
	if err := c.send("STARTTLS"); err != nil {
		return err
	}
	return c.reply("220")
}

func (c *startTLSConn) ftp() error {
	if err := c.reply("2"); err != nil {
		return err
	}
	if err := c.send("AUTH TLS"); err != nil {
		return err
	}
	return c.reply("234")
}

func (c *startTLSConn) nntp() error {
	if err := c.reply("20"); err != nil {
		return err
	}
	if err := c.send("STARTTLS"); err != nil {
		return err
	}
	return c.reply("382")
}

func (c *startTLSConn) pop3() error {
	for _, step := range []string{"", "STLS"} {
		if step != "" {
			if err := c.send(step); err != nil {
				return err
			}
		}
		s, err := c.line()
		if err != nil {
			return err
		}
		if !strings.HasPrefix(s, "+OK") {
			return fmt.Errorf("unexpected reply %q", s)
		}
	}
	return nil
}

func (c *startTLSConn) imap() error {
	s, err := c.line()
	if err != nil {
		return err
	}
	if !strings.HasPrefix(s, "* OK") {
		return fmt.Errorf("unexpected greeting %q", s)
	}
	if err := c.send("a001 STARTTLS"); err != nil {
		return err
	}
	for i := 0; i < 1000; i++ {
		s, err := c.line()
		if err != nil {
			return err
		}
		if strings.HasPrefix(s, "a001 ") {
			if !strings.HasPrefix(s, "a001 OK") {
				return fmt.Errorf("unexpected reply %q", s)
			}
			return nil
		}
	}
	return errors.New("reply too long")
}

// sieve reads the capabilities, up to an OK line, then asks STARTTLS.
func (c *startTLSConn) sieve() error {
	for _, step := range []string{"", "STARTTLS"} {
		if step != "" {
			if err := c.send(step); err != nil {
				return err
			}
		}
		for i := 0; ; i++ {
			if i == 1000 {
				return errors.New("reply too long")
			}
			s, err := c.line()
			if err != nil {
				return err
			}
			if strings.HasPrefix(s, "OK") {
				break
			}
			if strings.HasPrefix(s, "NO") || strings.HasPrefix(s, "BYE") {
				return fmt.Errorf("unexpected reply %q", s)
			}
		}
	}
	return nil
}

// postgres sends the SSLRequest message.
func (c *startTLSConn) postgres() error {
	msg := make([]byte, 8)
	binary.BigEndian.PutUint32(msg[0:4], 8)
	binary.BigEndian.PutUint32(msg[4:8], 80877103)
	if _, err := c.conn.Write(msg); err != nil {
		return err
	}
	b, err := c.r.ReadByte()
	if err != nil {
		return err
	}
	if b != 'S' {
		return fmt.Errorf("the server refuses TLS (%q)", b)
	}
	return nil
}

// ldapStartTLS is the extended request of the StartTLS operation, message
// id 1.
var ldapStartTLS = []byte{0x30, 0x1d, 0x02, 0x01, 0x01, 0x77, 0x18, 0x80, 0x16,
	'1', '.', '3', '.', '6', '.', '1', '.', '4', '.', '1', '.', '1', '4', '6', '6', '.', '2', '0', '0', '3', '7'}

// ldap sends the StartTLS extended request, and reads the result code of
// the extended response.
func (c *startTLSConn) ldap() error {
	if _, err := c.conn.Write(ldapStartTLS); err != nil {
		return err
	}
	msg, err := readBER(c.r)
	if err != nil {
		return err
	}
	var env asn1.RawValue
	if _, err := asn1.Unmarshal(msg, &env); err != nil {
		return err
	}
	rest := env.Bytes
	var id int
	if rest, err = asn1.Unmarshal(rest, &id); err != nil {
		return err
	}
	var op asn1.RawValue
	if _, err := asn1.Unmarshal(rest, &op); err != nil {
		return err
	}
	if op.Class != asn1.ClassApplication || op.Tag != 24 {
		return fmt.Errorf("unexpected response, operation %d", op.Tag)
	}
	var code asn1.Enumerated
	if _, err := asn1.Unmarshal(op.Bytes, &code); err != nil {
		return err
	}
	if code != 0 {
		return fmt.Errorf("the server refuses TLS, result code %d", code)
	}
	return nil
}

// readBER reads one BER element of a definite length.
func readBER(r *bufio.Reader) ([]byte, error) {
	head := make([]byte, 2)
	if _, err := io.ReadFull(r, head); err != nil {
		return nil, err
	}
	n := int(head[1])
	if n&0x80 != 0 {
		k := n & 0x7f
		if k == 0 || k > 3 {
			return nil, errors.New("unsupported BER length")
		}
		lb := make([]byte, k)
		if _, err := io.ReadFull(r, lb); err != nil {
			return nil, err
		}
		head = append(head, lb...)
		n = 0
		for _, b := range lb {
			n = n<<8 | int(b)
		}
	}
	if n > 1<<20 {
		return nil, errors.New("BER element too large")
	}
	body := make([]byte, n)
	if _, err := io.ReadFull(r, body); err != nil {
		return nil, err
	}
	return append(head, body...), nil
}

// xmpp opens the stream, reads the features, and asks STARTTLS.
func (c *startTLSConn) xmpp(ns string) error {
	_, err := fmt.Fprintf(c.conn, "<?xml version='1.0'?><stream:stream to='%s' xmlns='%s' "+
		"xmlns:stream='http://etherx.jabber.org/streams' version='1.0'>", c.name, ns)
	if err != nil {
		return err
	}
	if _, err := c.until("</stream:features>"); err != nil {
		return err
	}
	if _, err := io.WriteString(c.conn, "<starttls xmlns='urn:ietf:params:xml:ns:xmpp-tls'/>"); err != nil {
		return err
	}
	s, err := c.until(">")
	if err != nil {
		return err
	}
	if !strings.Contains(s, "<proceed") {
		return fmt.Errorf("the server refuses TLS: %s", s)
	}
	return nil
}

// until reads up to the end of the marker.
func (c *startTLSConn) until(marker string) (string, error) {
	var b strings.Builder
	for b.Len() < 1<<16 {
		ch, err := c.r.ReadByte()
		if err != nil {
			return b.String(), err
		}
		b.WriteByte(ch)
		if strings.HasSuffix(b.String(), marker) {
			return b.String(), nil
		}
	}
	return b.String(), errors.New("reply too long")
}

// ParseCerts returns the DER certificates of PEM data, its CERTIFICATE and
// TRUSTED CERTIFICATE blocks, or of DER data: the first one, or all.
func ParseCerts(data []byte, all bool) ([][]byte, error) {
	var l [][]byte
	rest := data
	sawPEM := false
	for {
		var b *pem.Block
		b, rest = pem.Decode(rest)
		if b == nil {
			break
		}
		sawPEM = true
		if b.Type != "CERTIFICATE" && b.Type != "TRUSTED CERTIFICATE" && b.Type != "X509 CERTIFICATE" {
			continue
		}
		der, err := firstElement(b.Bytes)
		if err != nil {
			return nil, fmt.Errorf("certificate %d: %w", len(l)+1, err)
		}
		l = append(l, der)
		if !all {
			return l, nil
		}
	}
	if len(l) > 0 {
		return l, nil
	}
	if sawPEM || bytes.Contains(data, []byte("-----BEGIN")) {
		return nil, errors.New("no certificate")
	}
	der, err := firstElement(data)
	if err != nil {
		return nil, errors.New("no certificate, PEM nor DER")
	}
	return [][]byte{der}, nil
}

// firstElement returns the first DER element of b: a certificate, the
// auxiliary trust settings of a TRUSTED CERTIFICATE after it dropped.
func firstElement(b []byte) ([]byte, error) {
	var raw asn1.RawValue
	if _, err := asn1.Unmarshal(b, &raw); err != nil {
		return nil, err
	}
	if raw.Class != asn1.ClassUniversal || raw.Tag != asn1.TagSequence {
		return nil, errors.New("not a certificate")
	}
	return raw.FullBytes, nil
}

// The names of the signature algorithms, as openssl prints them, by OID.
var sigAlgNames = map[string]string{
	"1.2.840.113549.1.1.2":   "md2WithRSAEncryption",
	"1.2.840.113549.1.1.4":   "md5WithRSAEncryption",
	"1.2.840.113549.1.1.5":   "sha1WithRSAEncryption",
	"1.2.840.113549.1.1.14":  "sha224WithRSAEncryption",
	"1.2.840.113549.1.1.11":  "sha256WithRSAEncryption",
	"1.2.840.113549.1.1.12":  "sha384WithRSAEncryption",
	"1.2.840.113549.1.1.13":  "sha512WithRSAEncryption",
	"1.2.840.113549.1.1.10":  "rsassaPss",
	"1.2.840.10045.4.1":      "ecdsa-with-SHA1",
	"1.2.840.10045.4.3.1":    "ecdsa-with-SHA224",
	"1.2.840.10045.4.3.2":    "ecdsa-with-SHA256",
	"1.2.840.10045.4.3.3":    "ecdsa-with-SHA384",
	"1.2.840.10045.4.3.4":    "ecdsa-with-SHA512",
	"1.2.840.10040.4.3":      "dsaWithSHA1",
	"2.16.840.1.101.3.4.3.1": "dsa_with_SHA224",
	"2.16.840.1.101.3.4.3.2": "dsa_with_SHA256",
	"1.3.101.112":            "ED25519",
	"1.3.101.113":            "ED448",
	"1.2.156.10197.1.501":    "SM2-with-SM3",
}

// The key types of the public key algorithms Go does not parse, by OID.
var keyAlgs = map[string]struct {
	typ  string
	bits int
}{
	"1.3.101.113": {"ed448", 448},
	"1.3.101.110": {"x25519", 256},
	"1.3.101.111": {"x448", 448},
}

// certificate is the outer structure of a certificate.
type certificate struct {
	TBS       asn1.RawValue
	SigAlg    pkix.AlgorithmIdentifier
	Signature asn1.BitString
}

// CertInfo returns what a class knows of a certificate, a table of the
// tls module.
func CertInfo(der []byte) (map[string]any, error) {
	c, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, err
	}
	var outer certificate
	if _, err := asn1.Unmarshal(der, &outer); err != nil {
		return nil, err
	}
	sigOID := outer.SigAlg.Algorithm.String()
	sigName := sigAlgNames[sigOID]
	if sigName == "" {
		sigName = sigOID
	}
	fp := sha256.Sum256(der)
	m := map[string]any{
		"subject":                c.Subject.String(),
		"issuer":                 c.Issuer.String(),
		"not_before":             c.NotBefore.Unix(),
		"not_after":              c.NotAfter.Unix(),
		"not_before_date":        c.NotBefore.UTC().Format("2006-01-02 15:04:05 UTC"),
		"not_after_date":         c.NotAfter.UTC().Format("2006-01-02 15:04:05 UTC"),
		"serial":                 strings.ToUpper(c.SerialNumber.Text(16)),
		"version":                c.Version,
		"signature_algorithm":    sigName,
		"signature_algorithm_go": c.SignatureAlgorithm.String(),
		"is_ca":                  c.BasicConstraintsValid && c.IsCA,
		"fingerprint_sha256":     hex.EncodeToString(fp[:]),
		"subject_key_id":         strings.ToUpper(hex.EncodeToString(c.SubjectKeyId)),
		"authority_key_id":       strings.ToUpper(hex.EncodeToString(c.AuthorityKeyId)),
	}
	if c.SignatureAlgorithm == x509.UnknownSignatureAlgorithm {
		m["signature_algorithm_go"] = sigName
	}
	switch k := c.PublicKey.(type) {
	case *rsa.PublicKey:
		m["key_type"], m["key_bits"] = "rsa", k.N.BitLen()
	case *ecdsa.PublicKey:
		m["key_type"], m["key_bits"], m["curve"] = "ec", k.Curve.Params().BitSize, k.Curve.Params().Name
	case ed25519.PublicKey:
		m["key_type"], m["key_bits"] = "ed25519", 256
	case *dsa.PublicKey:
		m["key_type"], m["key_bits"] = "dsa", k.P.BitLen()
	default:
		var spki struct {
			Algorithm pkix.AlgorithmIdentifier
			Key       asn1.BitString
		}
		if _, err := asn1.Unmarshal(c.RawSubjectPublicKeyInfo, &spki); err == nil {
			oid := spki.Algorithm.Algorithm.String()
			if ka, ok := keyAlgs[oid]; ok {
				m["key_type"], m["key_bits"] = ka.typ, ka.bits
			} else {
				m["key_type"] = oid
			}
		}
	}
	m["dns_names"] = stringsAny(c.DNSNames)
	ips := make([]any, 0, len(c.IPAddresses))
	for _, ip := range c.IPAddresses {
		ips = append(ips, ip.String())
	}
	m["ip_addresses"] = ips
	m["emails"] = stringsAny(c.EmailAddresses)
	uris := make([]any, 0, len(c.URIs))
	for _, u := range c.URIs {
		uris = append(uris, u.String())
	}
	m["uris"] = uris
	m["self_issued"] = bytes.Equal(c.RawSubject, c.RawIssuer)
	m["self_signed"] = bytes.Equal(c.RawSubject, c.RawIssuer) && selfSigned(c)
	return m, nil
}

// selfSigned returns whether the certificate is signed by its own key.
// The signatures Go refuses as insecure (SHA1, MD5) are verified here;
// those it can't verify at all count by the key identifiers.
func selfSigned(c *x509.Certificate) bool {
	err := c.CheckSignature(c.SignatureAlgorithm, c.RawTBSCertificate, c.Signature)
	if err == nil {
		return true
	}
	var h crypto.Hash
	var sum []byte
	switch c.SignatureAlgorithm {
	case x509.SHA1WithRSA, x509.ECDSAWithSHA1:
		s := sha1.Sum(c.RawTBSCertificate)
		h, sum = crypto.SHA1, s[:]
	case x509.MD5WithRSA:
		s := md5.Sum(c.RawTBSCertificate)
		h, sum = crypto.MD5, s[:]
	}
	if sum != nil {
		switch k := c.PublicKey.(type) {
		case *rsa.PublicKey:
			return rsa.VerifyPKCS1v15(k, h, sum, c.Signature) == nil
		case *ecdsa.PublicKey:
			return ecdsa.VerifyASN1(k, sum, c.Signature)
		}
	}
	if errors.Is(err, rsa.ErrVerification) || err.Error() == "x509: ECDSA verification failure" ||
		err.Error() == "x509: Ed25519 verification failure" {
		return false
	}
	// an algorithm or a key size Go does not verify
	if len(c.SubjectKeyId) > 0 && len(c.AuthorityKeyId) > 0 {
		return bytes.Equal(c.SubjectKeyId, c.AuthorityKeyId)
	}
	return true
}

// certTables returns the tables of the DER certificates.
func certTables(L *lua.LState, ders [][]byte) (lua.LValue, error) {
	t := L.NewTable()
	for i, der := range ders {
		m, err := CertInfo(der)
		if err != nil {
			return nil, fmt.Errorf("certificate %d: %w", i+1, err)
		}
		t.Append(ToLua(L, m))
	}
	return t, nil
}

func (r *run) tlsModule() *lua.LTable {
	L, h := r.L, r.e.Host
	all := func(L *lua.LState, n int) bool {
		if opts := L.OptTable(n, nil); opts != nil {
			return lua.LVAsBool(opts.RawGetString("all"))
		}
		return false
	}
	parse := func(L *lua.LState, data []byte, all bool) int {
		ders, err := ParseCerts(data, all)
		if err != nil {
			return pushErr(L, err)
		}
		t, err := certTables(L, ders)
		if err != nil {
			return pushErr(L, err)
		}
		L.Push(t)
		return 1
	}
	return L.SetFuncs(L.NewTable(), map[string]lua.LGFunction{
		// tls.cert_file(path [, {all=}]): the certificates of a PEM file
		// (the first one, or all) or of a DER file, a list of tables, or
		// nil and the error. A certificate table: subject, issuer (RFC
		// 2253), not_before, not_after (unix seconds), not_before_date,
		// not_after_date ("2006-01-02 15:04:05 UTC"), serial, version,
		// key_type (rsa, ec, ed25519, ed448, dsa...), key_bits, curve,
		// signature_algorithm (openssl name, as sha256WithRSAEncryption),
		// signature_algorithm_go (Go name, as SHA256-RSA), dns_names,
		// ip_addresses, emails, uris, is_ca, self_issued, self_signed
		// (signed by its own key), fingerprint_sha256, subject_key_id,
		// authority_key_id.
		"cert_file": func(L *lua.LState) int {
			p := L.CheckString(1)
			if st, err := h.Stat(p); err == nil && st.Size > maxCertFile {
				return pushErr(L, fmt.Errorf("%s: larger than %d bytes", p, maxCertFile))
			}
			b, err := h.ReadFile(p)
			if err != nil {
				return pushErr(L, err)
			}
			return parse(L, b, all(L, 2))
		},
		// tls.cert_data(data [, {all=}]): the same, of PEM or DER data
		"cert_data": func(L *lua.LState) int {
			return parse(L, []byte(L.CheckString(1)), all(L, 2))
		},
		// tls.cert_server(host, port [, {servername=, starttls=,
		// timeout=, verify=}]): {certs, verified, verify_error,
		// version, cipher_suite} of the certificates the server
		// presents, the leaf first, or nil and the error
		"cert_server": func(L *lua.LState) int {
			req := TLSRequest{Host: L.CheckString(1), Port: L.CheckInt(2)}
			if opts := L.OptTable(3, nil); opts != nil {
				req.ServerName = luaString(opts.RawGetString("servername"))
				req.StartTLS = luaString(opts.RawGetString("starttls"))
				req.Verify = lua.LVAsBool(opts.RawGetString("verify"))
				if t, ok := opts.RawGetString("timeout").(lua.LNumber); ok {
					req.Timeout = time.Duration(float64(t) * float64(time.Second))
				}
			}
			if req.Port < 1 || req.Port > 65535 {
				L.ArgError(2, "port out of range")
			}
			if req.StartTLS != "" {
				if _, ok := StartTLSProtocols[req.StartTLS]; !ok {
					return pushErr(L, fmt.Errorf("unsupported starttls %s", req.StartTLS))
				}
			}
			res, err := h.DialTLS(r.ctx, req)
			if err != nil {
				return pushErr(L, err)
			}
			certs, err := certTables(L, res.Certs)
			if err != nil {
				return pushErr(L, err)
			}
			t := L.NewTable()
			t.RawSetString("certs", certs)
			if req.Verify {
				t.RawSetString("verified", lua.LBool(res.Verified))
				t.RawSetString("verify_error", lua.LString(res.VerifyError))
			}
			t.RawSetString("version", lua.LString(res.Version))
			t.RawSetString("cipher_suite", lua.LString(res.CipherSuite))
			L.Push(t)
			return 1
		},
	})
}
