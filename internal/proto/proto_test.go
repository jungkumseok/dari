package proto

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"math/big"
	"net"
	"strings"
	"testing"
	"time"
)

func TestCheckName(t *testing.T) {
	good := []string{"a", "app1", "my-app", "0", strings.Repeat("a", 40)}
	bad := []string{"", "-app", "app-", "App", "app_1", "app.1", strings.Repeat("a", 41), "www", "admin", "api", "dashboard"}
	for _, n := range good {
		if err := CheckName(n); err != nil {
			t.Errorf("CheckName(%q) = %v, want nil", n, err)
		}
	}
	for _, n := range bad {
		if CheckName(n) == nil {
			t.Errorf("CheckName(%q) = nil, want an error", n)
		}
	}
}

func TestMessages(t *testing.T) {
	var buf bytes.Buffer
	enc := NewEncoder(&buf)
	msgs := []*Message{
		{Type: TypeHello, ClientID: "k7f2q9", Instance: "b1f0", Version: "0.1.0"},
		{Type: TypeTunnels, Tunnels: []TunnelInfo{}},
		{Type: TypeTunnels, Tunnels: []TunnelInfo{{Name: "app1", Kind: KindWeb, Address: "https://app1.tunnel.example.com", Enabled: true}}},
		ErrorMessage(ErrClientDisabled, "The admin has disabled this client."),
	}
	for _, m := range msgs {
		if err := enc.Send(m); err != nil {
			t.Fatal(err)
		}
	}
	lines := strings.Split(strings.TrimSuffix(buf.String(), "\n"), "\n")
	if lines[1] != `{"type":"tunnels","tunnels":[]}` {
		t.Errorf("an empty list is sent as %s", lines[1])
	}
	if strings.Contains(lines[0], "tunnels") {
		t.Errorf("hello carries a tunnels field: %s", lines[0])
	}

	// Unknown fields are ignored.
	buf.WriteString(`{"type":"state","name":"app1","state":"live","future_field":42}` + "\n")
	dec := NewDecoder(&buf)
	for i := range msgs {
		m, err := dec.Next()
		if err != nil || m.Type != msgs[i].Type {
			t.Fatalf("message %d: %+v, %v", i, m, err)
		}
	}
	if m, err := dec.Next(); err != nil || m.State != StateLive {
		t.Fatalf("message with an unknown field: %+v, %v", m, err)
	}
}

func TestMessageTooLong(t *testing.T) {
	m := &Message{Type: TypeError, Message: strings.Repeat("x", MaxMessageSize)}
	if err := NewEncoder(&bytes.Buffer{}).Send(m); err != ErrMessageTooLong {
		t.Errorf("sending: %v, want ErrMessageTooLong", err)
	}
	line := `{"type":"error","message":"` + strings.Repeat("x", MaxMessageSize) + `"}` + "\n"
	if _, err := NewDecoder(strings.NewReader(line)).Next(); err != ErrMessageTooLong {
		t.Errorf("receiving: %v, want ErrMessageTooLong", err)
	}
}

// The tunnels message has room for 32 tunnels with long names.
func TestTunnelsFit(t *testing.T) {
	list := make([]TunnelInfo, MaxTunnelsPerClient)
	for i := range list {
		name := strings.Repeat("a", MaxNameLength)
		list[i] = TunnelInfo{Name: name, Kind: KindPassthrough, Address: "https://" + name + "." + strings.Repeat("d", 200) + ":65535", Enabled: true}
	}
	if err := NewEncoder(&bytes.Buffer{}).Send(&Message{Type: TypeTunnels, Tunnels: list}); err != nil {
		t.Fatal(err)
	}
}

func TestStreamHeader(t *testing.T) {
	var buf bytes.Buffer
	if err := WriteStreamHeader(&buf, "app1"); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(buf.Bytes(), []byte("\x04app1")) {
		t.Fatalf("header is %q", buf.Bytes())
	}
	buf.WriteString("rest")
	name, err := ReadStreamHeader(&buf)
	if err != nil || name != "app1" || buf.String() != "rest" {
		t.Fatalf("read %q, %v, left %q", name, err, buf.String())
	}
	if StatusError(StatusNothingListening) != ErrNothingListening || StatusError(StatusNoApp) != ErrNoApp || StatusError(StatusConnected) != nil {
		t.Fatal("status bytes map to the wrong errors")
	}
}

// tlsPair returns the client and server state of one TLS 1.3 connection.
func tlsPair(t *testing.T, cert tls.Certificate, pool *x509.CertPool) (client, server tls.ConnectionState) {
	t.Helper()
	a, b := net.Pipe()
	defer a.Close()
	defer b.Close()
	done := make(chan tls.ConnectionState)
	go func() {
		s := tls.Server(b, &tls.Config{Certificates: []tls.Certificate{cert}, NextProtos: []string{ALPN}})
		s.Handshake()
		done <- s.ConnectionState()
	}()
	c := tls.Client(a, &tls.Config{ServerName: "tunnel.example.com", RootCAs: pool, NextProtos: []string{ALPN}, MinVersion: tls.VersionTLS13})
	if err := c.Handshake(); err != nil {
		t.Fatal(err)
	}
	return c.ConnectionState(), <-done
}

// A signature made on one connection verifies there and nowhere else.
func TestSignatureBoundToConnection(t *testing.T) {
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), DNSNames: []string{"tunnel.example.com"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
	}
	der, _ := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	leaf, _ := x509.ParseCertificate(der)
	pool := x509.NewCertPool()
	pool.AddCert(leaf)
	cert := tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}

	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	nonce := NewNonce()
	c1, s1 := tlsPair(t, cert, pool)
	_, s2 := tlsPair(t, cert, pool)

	sig, err := Sign(priv, c1, nonce)
	if err != nil {
		t.Fatal(err)
	}
	if !Verify(pub, s1, nonce, sig) {
		t.Fatal("signature rejected on its own connection")
	}
	if Verify(pub, s2, nonce, sig) {
		t.Fatal("signature accepted on another connection")
	}
	if Verify(pub, s1, NewNonce(), sig) {
		t.Fatal("signature accepted with another nonce")
	}
	other, _, _ := ed25519.GenerateKey(rand.Reader)
	if Verify(other, s1, nonce, sig) {
		t.Fatal("signature accepted for another key")
	}
}

func TestJoinCode(t *testing.T) {
	id := NewClientID()
	if err := CheckClientID(id); err != nil {
		t.Fatalf("NewClientID gave %q: %v", id, err)
	}
	code := NewJoinCode(id)
	got, err := ParseJoinCode(code)
	if err != nil || got != id {
		t.Fatalf("ParseJoinCode(%q) = %q, %v", code, got, err)
	}
	if NewJoinCode(id) == code {
		t.Fatal("two join codes are the same")
	}
	hash := HashJoinCode(code)
	if !JoinCodeMatches(code, hash) || JoinCodeMatches(NewJoinCode(id), hash) {
		t.Fatal("JoinCodeMatches is wrong")
	}
	for _, bad := range []string{"", "dari_", "dari_" + id, "dari_" + id + "_short", "x" + code[1:], code + "0", strings.Replace(code, "_", "-", 1)} {
		if _, err := ParseJoinCode(bad); err == nil {
			t.Errorf("ParseJoinCode(%q) accepted it", bad)
		}
	}
}
