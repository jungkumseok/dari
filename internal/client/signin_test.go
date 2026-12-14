package client

import (
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"io"
	"log/slog"
	"math/big"
	"testing"
	"time"

	"github.com/hashicorp/yamux"

	"github.com/jungkumseok/dari/internal/proto"
)

// refusingServer answers every sign-in's proof with an error and closes
// the connection at once, as the real server does.
func refusingServer(t *testing.T) (addr string, roots *x509.CertPool) {
	t.Helper()
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "server.test"},
		DNSNames:     []string{"server.test"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, _ := x509.ParseCertificate(der)
	roots = x509.NewCertPool()
	roots.AddCert(cert)
	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{
		Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}},
		NextProtos:   []string{proto.ALPN},
		MinVersion:   tls.VersionTLS13,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				mux, err := yamux.Server(c, proto.MuxConfig(nil))
				if err != nil {
					c.Close()
					return
				}
				defer mux.Close()
				st, err := mux.AcceptStream()
				if err != nil {
					return
				}
				dec, enc := proto.NewDecoder(st), proto.NewEncoder(st)
				if _, err := dec.Expect(proto.TypeHello); err != nil {
					return
				}
				enc.Send(&proto.Message{Type: proto.TypeChallenge, Nonce: proto.EncodeBytes(proto.NewNonce())})
				if _, err := dec.Expect(proto.TypeProof); err != nil {
					return
				}
				enc.Send(proto.ErrorMessage(proto.ErrClientInUse, "Another machine is signed in as this client. Retrying."))
			}()
		}
	}()
	return ln.Addr().String(), roots
}

// A refusal that arrives as the server closes the connection is reported
// as the refusal, whichever the client notices first. It once came back
// as "session shutdown" now and then, which hid the reason and skipped the
// longer wait that some refusals call for.
func TestRefusalBeforeClose(t *testing.T) {
	addr, roots := refusingServer(t)
	_, key, _ := ed25519.GenerateKey(rand.Reader)
	c, err := New(Config{
		Server: addr, ServerName: "server.test", RootCAs: roots,
		ClientID: "k7f2q9", Key: key,
		Logger: slog.New(slog.NewTextHandler(io.Discard, nil)),
	})
	if err != nil {
		t.Fatal(err)
	}
	for i := range 1000 {
		_, err := c.signIn(context.Background(), "")
		var re *proto.RemoteError
		if !errors.As(err, &re) || re.Code != proto.ErrClientInUse {
			t.Fatalf("sign-in %d: %v, want the server's refusal", i+1, err)
		}
	}
}
