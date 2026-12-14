package certs

import (
	"context"
	"io"
	"log/slog"
	"testing"
	"time"
)

func testACME(names map[string]*nameState) *ACME {
	return &ACME{names: names, log: slog.New(slog.NewTextHandler(io.Discard, nil)), now: time.Now}
}

// A new certificate counts only once handshakes can get it. CertMagic
// reports it obtained before it caches it, and server status in that gap
// once said all was well while handshakes failed.
func TestNewCertificateCountsOnceCached(t *testing.T) {
	ctx := context.Background()
	a := testACME(map[string]*nameState{"app1.example.com": {err: "an earlier failure"}})

	a.onEvent(ctx, "cert_obtained", map[string]any{"identifier": "app1.example.com"})
	p := a.Problems()
	if len(p) != 1 || p[0].HasCert || p[0].Error != "" {
		t.Fatalf("obtained, not yet cached: %+v; want one problem with no certificate and no error", p)
	}

	a.onEvent(ctx, "cached_managed_cert", map[string]any{"sans": []string{"app1.example.com"}})
	if p := a.Problems(); len(p) != 0 {
		t.Fatalf("cached: %+v; want no problems", p)
	}
}

// A renewal replaces the served certificate without a cached event; the
// old one serves meanwhile, so the name never lacks one.
func TestRenewalClearsFailure(t *testing.T) {
	a := testACME(map[string]*nameState{"app1.example.com": {hasCert: true, err: "renewal failed"}})
	a.onEvent(context.Background(), "cert_obtained", map[string]any{"identifier": "app1.example.com", "renewal": true})
	if p := a.Problems(); len(p) != 0 {
		t.Fatalf("after a renewal: %+v; want no problems", p)
	}
}
