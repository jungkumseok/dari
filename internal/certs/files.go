// Package certs provides the server's certificates: from Let's Encrypt
// through CertMagic, or from files (for tests, or an admin's own
// certificate).
package certs

import (
	"crypto/tls"
	"crypto/x509"
	"fmt"
)

// Files serves one certificate, read from files or given directly. It must
// cover the server's name and, for web tunnels, the wildcard below it.
type Files struct {
	cert *tls.Certificate
}

// LoadFiles reads a PEM certificate chain and its key.
func LoadFiles(certFile, keyFile string) (*Files, error) {
	c, err := tls.LoadX509KeyPair(certFile, keyFile)
	if err != nil {
		return nil, err
	}
	return NewStatic(c)
}

// NewStatic serves the given certificate.
func NewStatic(c tls.Certificate) (*Files, error) {
	if c.Leaf == nil {
		if len(c.Certificate) == 0 {
			return nil, fmt.Errorf("empty certificate")
		}
		leaf, err := x509.ParseCertificate(c.Certificate[0])
		if err != nil {
			return nil, err
		}
		c.Leaf = leaf
	}
	return &Files{cert: &c}, nil
}

// GetCertificate returns the certificate if it covers the name asked for.
func (f *Files) GetCertificate(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
	if err := f.cert.Leaf.VerifyHostname(hello.ServerName); err != nil {
		return nil, err
	}
	return f.cert, nil
}
