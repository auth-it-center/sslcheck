package main

import (
	"crypto/x509"
	"sync"
	"time"
)

// crlCache avoids re-downloading and re-parsing the same CRL for every
// target that happens to share a CA (very common in practice).
type crlCache struct {
	mu sync.Mutex
	m  map[string]*x509.RevocationList
}

// Result holds everything discovered (or failed to be discovered) for a single target.
type Result struct {
	Target     string
	Host       string
	Error      error
	Subject    string
	Issuer     string
	SerialHex  string
	NotBefore  time.Time
	NotAfter   time.Time
	CRLURLs    []string
	CRLChecked bool
	Revoked    bool
	RevokedAt  time.Time
	Note       string
}

func newCRLCache() *crlCache {
	return &crlCache{m: make(map[string]*x509.RevocationList)}
}
