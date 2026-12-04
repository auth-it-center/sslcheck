package main

import (
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"io"
	"net/http"
	"sync"
	"time"
)

// CRLCache avoids re-downloading and re-parsing the same CRL for every
// target that happens to share a CA (very common in practice).
type CRLCache struct {
	mu sync.Mutex
	m  map[string]*x509.RevocationList
}

func (c *CRLCache) Get(url string, timeout time.Duration) (*x509.RevocationList, error) {
	c.mu.Lock()
	if rl, ok := c.m[url]; ok {
		c.mu.Unlock()
		return rl, nil
	}
	c.mu.Unlock()

	client := &http.Client{Timeout: timeout}
	resp, err := client.Get(url)
	if err != nil {
		return nil, fmt.Errorf("fetching CRL: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("fetching CRL: http %d", resp.StatusCode)
	}
	data, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, fmt.Errorf("reading CRL body: %w", err)
	}

	// CRLs are usually DER, but some CAs publish PEM. Handle either.
	if block, _ := pem.Decode(data); block != nil {
		data = block.Bytes
	}

	rl, err := x509.ParseRevocationList(data)
	if err != nil {
		return nil, fmt.Errorf("parsing CRL: %w", err)
	}

	c.mu.Lock()
	c.m[url] = rl
	c.mu.Unlock()
	return rl, nil
}

type TargetOptions struct {
	Port     string
	Timeout  time.Duration
	Strict   bool
	StartTLS bool

	Cache *CRLCache
}

func NewTargetOptions(port string, timeout time.Duration, strict, starttls bool) *TargetOptions {
	cache := newCRLCache()
	return &TargetOptions{
		Port:     port,
		Timeout:  timeout,
		Strict:   strict,
		StartTLS: starttls,
		Cache:    cache,
	}
}

// PrintOptions tracks which optional certificate fields the user asked
// for via -subject/-issuer/-serial/-san/-startdate/-enddate, mirroring
// openssl x509's flags of the same names. Without -noout these append extra
// columns to the default table; with -noout they're the only thing printed
// (see printFields).
type PrintOptions struct {
	subject     bool
	issuer      bool
	serial      bool
	san         bool
	startDate   bool
	endDate     bool
	status      bool
	note        bool
	pq          bool
	revokedOnly bool
	json        bool
	noout       bool
	host        bool
}

// Result holds everything discovered (or failed to be discovered) for a single target.
type Result struct {
	Target     string
	Host       string `header:"Host" option:"host"`
	Error      error
	Subject    string
	Issuer     string
	SerialHex  string
	SANs       []string
	NotBefore  time.Time
	NotAfter   time.Time
	CRLURLs    []string
	CRLChecked bool
	Revoked    bool
	RevokedAt  time.Time
	Note       string

	// Post-quantum readiness. TLSVersion/KEXGroup/PQKEX are only set for
	// network targets (HasHandshake), since a cert file has no handshake.
	HasHandshake bool
	TLSVersion   string
	KEXGroup     string
	PQKEX        bool
	SigAlg       string
	PQSig        bool
}

func newCRLCache() *CRLCache {
	return &CRLCache{m: make(map[string]*x509.RevocationList)}
}
