package main

import (
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// normalizeTarget turns whatever the user typed (bare hostname, host:port,
// or a full URL) into an SNI hostname and a dialable address.
func normalizeTarget(raw, defaultPort string) (host, addr string, err error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return "", "", fmt.Errorf("empty target")
	}

	if strings.Contains(s, "://") {
		u, perr := url.Parse(s)
		if perr != nil {
			return "", "", perr
		}
		host = u.Hostname()
		if host == "" {
			return "", "", fmt.Errorf("could not parse host from %q", raw)
		}
		p := u.Port()
		if p == "" {
			p = defaultPort
		}
		return host, net.JoinHostPort(host, p), nil
	}

	h, p, serr := net.SplitHostPort(s)
	if serr != nil {
		h = s
		p = defaultPort
	}
	return h, net.JoinHostPort(h, p), nil
}

func (c *crlCache) get(crlURL string, timeout time.Duration) (*x509.RevocationList, error) {
	c.mu.Lock()
	if rl, ok := c.m[crlURL]; ok {
		c.mu.Unlock()
		return rl, nil
	}
	c.mu.Unlock()

	client := &http.Client{Timeout: timeout}
	resp, err := client.Get(crlURL)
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
	c.m[crlURL] = rl
	c.mu.Unlock()
	return rl, nil
}

// fetchChain does the TLS handshake and returns the peer's certificate chain.
// By default it does NOT enforce chain validation (strict=false), because the
// whole point of this tool is to inspect and CRL-check certs that may well be
// expired, self-signed, or otherwise "invalid" by normal Go verification -
// we want the cert regardless of that, and we do our own revocation check.
// Pass -strict to require a normally-valid chain before proceeding.
func fetchChain(host, addr string, timeout time.Duration, strict bool) ([]*x509.Certificate, error) {
	d := &net.Dialer{Timeout: timeout}
	conf := &tls.Config{
		ServerName:         host,
		InsecureSkipVerify: !strict,
	}
	conn, err := tls.DialWithDialer(d, "tcp", addr, conf)
	if err != nil {
		return nil, err
	}
	defer conn.Close()

	state := conn.ConnectionState()
	if len(state.PeerCertificates) == 0 {
		return nil, fmt.Errorf("server presented no certificates")
	}
	return state.PeerCertificates, nil
}

func checkTarget(raw, defaultPort string, timeout time.Duration, strict bool, cache *crlCache) Result {
	r := Result{Target: raw}

	host, addr, err := normalizeTarget(raw, defaultPort)
	if err != nil {
		r.Error = err
		return r
	}
	r.Host = host

	chain, err := fetchChain(host, addr, timeout, strict)
	if err != nil {
		r.Error = fmt.Errorf("TLS handshake: %w", err)
		return r
	}

	leaf := chain[0]
	r.Subject = leaf.Subject.String()
	r.Issuer = leaf.Issuer.String()
	r.SerialHex = fmt.Sprintf("%x", leaf.SerialNumber)
	r.NotBefore = leaf.NotBefore
	r.NotAfter = leaf.NotAfter
	r.CRLURLs = leaf.CRLDistributionPoints

	if time.Now().After(leaf.NotAfter) {
		r.Note = addNote(r.Note, "certificate expired")
	}

	if len(leaf.CRLDistributionPoints) == 0 {
		r.Note = addNote(r.Note, "no CRL distribution point in certificate")
		return r
	}

	// try to find the issuing cert in the chain so we can verify the CRL's signature
	var issuerCert *x509.Certificate
	for _, c := range chain[1:] {
		if c.Subject.String() == leaf.Issuer.String() {
			issuerCert = c
			break
		}
	}

	var lastErr error
	for _, crlURL := range leaf.CRLDistributionPoints {
		rl, ferr := cache.get(crlURL, timeout)
		if ferr != nil {
			lastErr = ferr
			continue
		}

		if issuerCert != nil {
			if verr := rl.CheckSignatureFrom(issuerCert); verr != nil {
				r.Note = addNote(r.Note, fmt.Sprintf("CRL signature unverified (%v)", verr))
			}
		} else {
			r.Note = addNote(r.Note, "issuer cert not in chain, CRL signature not verified")
		}

		r.CRLChecked = true
		for _, rc := range rl.RevokedCertificateEntries {
			if rc.SerialNumber.Cmp(leaf.SerialNumber) == 0 {
				r.Revoked = true
				r.RevokedAt = rc.RevocationTime
				return r
			}
		}
		// got a usable CRL and the cert wasn't listed - done, no need to try other URLs
		return r
	}

	if !r.CRLChecked && lastErr != nil {
		r.Note = addNote(r.Note, lastErr.Error())
	}
	return r
}

func addNote(existing, add string) string {
	if existing == "" {
		return add
	}
	return existing + "; " + add
}
