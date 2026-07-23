package main

import (
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"net"
	"net/url"
	"strings"
	"time"
)

// normalizeTarget turns whatever the user typed (bare hostname, host:port,
// or a full URL) into an SNI hostname and a dialable address.
func normalizeTarget(raw, defaultPort string) (host, addr, proto string, err error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		err = fmt.Errorf("empty target")
		return
	}

	// A trailing ":starttls"/":tls" is an explicit per-target protocol
	// override. Checked by value, not by colon count - a count-based
	// heuristic can't tell a real port number (e.g. "ldap://host:389")
	// apart from a protocol suffix, since both look like "one more
	// colon-separated segment."
	if parts := strings.Split(s, ":"); len(parts) >= 2 {
		switch last := parts[len(parts)-1]; last {
		case "starttls", "tls":
			proto = last
			s = strings.TrimSuffix(s, ":"+proto)
		}
	}

	var url *url.URL

	if strings.Contains(s, "://") {
		url, err = url.Parse(s)
		if err != nil {
			return
		}
		host = url.Hostname()
		if host == "" {
			err = fmt.Errorf("could not parse host from %q", raw)
			return
		}
		p := url.Port()
		if p == "" {
			p = defaultPort
		}
		addr = net.JoinHostPort(host, p)
		return
	}

	h, p, serr := net.SplitHostPort(s)
	if serr != nil {
		h = s
		p = defaultPort
	}
	host = h
	addr = net.JoinHostPort(h, p)
	return
}

// fetchChain does the TLS handshake and returns the peer's certificate chain.
// By default it does NOT enforce chain validation (strict=false), because the
// whole point of this tool is to inspect and CRL-check certs that may well be
// expired, self-signed, or otherwise "invalid" by normal Go verification -
// we want the cert regardless of that, and we do our own revocation check.
// Pass -strict to require a normally-valid chain before proceeding.
func fetchChain(host, addr, proto string, opts *TargetOptions) ([]*x509.Certificate, error) {
	d := &net.Dialer{Timeout: opts.Timeout}
	conf := &tls.Config{
		ServerName:         host,
		InsecureSkipVerify: !opts.Strict,
	}

	var tlsConn *tls.Conn
	if proto != "tls" && (opts.StartTLS || proto == "starttls") {

		conn, err := d.Dial("tcp", addr)
		if err != nil {
			return nil, err
		}
		defer conn.Close()
		conn.SetDeadline(time.Now().Add(opts.Timeout))

		if err := startTLS(conn, addr); err != nil {
			return nil, fmt.Errorf("starttls: %w", err)
		}
		tlsConn = tls.Client(conn, conf)
		if err := tlsConn.Handshake(); err != nil {
			return nil, err
		}
	} else {
		var err error
		tlsConn, err = tls.DialWithDialer(d, "tcp", addr, conf)
		if err != nil {
			return nil, err
		}
	}
	defer tlsConn.Close()

	state := tlsConn.ConnectionState()
	if len(state.PeerCertificates) == 0 {
		return nil, fmt.Errorf("server presented no certificates")
	}
	return state.PeerCertificates, nil
}

func checkTarget(raw string, opts *TargetOptions) Result {
	r := Result{Target: raw}

	host, addr, proto, err := normalizeTarget(raw, opts.Port)
	if err != nil {
		r.Error = err
		return r
	}
	r.Host = host

	chain, err := fetchChain(host, addr, proto, opts)
	if err != nil {
		r.Error = fmt.Errorf("TLS handshake: %w", err)
		return r
	}

	return evaluateChain(r, chain, opts)
}

// checkCertFile validates a certificate read from a local file instead of
// one fetched over the network, but otherwise runs the same CRL check as
// checkTarget.
func checkCertFile(path string, opts *TargetOptions) Result {
	r := Result{Target: path}

	chain, err := loadCertChain(path)
	if err != nil {
		r.Error = fmt.Errorf("loading certificate: %w", err)
		return r
	}

	return evaluateChain(r, chain, opts)
}

func evaluateChain(r Result, chain []*x509.Certificate, opts *TargetOptions) Result {
	leaf := chain[0]
	r.Subject = leaf.Subject.String()
	r.Issuer = leaf.Issuer.String()
	r.SerialHex = fmt.Sprintf("%x", leaf.SerialNumber)
	r.SANs = leaf.DNSNames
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
		rl, ferr := opts.Cache.Get(crlURL, opts.Timeout)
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
