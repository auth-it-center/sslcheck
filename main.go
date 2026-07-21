package main

import (
	"flag"
	"fmt"
	"os"
	"strings"
	"sync"
	"time"
)

var (
	timeout     *time.Duration
	concurrency *int
	jsonOut     *bool
	strict      *bool
	port        *string
	starttls    *bool
	file        string
	noout       *bool
	fSubject    *bool
	fIssuer     *bool
	fSerial     *bool
	fSAN        *bool
	fStartDate  *bool
	fEndDate    *bool
	revoked     *bool
	args        []string
)

func init() {
	timeout = flag.Duration("timeout", 8*time.Second, "per-connection / CRL-fetch timeout")
	concurrency = flag.Int("c", 10, "number of concurrent workers")
	jsonOut = flag.Bool("json", false, "output JSON instead of a table")
	strict = flag.Bool("strict", false, "require a normally-valid TLS chain before inspecting the cert (default: fetch it regardless)")
	port = flag.String("port", "443", "default port when a target doesn't specify one")
	starttls = flag.Bool("starttls", false, "connect in plaintext first and upgrade to TLS (SMTP/IMAP/POP3/FTP/LDAP, dialect inferred from the port)")

	flag.StringVar(&file, "f", "", "read targets from file, can be comma separated")
	flag.StringVar(&file, "file", "", "read targets from file, can be comma separated")

	noout = flag.Bool("noout", false, "suppress the normal report; only the fields selected below (if any) are printed")
	fSubject = flag.Bool("subject", false, "print the certificate subject (appends a column, or with -noout prints just this field)")
	fIssuer = flag.Bool("issuer", false, "print the certificate issuer (shown by default; with -noout, prints just this field)")
	fSerial = flag.Bool("serial", false, "print the certificate serial number (shown by default; with -noout, prints just this field)")
	fSAN = flag.Bool("san", false, "print the certificate's Subject Alternative Names (appends a column, or with -noout prints just this field)")
	fStartDate = flag.Bool("startdate", false, "print the certificate's notBefore date (appends a column, or with -noout prints just this field)")
	fEndDate = flag.Bool("enddate", false, "print the certificate's notAfter date (appends a column, or with -noout prints just this field)")

	revoked = flag.Bool("revoked", false, "display only revoked certificates")

	flag.Usage = func() {
		fmt.Fprintf(os.Stderr, "sslcheck: fetch a host's TLS certificate and check it against its CRL(s)\n\n")
		fmt.Fprintf(os.Stderr, "usage:\n  sslcheck [flags] host [host...]\n  cat hosts.txt | sslcheck [flags]\n\n")
		fmt.Fprintf(os.Stderr, "targets may be bare hostnames, host:port, or full URLs, e.g.:\n")
		fmt.Fprintf(os.Stderr, "  example.com\n  example.com:8443\n  https://example.com/whatever\n\n")
		fmt.Fprintf(os.Stderr, "append :starttls or :tls to a target to override -starttls for just that target, e.g.:\n")
		fmt.Fprintf(os.Stderr, "  smtp.example.org:587:starttls\n  ldap://ldap.example.org:389:starttls\n\n")
		fmt.Fprintf(os.Stderr, "flags:\n")
		flag.PrintDefaults()
	}

	flag.CommandLine.Parse(reorderArgs(os.Args[1:], flag.CommandLine))
	args = flag.Args()
}

func main() {

	var targets []string
	var err error

	if file != "" {
		for f := range strings.SplitSeq(file, ",") {
			if e := readfile(&targets, strings.TrimSpace(f)); e != nil {
				fmt.Printf("error with file %s: %v", f, err)
				continue
			}
			if err != nil {
				fmt.Printf("error with file %s: %v", f, err)
				continue
			}
		}
	}

	if len(args) == 0 {
		readStdin(&targets)
	} else {
		targets = append(targets, args...)
	}
	if len(targets) == 0 {
		flag.Usage()
		os.Exit(1)
	}

	targetOpts := NewTargetOptions(*port, *timeout, *strict, *starttls)
	// cache := newCRLCache()
	results := make([]Result, len(targets))

	sem := make(chan struct{}, *concurrency)
	var wg sync.WaitGroup
	for i, t := range targets {
		wg.Add(1)
		sem <- struct{}{}
		go func(i int, t string) {
			defer wg.Done()
			defer func() { <-sem }()
			results[i] = checkTarget(t, targetOpts)
		}(i, t)
	}
	wg.Wait()

	fields := PrintOptions{
		subject:     *fSubject,
		issuer:      *fIssuer,
		serial:      *fSerial,
		san:         *fSAN,
		startDate:   *fStartDate,
		endDate:     *fEndDate,
		revokedOnly: *revoked,
	}

	display := filterResults(results, fields.revokedOnly)
	switch {
	case *jsonOut:
		printJSON(display)
	case *noout:
		printFields(display, fields)
	default:
		printTable(display, fields)
	}

	hasError, hasRevoked := false, false
	for _, r := range results {
		if r.Error != nil {
			hasError = true
		}
		if r.Revoked {
			hasRevoked = true
		}
	}
	switch {
	case hasRevoked:
		os.Exit(2)
	case hasError:
		os.Exit(1)
	}
}
