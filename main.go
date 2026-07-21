package main

import (
	"flag"
	"fmt"
	"os"
	"sync"
	"time"
)

func main() {
	var (
		timeout     = flag.Duration("timeout", 8*time.Second, "per-connection / CRL-fetch timeout")
		concurrency = flag.Int("c", 10, "number of concurrent workers")
		jsonOut     = flag.Bool("json", false, "output JSON instead of a table")
		strict      = flag.Bool("strict", false, "require a normally-valid TLS chain before inspecting the cert (default: fetch it regardless)")
		port        = flag.String("port", "443", "default port when a target doesn't specify one")
	)
	flag.Usage = func() {
		fmt.Fprintf(os.Stderr, "sslcheck: fetch a host's TLS certificate and check it against its CRL(s)\n\n")
		fmt.Fprintf(os.Stderr, "usage:\n  sslcheck [flags] host [host...]\n  cat hosts.txt | sslcheck [flags]\n\n")
		fmt.Fprintf(os.Stderr, "targets may be bare hostnames, host:port, or full URLs, e.g.:\n")
		fmt.Fprintf(os.Stderr, "  example.com\n  example.com:8443\n  https://example.com/whatever\n\n")
		fmt.Fprintf(os.Stderr, "flags:\n")
		flag.PrintDefaults()
	}
	flag.Parse()

	targets := flag.Args()
	if len(targets) == 0 {
		targets = readStdin()
	}
	if len(targets) == 0 {
		flag.Usage()
		os.Exit(1)
	}

	cache := newCRLCache()
	results := make([]Result, len(targets))

	sem := make(chan struct{}, *concurrency)
	var wg sync.WaitGroup
	for i, t := range targets {
		wg.Add(1)
		sem <- struct{}{}
		go func(i int, t string) {
			defer wg.Done()
			defer func() { <-sem }()
			results[i] = checkTarget(t, *port, *timeout, *strict, cache)
		}(i, t)
	}
	wg.Wait()

	if *jsonOut {
		printJSON(results)
	} else {
		printTable(results)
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
