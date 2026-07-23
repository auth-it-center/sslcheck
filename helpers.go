package main

import (
	"bufio"
	"crypto/x509"
	"encoding/pem"
	"flag"
	"fmt"
	"os"
	"strings"
)

// boolFlag mirrors the unexported interface the flag package itself checks
// for (documented on flag.Value): a Value with IsBoolFlag() bool true means
// "-name" alone sets it, rather than consuming the next argument.
type boolFlag interface {
	IsBoolFlag() bool
}

// splitAttachedShortFlags turns POSIX-style attached short-flag values
// ("-c4") into the separate "-c", "4" tokens flag.Parse understands, since
// the stdlib flag package only accepts "-c 4" or "-c=4". Only single-letter
// flag names are treated this way, matching getopt's shorthand-option
// convention (long flags still require "=" or a following argument).
func splitAttachedShortFlags(args []string, fs *flag.FlagSet) []string {
	out := make([]string, 0, len(args))
	for _, a := range args {
		if a == "--" || len(a) < 3 || a[0] != '-' || a[1] == '-' || a[2] == '=' {
			out = append(out, a)
			continue
		}
		name := a[1:2]
		f := fs.Lookup(name)
		if f == nil {
			out = append(out, a)
			continue
		}
		if bf, ok := f.Value.(boolFlag); ok && bf.IsBoolFlag() {
			out = append(out, a)
			continue
		}
		out = append(out, "-"+name, a[2:])
	}
	return out
}

// reorderArgs moves every flag (and, for non-boolean flags, its value) to
// the front so flag.Parse sees them regardless of where they appear among
// the target hostnames, since flag.Parse itself stops at the first
// non-flag argument.
func reorderArgs(args []string, fs *flag.FlagSet) []string {
	args = splitAttachedShortFlags(args, fs)
	var flags, positional []string
	for i := 0; i < len(args); i++ {
		a := args[i]
		if a == "--" {
			positional = append(positional, args[i:]...)
			break
		}
		if len(a) > 1 && a[0] == '-' {
			name := strings.TrimLeft(a, "-")
			takesValue := !strings.Contains(name, "=")
			if eq := strings.IndexByte(name, '='); eq >= 0 {
				name = name[:eq]
			}
			if f := fs.Lookup(name); f != nil {
				if bf, ok := f.Value.(boolFlag); ok && bf.IsBoolFlag() {
					takesValue = false
				}
			}
			flags = append(flags, a)
			if takesValue && i+1 < len(args) {
				i++
				flags = append(flags, args[i])
			}
			continue
		}
		positional = append(positional, a)
	}
	return append(flags, positional...)
}

func scan(file *os.File) []string {
	var out []string
	sc := bufio.NewScanner(file)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		out = append(out, line)
	}
	return out
}

func readfile(out *[]string, path string) error {
	stat, err := os.Stat(path)
	if err != nil {
		return fmt.Errorf("path does not exist: %w", err)
	}
	if stat.IsDir() {
		return fmt.Errorf("path is a directory: %w", err)
	}

	f, err := os.Open(path)
	if err != nil {
		return fmt.Errorf("cannot open file: %w", err)
	}
	defer f.Close()

	*out = append(*out, scan(f)...)

	return nil
}

// loadCertChain reads one or more PEM-encoded certificates from path (a
// leaf followed by any intermediates, as in a chain bundle), falling back
// to raw DER if no PEM blocks are found.
func loadCertChain(path string) ([]*x509.Certificate, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("cannot read file: %w", err)
	}

	var chain []*x509.Certificate
	for {
		var block *pem.Block
		block, data = pem.Decode(data)
		if block == nil {
			break
		}
		if block.Type != "CERTIFICATE" {
			continue
		}
		cert, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return nil, fmt.Errorf("parsing certificate: %w", err)
		}
		chain = append(chain, cert)
	}

	if len(chain) == 0 {
		cert, err := x509.ParseCertificate(data)
		if err != nil {
			return nil, fmt.Errorf("no PEM certificates found and not valid DER: %w", err)
		}
		chain = append(chain, cert)
	}

	return chain, nil
}

func readStdin(out *[]string) {
	stat, _ := os.Stdin.Stat()
	if (stat.Mode() & os.ModeCharDevice) != 0 {
		return
	}
	*out = append(*out, scan(os.Stdin)...)
}
