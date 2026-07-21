package main

import (
	"bufio"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"strings"
	"text/tabwriter"
	"time"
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

func readStdin(out *[]string) {
	stat, _ := os.Stdin.Stat()
	if (stat.Mode() & os.ModeCharDevice) != 0 {
		return
	}
	*out = append(*out, scan(os.Stdin)...)
}

// filterResults implements -revoked: keep only certificates that are
// revoked, or whose check itself errored out (e.g. handshake/CRL fetch
// failure) - since those are the cases that need a human's attention.
func filterResults(results []Result, revokedOnly bool) []Result {
	if !revokedOnly {
		return results
	}
	out := make([]Result, 0, len(results))
	for _, r := range results {
		if r.Revoked || r.Error != nil {
			out = append(out, r)
		}
	}
	return out
}

// printTable prints the default report: TARGET, SERIAL, ISSUER, STATUS,
// EXPIRES, NOTE, plus one extra column per optional field in extra that
// isn't already part of that default set (subject, san, startdate, enddate
// - issuer and serial are always shown already).
func printTable(results []Result, extra PrintOptions) {
	w := tabwriter.NewWriter(os.Stdout, 0, 2, 2, ' ', 0)
	headers := []string{"SERIAL", "TARGET", "ISSUER", "STATUS", "EXPIRES", "NOTE"}
	if extra.subject {
		headers = append(headers, "SUBJECT")
	}
	if extra.san {
		headers = append(headers, "SAN")
	}
	if extra.startDate {
		headers = append(headers, "STARTDATE")
	}
	if extra.endDate {
		headers = append(headers, "ENDDATE")
	}
	fmt.Fprintln(w, strings.Join(headers, "\t"))

	for _, r := range results {
		status := "OK"
		note := r.Note
		switch {
		case r.Error != nil:
			status = "ERROR"
			note = r.Error.Error()
		case r.Revoked:
			status = "REVOKED"
			note = addNote(fmt.Sprintf("revoked at %s", r.RevokedAt.Format(time.RFC3339)), note)
		case !r.CRLChecked:
			status = "UNKNOWN"
		}
		cols := []string{strings.ToUpper(r.SerialHex), r.Target, truncate(r.Issuer, 40), status, formatExpiry(r.NotAfter), note}
		if extra.subject {
			cols = append(cols, truncate(r.Subject, 40))
		}
		if extra.san {
			cols = append(cols, strings.Join(r.SANs, ","))
		}
		if extra.startDate {
			cols = append(cols, formatExpiry(r.NotBefore))
		}
		if extra.endDate {
			cols = append(cols, formatExpiry(r.NotAfter))
		}
		fmt.Fprintln(w, strings.Join(cols, "\t"))
	}
	w.Flush()
}

// printFields implements -noout: for each target, print just the
// explicitly-selected fields (in a fixed canonical order) instead of the
// normal table, one "key=value" line per field, prefixed with the target.
func printFields(results []Result, f PrintOptions) {
	for _, r := range results {
		if r.Error != nil {
			fmt.Printf("%s: error=%s\n", r.Target, r.Error)
			continue
		}
		if f.subject {
			fmt.Printf("%s: subject=%s\n", r.Target, r.Subject)
		}
		if f.issuer {
			fmt.Printf("%s: issuer=%s\n", r.Target, r.Issuer)
		}
		if f.serial {
			fmt.Printf("%s: serial=%s\n", r.Target, r.SerialHex)
		}
		if f.san {
			fmt.Printf("%s: san=%s\n", r.Target, strings.Join(r.SANs, ","))
		}
		if f.startDate {
			fmt.Printf("%s: startdate=%s\n", r.Target, formatExpiry(r.NotBefore))
		}
		if f.endDate {
			fmt.Printf("%s: enddate=%s\n", r.Target, formatExpiry(r.NotAfter))
		}
	}
}

func printJSON(results []Result) {
	type jr struct {
		Target     string    `json:"target"`
		Host       string    `json:"host,omitempty"`
		Error      string    `json:"error,omitempty"`
		Subject    string    `json:"subject,omitempty"`
		Issuer     string    `json:"issuer,omitempty"`
		Serial     string    `json:"serial,omitempty"`
		SANs       []string  `json:"sans,omitempty"`
		NotBefore  time.Time `json:"not_before,omitempty"`
		NotAfter   time.Time `json:"not_after,omitempty"`
		CRLURLs    []string  `json:"crl_urls,omitempty"`
		CRLChecked bool      `json:"crl_checked"`
		Revoked    bool      `json:"revoked"`
		RevokedAt  time.Time `json:"revoked_at,omitempty"`
		Note       string    `json:"note,omitempty"`
	}

	out := make([]jr, 0, len(results))
	for _, r := range results {
		item := jr{
			Target:     r.Target,
			Host:       r.Host,
			Subject:    r.Subject,
			Issuer:     r.Issuer,
			Serial:     r.SerialHex,
			SANs:       r.SANs,
			NotBefore:  r.NotBefore,
			NotAfter:   r.NotAfter,
			CRLURLs:    r.CRLURLs,
			CRLChecked: r.CRLChecked,
			Revoked:    r.Revoked,
			RevokedAt:  r.RevokedAt,
			Note:       r.Note,
		}
		if r.Error != nil {
			item.Error = r.Error.Error()
		}
		out = append(out, item)
	}

	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", "  ")
	enc.Encode(out)
}

func formatExpiry(t time.Time) string {
	if t.IsZero() {
		return "-"
	}
	return t.Format("2006-01-02")
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	if n <= 1 {
		return s[:n]
	}
	return s[:n-1] + "…"
}
