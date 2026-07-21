package main

import (
	"bufio"
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"text/tabwriter"
	"time"
)

func readStdin() []string {
	stat, _ := os.Stdin.Stat()
	if (stat.Mode() & os.ModeCharDevice) != 0 {
		return nil
	}
	var out []string
	sc := bufio.NewScanner(os.Stdin)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		out = append(out, line)
	}
	return out
}

func printTable(results []Result) {
	w := tabwriter.NewWriter(os.Stdout, 0, 2, 2, ' ', 0)
	fmt.Fprintln(w, "TARGET\tSTATUS\tSUBJECT\tISSUER\tEXPIRES\tNOTE")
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
		fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%s\t%s\n",
			r.Target, status, truncate(r.Subject, 40), truncate(r.Issuer, 40),
			formatExpiry(r.NotAfter), note)
	}
	w.Flush()
}

func printJSON(results []Result) {
	type jr struct {
		Target     string    `json:"target"`
		Host       string    `json:"host,omitempty"`
		Error      string    `json:"error,omitempty"`
		Subject    string    `json:"subject,omitempty"`
		Issuer     string    `json:"issuer,omitempty"`
		Serial     string    `json:"serial,omitempty"`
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
