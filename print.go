package main

import (
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"text/tabwriter"
	"time"
)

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

// printResults filters results, then prints them as JSON or as a table -
// exactly one of the two, chosen by opts.json. -noout never changes that
// shape; it only narrows which fields/columns appear within it (handled
// inside printJSON/printTable via opts.noout).
func printResults(results []Result, opts PrintOptions) {
	display := filterResults(results, opts.revokedOnly)
	if opts.json {
		printJSON(display, opts)
		return
	}
	printTable(display, opts)
}

func statusOf(r Result) string {
	switch {
	case r.Error != nil:
		return "ERROR"
	case r.Revoked:
		return "REVOKED"
	case !r.CRLChecked:
		return "UNKNOWN"
	default:
		return "OK"
	}
}

func noteOf(r Result) string {
	switch {
	case r.Error != nil:
		return r.Error.Error()
	case r.Revoked:
		return addNote(fmt.Sprintf("revoked at %s", r.RevokedAt.Format(time.RFC3339)), r.Note)
	default:
		return r.Note
	}
}

// printJSON encodes results as a JSON array. Without -noout every field is
// included, same shape as always. With -noout, each object still has the
// same "array of objects" shape - it just only has the keys explicitly
// selected via flags (plus "target", always, to identify the row).
func printJSON(results []Result, opts PrintOptions) {
	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", "  ")

	if !opts.noout {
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
			TLSVersion string    `json:"tls_version,omitempty"`
			KEXGroup   string    `json:"kex_group,omitempty"`
			PQKEX      *bool     `json:"pq_kex,omitempty"`
			SigAlg     string    `json:"sig_alg,omitempty"`
			PQSig      *bool     `json:"pq_sig,omitempty"`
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
				TLSVersion: r.TLSVersion,
				KEXGroup:   r.KEXGroup,
				SigAlg:     r.SigAlg,
			}
			if r.HasHandshake {
				item.PQKEX = &r.PQKEX
			}
			if r.SigAlg != "" {
				item.PQSig = &r.PQSig
			}
			if r.Error != nil {
				item.Error = r.Error.Error()
			}
			out = append(out, item)
		}
		enc.Encode(out)
		return
	}

	type entry map[string]any
	out := make([]entry, 0, len(results))
	for _, r := range results {
		e := entry{"target": r.Target}
		if opts.subject {
			e["subject"] = r.Subject
		}
		if opts.issuer {
			e["issuer"] = r.Issuer
		}
		if opts.serial {
			e["serial"] = r.SerialHex
		}
		if opts.san {
			e["sans"] = r.SANs
		}
		if opts.startDate {
			e["not_before"] = r.NotBefore
		}
		if opts.endDate {
			e["not_after"] = r.NotAfter
		}
		if opts.status {
			e["status"] = statusOf(r)
		}
		if opts.note {
			e["note"] = noteOf(r)
		}
		if opts.pq {
			e["tls_version"] = r.TLSVersion
			e["kex_group"] = r.KEXGroup
			if r.HasHandshake {
				e["pq_kex"] = r.PQKEX
			} else {
				e["pq_kex"] = nil
			}
			e["sig_alg"] = r.SigAlg
			e["pq_sig"] = r.PQSig
		}
		if opts.host {
			e["host"] = r.Host
		}
		out = append(out, e)
	}
	enc.Encode(out)
}

type tableColumn struct {
	header string
	get    func(r Result) string
}

// tableColumns builds the ordered column list for opts. Without -noout,
// TARGET/SERIAL/ISSUER/STATUS/EXPIRES/NOTE always show (so -status/-note/
// -issuer/-serial are harmless no-ops there, already being displayed),
// plus SUBJECT/SAN/STARTDATE/ENDDATE/HOST appended when their flag is set.
// With -noout there's no floor beyond TARGET - only explicitly-selected
// fields appear, still as columns in the same table shape. sanCol is the
// index of the SAN column, or -1 if absent.
func tableColumns(opts PrintOptions) (cols []tableColumn, sanCol int) {
	sanCol = -1
	add := func(header string, get func(r Result) string) {
		cols = append(cols, tableColumn{header, get})
	}
	addSAN := func() {
		sanCol = len(cols)
		add("SAN", func(r Result) string {
			if len(r.SANs) == 0 {
				return ""
			}
			return r.SANs[0]
		})
	}

	addPQ := func() {
		add("TLS", func(r Result) string { return dash(r.TLSVersion) })
		add("KEX", func(r Result) string { return dash(r.KEXGroup) })
		add("PQ-KEX", func(r Result) string {
			if !r.HasHandshake {
				return "-"
			}
			return yesNo(r.PQKEX)
		})
		add("SIGALG", func(r Result) string { return dash(r.SigAlg) })
		add("PQ-SIG", func(r Result) string {
			if r.SigAlg == "" {
				return "-"
			}
			return yesNo(r.PQSig)
		})
	}

	if opts.noout {
		add("TARGET", func(r Result) string { return r.Target })
		if opts.subject {
			add("SUBJECT", func(r Result) string { return truncate(r.Subject, 40) })
		}
		if opts.issuer {
			add("ISSUER", func(r Result) string { return truncate(r.Issuer, 40) })
		}
		if opts.serial {
			add("SERIAL", func(r Result) string { return strings.ToUpper(r.SerialHex) })
		}
		if opts.status {
			add("STATUS", statusOf)
		}
		if opts.san {
			addSAN()
		}
		if opts.startDate {
			add("STARTDATE", func(r Result) string { return formatExpiry(r.NotBefore) })
		}
		if opts.endDate {
			add("ENDDATE", func(r Result) string { return formatExpiry(r.NotAfter) })
		}
		if opts.note {
			add("NOTE", noteOf)
		}
		if opts.pq {
			addPQ()
		}
		if opts.host {
			add("HOST", func(r Result) string { return r.Host })
		}
		return cols, sanCol
	}

	add("SERIAL", func(r Result) string { return strings.ToUpper(r.SerialHex) })
	add("TARGET", func(r Result) string { return r.Target })
	add("ISSUER", func(r Result) string { return truncate(r.Issuer, 40) })
	add("STATUS", statusOf)
	add("EXPIRES", func(r Result) string { return formatExpiry(r.NotAfter) })
	add("NOTE", noteOf)
	if opts.subject {
		add("SUBJECT", func(r Result) string { return truncate(r.Subject, 40) })
	}
	if opts.san {
		addSAN()
	}
	if opts.startDate {
		add("STARTDATE", func(r Result) string { return formatExpiry(r.NotBefore) })
	}
	if opts.endDate {
		add("ENDDATE", func(r Result) string { return formatExpiry(r.NotAfter) })
	}
	if opts.pq {
		addPQ()
	}
	if opts.host {
		add("HOST", func(r Result) string { return r.Host })
	}
	return cols, sanCol
}

func dash(s string) string {
	if s == "" {
		return "-"
	}
	return s
}

func yesNo(b bool) string {
	if b {
		return "yes"
	}
	return "no"
}

// printTable renders results as a tabwriter-aligned table whose columns
// come entirely from tableColumns(opts) - -noout just changes which
// columns that is, never the table shape itself. Extra SAN entries beyond
// the first get their own continuation line, blank in every other column,
// so tabwriter still aligns the SAN column against the rest of the table
// instead of cramming every name into one comma-joined cell.
func printTable(results []Result, opts PrintOptions) {
	cols, sanCol := tableColumns(opts)
	if len(cols) == 0 {
		return
	}

	w := tabwriter.NewWriter(os.Stdout, 0, 2, 2, ' ', 0)
	headers := make([]string, len(cols))
	for i, c := range cols {
		headers[i] = c.header
	}
	fmt.Fprintln(w, strings.Join(headers, "\t"))

	for _, r := range results {
		row := make([]string, len(cols))
		for i, c := range cols {
			row[i] = c.get(r)
		}
		fmt.Fprintln(w, strings.Join(row, "\t"))

		if sanCol >= 0 && len(r.SANs) > 1 {
			blank := make([]string, len(cols))
			for _, san := range r.SANs[1:] {
				cont := append([]string(nil), blank...)
				cont[sanCol] = san
				fmt.Fprintln(w, strings.Join(cont, "\t"))
			}
		}
	}
	w.Flush()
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

func formatExpiry(t time.Time) string {
	if t.IsZero() {
		return "-"
	}
	return t.Format("2006-01-02")
}
