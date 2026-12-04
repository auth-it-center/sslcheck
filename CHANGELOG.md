# Changelog

## [v0.0.4] - 2026-12-04

### Added

- `-pq` flag for checking post-quantum readiness. It adds `TLS`, `KEX`,
  `PQ-KEX`, `SIGALG` and `PQ-SIG` columns: the negotiated key-exchange
  group, whether it's a hybrid ML-KEM group (e.g. `X25519MLKEM768`), and
  whether the leaf certificate has a post-quantum signature (ML-DSA /
  SLH-DSA). Works with `-noout`. JSON output now always includes
  `tls_version`, `kex_group`, `pq_kex`, `sig_alg` and `pq_sig`.

## [v0.0.3] - 2026-07-24

### Added

- `-incert` flag to validate certificate(s) read from local file(s)
  (comma-separated, PEM or DER) against their CRL, instead of connecting to
  a host over the network. Combines freely with hostname targets, `-file`,
  and stdin.

### Changed

- Reworded `-h` flag help text to be more concise and fixed a couple of
  inaccuracies: `-revoked`'s description now correctly reflects that it also
  shows errored targets (not just revoked ones), and `-noout`'s description
  now reflects that it narrows fields rather than switching to a different
  output format.
- Synced the README's flags table and examples with current behavior: added
  the previously-undocumented `-status`/`-notes` rows, and updated the
  `-noout` examples to show the table/JSON-shape-preserving behavior
  instead of the old `target: field=value` text format.

### Fixed

- **SNI was silently not sent for the vast majority of targets.**
  `normalizeTarget` computed the hostname for bare `host:port` targets (as
  opposed to full `scheme://` URLs) but never returned it, so `fetchChain`'s
  `tls.Config.ServerName` was empty for every such target — meaning no SNI
  extension was sent during the handshake. On any server or CDN that relies
  on SNI to select which certificate to present (very common - shared
  hosting, multi-tenant CDNs), `sslcheck host:port` could silently inspect
  a *different* host's certificate instead of the one requested. Confirmed
  via a local test server presenting different certs per SNI name before
  and after the fix.
- **`go test` couldn't run a single test in the package.** `main.go`'s
  `init()` unconditionally called `flag.CommandLine.Parse(os.Args[1:])` at
  package load, which also fires under `go test` (before `testing` gets a
  chance to parse its own `-test.*` flags) and exited the process
  immediately. Flag parsing now happens in `main()` instead, which `go test`
  never calls.

## [v0.0.2] - 2026-07-22

### Added

- `-starttls`: connect in plaintext and upgrade to TLS mid-connection instead
  of an implicit handshake, for SMTP (25/587), IMAP (143), POP3 (110), FTP
  (21), and LDAP (389) — dialect inferred from the target's port.
- Per-target `:starttls`/`:tls` suffix to override the protocol for a single
  target regardless of the global `-starttls` flag (e.g.
  `smtp.example.org:587:starttls`, `ldaps.example.org:636:tls`).
- `-f`/`-file`: read targets from one or more files (comma-separated),
  combinable with targets given on the command line.
- `-noout` plus `-subject`/`-issuer`/`-serial`/`-san`/`-startdate`/`-enddate`:
  select specific certificate fields to print, mirroring
  `openssl x509 -noout -subject -issuer`. Without `-noout`, the same flags
  instead append extra columns to the normal table.
- `-revoked`: only display targets that are revoked or that errored out.
- Certificate serial number now shown by default in the table (`SERIAL`
  column) and Subject Alternative Names now captured and exposed via `-san`
  and the `sans` JSON field.
- Flags are now recognized regardless of where they appear relative to
  targets (`sslcheck example.com -json` works the same as
  `sslcheck -json example.com`), and short flags accept an attached value
  (`-c4` as well as `-c 4`).
- `-status`/`-notes`: print the target's status / result note, selectable
  individually alongside the other `-noout` fields (shown by default
  otherwise, same as `-issuer`/`-serial`).
- Multiple Subject Alternative Names are now shown one per line under the
  `SAN` column, instead of comma-joined onto one line, without breaking the
  table's column alignment.

### Changed

- `-noout` no longer switches to a different output shape. Table output
  stays a table (just with fewer columns) and `-json` output stays a JSON
  array of objects (just with fewer keys) - previously `-noout` printed a
  separate `target: field=value` text format regardless of `-json`.

### Fixed

- Targets given as `scheme://host:port` (no explicit `:starttls`/`:tls`
  suffix) no longer silently lose their port and fall back to the default
  port.
