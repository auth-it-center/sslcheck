# Changelog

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

### Fixed

- Targets given as `scheme://host:port` (no explicit `:starttls`/`:tls`
  suffix) no longer silently lose their port and fall back to the default
  port.
