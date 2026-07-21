# sslcheck

Fetch a host's TLS certificate and check it against its CRL(s) — fast,
concurrent, and scriptable.

```
$ sslcheck example.com
TARGET       STATUS  SUBJECT         ISSUER                                    EXPIRES     NOTE
example.com  OK      CN=example.com  CN=Cloudflare TLS Issuing ECC CA 3,O=SS…  2026-08-29
```

## Install

### Homebrew (macOS/Linux)

```bash
brew install --cask auth-it-center/tap/sslcheck
```

### Debian/Ubuntu 22.04 "jammy" (apt)

`sslcheck` is published into our shared `jammy` apt-hosted repo on Nexus
alongside other internal packages (not a repo of its own). Get the exact
`deb` line and signing key from Nexus's repo summary page — the codename and
component below may not match your instance:

```bash
curl -fsSL https://packages02.it.auth.gr/repository/jammy/pubkey.asc \
  | sudo tee /etc/apt/keyrings/it-auth-gr.asc > /dev/null
echo "deb [signed-by=/etc/apt/keyrings/it-auth-gr.asc] https://packages02.it.auth.gr/repository/jammy jammy main" \
  | sudo tee /etc/apt/sources.list.d/it-auth-gr.list
sudo apt update
sudo apt install sslcheck
```

### Fedora/RHEL/CentOS (dnf/yum)

`sslcheck` is published into its own yum-hosted repo on Nexus, `yummy`
(`$basearch` below resolves automatically to `x86_64` or `aarch64`):

```bash
sudo tee /etc/yum.repos.d/sslcheck.repo > /dev/null <<'EOF'
[sslcheck]
name=sslcheck
baseurl=https://packages02.it.auth.gr/repository/yummy/$basearch/
enabled=1
gpgcheck=0
EOF
sudo dnf install sslcheck
```

### Direct download

Grab the tarball, `.deb`, or `.rpm` for your OS/arch from the
[Releases page](https://github.com/auth-it-center/sslcheck/releases) and
either install the package directly or extract the tarball and put the
`sslcheck` binary on your `PATH`:

```bash
tar -xzf sslcheck_Darwin_arm64.tar.gz    # or the Linux/x86_64 tarball, etc.
sudo mv sslcheck /usr/local/bin/
```

**macOS only:** since sslcheck isn't Apple-signed/notarized, a tarball
downloaded via a browser (or anything else that sets the quarantine
attribute) will get Gatekeeper-blocked the first time you run it —
*"Apple could not verify 'sslcheck' is free of malware..."*. Clear the
quarantine flag once, after extracting:

```bash
xattr -d com.apple.quarantine sslcheck
```

(The Homebrew Cask install path handles this automatically via a postflight
hook — this manual step is only needed for direct tarball downloads.)

Every release also publishes `checksums.txt` and `checksums.txt.sigstore.json`
— a [Sigstore](https://www.sigstore.dev/) keyless signature bundle produced
by the release workflow itself. There's no public key to fetch or import:
[`cosign`](https://docs.sigstore.dev/system_config/installation/) checks the
bundle's certificate against the public Rekor transparency log and confirms
it was signed by this exact GitHub Actions workflow:

```bash
cosign verify-blob checksums.txt \
  --bundle checksums.txt.sigstore.json \
  --certificate-identity-regexp "^https://github\.com/auth-it-center/sslcheck/\.github/workflows/release\.yml@refs/tags/.*$" \
  --certificate-oidc-issuer "https://token.actions.githubusercontent.com"

sha256sum --check --ignore-missing checksums.txt
```

### From source

```bash
go install github.com/auth-it-center/sslcheck@latest
```

## Usage

```
sslcheck [flags] host [host...]
cat hosts.txt | sslcheck [flags]
```

Targets may be bare hostnames, `host:port`, or full URLs:

```bash
sslcheck example.com
sslcheck example.com:8443 internal.example.org
sslcheck https://example.com/whatever
```

Or feed it a list (blank lines and `#`-comments are ignored):

```bash
cat hosts.txt | sslcheck -json -c 20
```

### Flags

| Flag        | Default | Description                                                                          |
|-------------|---------|---------------------------------------------------------------------------------------|
| `-c`        | `10`    | number of concurrent workers                                                          |
| `-timeout`  | `8s`    | per-connection / CRL-fetch timeout                                                     |
| `-port`     | `443`   | default port when a target doesn't specify one                                         |
| `-json`     | `false` | output JSON instead of a table                                                         |
| `-strict`   | `false` | require a normally-valid TLS chain before inspecting the cert (default: fetch regardless) |

### JSON output

```bash
$ sslcheck -json example.com
[
  {
    "target": "example.com",
    "host": "example.com",
    "subject": "CN=example.com",
    "issuer": "CN=Cloudflare TLS Issuing ECC CA 3,O=SSL Corporation,C=US",
    "serial": "1aa73fea257be3334b9a29552e6f878e",
    "not_before": "2026-05-31T21:39:12Z",
    "not_after": "2026-08-29T21:41:26Z",
    "crl_urls": [
      "http://c.cf-i.ssl.com/ae801ed1c55bb579d79208b0d772acfb8cc3a208.crl"
    ],
    "crl_checked": true,
    "revoked": false
  }
]
```

### Exit codes

Useful for scripting/monitoring — checks all targets, then exits with the
highest-severity result across all of them:

| Code | Meaning                                  |
|------|-------------------------------------------|
| `0`  | all targets OK                            |
| `1`  | at least one target errored (unreachable, TLS failure, CRL fetch failure, ...) |
| `2`  | at least one target's certificate is revoked |

## License

[MIT](LICENSE)
