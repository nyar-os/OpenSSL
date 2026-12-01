# OpenSSL

![X.509 Full](https://img.shields.io/badge/pki-x509%20%2B%20acme-brightgreen)
![Real LE Staging](https://img.shields.io/badge/acme-staging%20verified-blue)
![Cross Platform](https://img.shields.io/badge/platform-win%20%7C%20mac%20%7C%20linux-lightgrey)

Certificate lifecycle toolkit — generation, issuance, renewal, and revocation without depending on the system `openssl` command.

## 💡 Why OpenSSL

You need to manage certificates programmatically — sign your own CAs, issue through ACME, store private keys safely, and automate renewal — and you do not want to shell out to a system `openssl` binary or embed a library you do not control.

## 🧩 Key capabilities

- **Full X.509 / ASN.1 / DER pipeline** — parsing, validation, and PEM encoding
- **ACME with multiple DNS flows** — `cloudflare` token mode (user-level YYDB; the profile that starts inside a project may override it with the project `.secrets` file) and `manual` interactive mode (operator places TXT records by hand)
- **Idempotent renewal + CRL** — every issuance leaves a persisted state that resuming or renewing can pick up
- **CSR library** — create, persist, re-verify, inspect, and delete requests together with their P-256 or P-384 keys, plus subject/SAN/key-usage choices
- **DNS credential management** — masked listing plus create / rotate / delete of provider tokens in the user-level YYDB store (`~/.open-ssl/open-ssl.yydb`)
- **Desktop console** — `open-ssl gui --project <root>` covers certificates, CSRs, API keys, audit, and settings
- **Private key storage** — Windows CNG and DPAPI containers, no plaintext keys on disk by default
- **Own CA issuance** — self-hosted PKI for internal services without reaching out to a public CA

## 🚀 CLI examples

```bash
# Plan an ACME issuance against Let's Encrypt staging
open-ssl acme-plan --kind staging --dns-provider cloudflare zzz.example.com --json

# Issue a staging certificate for one or more domains
open-ssl acme-issue --kind staging --dns-provider cloudflare zzz.example.com "*.zzz.example.com"

# Resume after placing the manual TXT record
open-ssl acme-issue --action <action-id>

# Create and inspect a persisted CSR
open-ssl csr-create www.example.com --san www.example.com --san example.com
open-ssl csr-list

# Manage the DNS provider token (masked on read)
open-ssl api-key-set cloudflare --token <token>
open-ssl api-key-list

# Open the desktop console bound to this project
open-ssl gui --project .
```

Project-level defaults (DNS provider, zone id, contact) can live in `open-ssl.json` under the project root; CLI flags always override. No implicit fallback to environment variables.

## 📐 X.509 certificate lifecycle

```mermaid
stateDiagram-v2
    [*] --> CSR: csr-create
    CSR --> OwnCA: ca-create + issue
    CSR --> ACME: acme-plan + acme-issue
    OwnCA --> Deploy
    ACME --> Deploy
    Deploy --> Renew: before expiry
    Renew --> Deploy
    Deploy --> Revoke: ca-revoke
    Revoke --> [*]
```

The `acme-plan` / `acme-issue` flow writes a persisted plan that records account, order, pending DNS challenges, and delivery paths. `acme-issue --action <id>` resumes from an interrupted issuance, including manual DNS challenges where the operator places TXT records by hand.

## 🧱 Repository layout

| Path | Purpose |
|------|---------|
| Internal X.509 modules | X.509 parsing, name, verification, anchors |
| Internal ACME modules | ACME client, directory, JWS, challenge types |
| Internal DNS modules | DNS credential + Cloudflare provider |
| Internal TLS modules | TLS transport record and key exchange |
| Internal DER modules | ASN.1 DER reader / writer / OID table |
| Internal flow engine | Persisted issuance state machine |
| Native bridge | Bridge to TypeScript |
| `projects/open-ssl.ts/packages/open-ssl/` | TypeScript CLI entry + library wrapper |

## What it does NOT do

- **It is not affiliated with the OpenSSL project.** The name describes what the product does — open-source PKI tooling — and carries no upstream dependency.
- **It does not replace `openssl s_client` or a full TLS library.** TLS record handling is internal to the issuance flow; it is not exposed as a general-purpose TLS toolkit.
- **It does not implement every DNS provider.** Only `cloudflare` (token from the user-level YYDB, overridable by the in-project CLI) and `manual` (operator-driven) flows are implemented. Others can be added.
- **It does not ship a CA management console.** The desktop console covers certificates, certificate listing, the CSR library, API keys, audit, and settings; creating or revoking a CA remains an API contract.
- **It does not read credentials from environment variables.** Provider tokens live in `~/.open-ssl/open-ssl.yydb`. The GUI is a global-profile app and ignores project `.secrets`; the CLI starts inside a project, inherits the same global store, and may override it with that project's `.secrets/open-ssl.json`.

## ⚠️ Capability note

ACME issuance, certificate listing, the CSR library (`csr-create`, `csr-list`, `csr-inspect`, `csr-delete`), and DNS API-key management (`api-key-list`, `api-key-set`, `api-key-delete`) are implemented. `certificate-inspect`, `certificate-renew`, `certificate-revoke`, `ca-create`, private-key-store, certificate-store, remote-agent, and host install/uninstall remain declared API contracts and exit with a stable `not_implemented` code.
