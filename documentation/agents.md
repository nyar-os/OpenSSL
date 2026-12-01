# OpenSSL Agent 参考

## CLI 命令

```sh
open-ssl capabilities --json
open-ssl version
open-ssl certificate-inspect --json
open-ssl certificate-issue --dry-run --json
open-ssl private-key-store --dry-run --json
open-ssl remote-agent --dry-run --json
open-ssl audit --kind agent --limit 20 --json
```

## Exit codes

- `0` — success
- `1` — failure
- `2` — usage
- `3` — capability unavailable
- `4` — canceled

`--json` emits `wae.cli-result/v0` envelopes.

## Capability 目标行为

| Capability | Target behaviour |
|------------|------------------|
| `certificate-inspect` | Parse X.509, ASN.1, DER, and PEM input and display a normalized certificate view |
| `certificate-issue` | Sign a CSR with a CA and write the issued certificate without external tools |
| `certificate-renew` | Reissue a certificate with an idempotent renewal policy |
| `certificate-revoke` | Revoke a certificate and publish a CRL with an explicit reason code |
| `ca-create` | Create and manage a root or intermediate CA |
| `csr-create` | Build and validate a certificate signing request with subject fields, DNS/IP/email/URI SANs, key algorithm, key usage, and extended key usage |
| `private-key-store` | Generate, protect, import, and export private keys through CNG or a DPAPI container |
| `certificate-store` | Enumerate, import, and export certificates in the local Windows store |
| `remote-agent` | Manage certificates on a remote computer through the first-party agent channel |
| `host-install` | Install the host integration and desktop entry |
| `host-uninstall` | Remove the host integration and clean residual state |

**Inspection 和 issuance 是独立能力**。Inspection 永不写入。远程写入需要 first-party agent channel，不回退到系统工具。

> **注意**：所有领域能力当前都是 `not_implemented`，这个仓库是骨架 + API 合同。
