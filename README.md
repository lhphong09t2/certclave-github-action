# RevClamp CertClave CI Gate (GitHub Action)

Zero-egress GitHub Marketplace Action (`node20`, `0` external dependencies, `0` shell execution) for inspecting X.509 certificates, PKCS#10 CSRs, Java KeyStores (`.jks`), and PKCS#12 (`.p12`/`.pfx`) public chains against **CA/Browser Forum Ballot `SC-081v3`** (`200d` / `100d` / `47d` exact millisecond caps) and **SPKI SHA-256 pin-drift baselines**.

- **Zero Outbound Network Egress by Default:** `post-pr-comment` defaults to `'false'`; offline Ed25519 `.lic` verification runs 100% locally via `node:crypto` (`0` bytes outbound traffic).
- **Zero-Shell Pure `node20` Execution:** No `bash`, no `execSync`, and no untrusted `${{ github.event.* }}` shell interpolation.
- **Fail-Closed Private-Key Refusal:** Refuses PEM, binary DER, PuTTY PPK, and unencrypted PKCS#12 `keyBag` private keys immediately (`exit 2`, `0` key bytes echoed). Public `.jks` and `.p12` inspection skips encrypted private-key blobs without decrypting them.
- **Secret Masking & Injection Defense:** Immediately emits `::add-mask::` for `license-key`, `REVCLAVE_LICENSE_KEY`, and `github-token` before processing, actively scrubs secrets from all outputs, escapes HTML/Markdown in untrusted cert CNs/SANs, and caps `GITHUB_STEP_SUMMARY` (`<= 1 MiB`) and PR comments (`<= 64 KiB`).

## Free MIT Action & Offline Fleet Entitlements

| Tier | Licensing Mode & Scope |
|---|---|
| **Free Core Action** | `$0` (MIT) -- Single-file `.pem`/`.crt`/`.cer`/`.der`/`.csr` inspection, exact-ms `SC-081v3` (`200d`/`100d`/`47d`) gate, SPKI SHA-256 `primary-pin` output, HTML-escaped Job Summary, plus `<= 10`-file Free directory evaluation (`demo-eval`, read-only) |
| **Team Annual (Offline `.lic`)** | `$399/yr` -- Shared CLI Pro Team Annual air-gapped offline Ed25519 `.lic` inside this GitHub Action (`REVCLAVE_LICENSE_KEY` / `license-file`), `0` bytes outbound license telemetry, up to `2,500` files, `.jks`/`.p12` public cert audit, baseline generation, SPKI pin-drift gating, SARIF v2.1.0 & JUnit XML exports (`$39/mo` Team Monthly online cache leases do not unlock Action Pro offline mode) |
| **Enterprise Annual (Offline `.lic`)** | `$999/yr` -- Shared CLI Pro multi-repo org air-gapped Ed25519 `.lic` inside this GitHub Action, `0` bytes outbound license telemetry, up to `5,000` files per run, self-hosted VPC runner support |

Learn more at [certclave.revclamp.com](https://certclave.revclamp.com/).

## Security Warning: Never Use `pull_request_target` With Fork Checkout

> **SECURITY WARNING:** Do **NOT** trigger this Action on `pull_request_target` while checking out an untrusted fork pull request head ref (`actions/checkout` with `ref: ${{ github.event.pull_request.head.sha }}`). `pull_request_target` runs in the base repository context with elevated write tokens and access to repository secrets (such as `REVCLAVE_LICENSE_KEY`). Always use `on: pull_request` with least-privilege permissions (`contents: read`, `security-events: write`). See [`SECURITY.md`](./SECURITY.md) for the complete hardening guide.

## Workflow Examples

### 1. Free MIT Single-Target `SC-081v3` Gate (`$0`, Zero Egress)

```yaml
name: TLS Certificate SC-081v3 Gate
on:
  pull_request:
    paths:
      - 'certs/**'

permissions:
  contents: read

jobs:
  certclave-free:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4

      - name: Check leaf certificate against SC-081v3 100-day ceiling
        id: certclave
        uses: lhphong09t2/certclave-github-action@v1
        with:
          path: ./certs/api-fullchain.pem
          target: '100'
          min-days: '14'

      - name: Print verified SPKI pin
        run: echo "Verified SPKI pin ${{ steps.certclave.outputs.primary-pin }}"
```

### 2. GitHub Code Scanning SARIF Upload (`github/codeql-action/upload-sarif`)

```yaml
name: CertClave Code Scanning (SARIF)
on:
  pull_request:
    paths:
      - 'certs/**'
  schedule:
    - cron: '0 6 * * *'

permissions:
  contents: read
  security-events: write

jobs:
  certclave-sarif:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4

      - name: Scan certificates and export SARIF v2.1.0
        uses: lhphong09t2/certclave-github-action@v1
        id: scan
        with:
          path: ./certs
          target: '100'
          min-days: '14'
          sarif-file: certclave-results.sarif
          fail-on-violation: 'true'

      - name: Upload SARIF to GitHub Code Scanning
        if: always()
        uses: github/codeql-action/upload-sarif@v3
        with:
          sarif_file: certclave-results.sarif
          category: revclamp-certclave-sc081v3
```

### 3. Air-Gapped / Pro Fleet + SPKI Pin-Drift Gate (`REVCLAVE_LICENSE_KEY`)

```yaml
name: CertClave Pro SPKI Pin-Drift & Fleet Gate
on:
  pull_request:
    paths:
      - 'certs/**'
      - 'security/pins.json'
  schedule:
    - cron: '0 6 * * *'

permissions:
  contents: read
  security-events: write

jobs:
  certclave-pro:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4

      - name: Run air-gapped Pro fleet pin-drift & SC-081v3 gate
        env:
          REVCLAVE_LICENSE_KEY: ${{ secrets.REVCLAVE_LICENSE_KEY }}
        uses: lhphong09t2/certclave-github-action@v1
        with:
          path: ./certs
          mode: pin-check
          manifest: ./security/pins.json
          strict-manifest: 'true'
          target: '100'
          min-days: '14'
          sarif-file: certclave-pro.sarif
          junit-file: certclave-pro-junit.xml

      - name: Upload SARIF to GitHub Code Scanning
        if: always()
        uses: github/codeql-action/upload-sarif@v3
        with:
          sarif_file: certclave-pro.sarif
          category: revclamp-certclave-pro-fleet
```

## Deterministic Exit Codes & Outputs

Report artifacts can be written locally via `sarif-file` (SARIF v2.1.0), `junit-file` (XML 1.0 JUnit), and `json-file` (full JSON gate report).

| Exit Code | Meaning |
|---:|---|
| `0` | **PASS / ADVISORY** - Zero policy violations or SPKI pin drift, OR advisory mode (`fail-on-violation: 'false'`) where `passed` may be `false` |
| `1` | **FAIL** - `SC-081v3` lifetime exceeded (exact raw ms), inverted validity range, SPKI pin drift, missing pinned cert, expiry inside `min-days`, duplicate/malformed critical extensions, invalid serial number (`<=0`/empty/negative), weak RSA `<2048`/SHA-1/MD5, or broken chain |
| `2` | **ERROR** - Private key material refused, invalid/expired license, directory exceeds Free `10`-file eval cap, malformed keystore/ASN.1, or invalid inputs |

## Local Verification

```bash
npm test
```

## Companions

- **Zero-Egress Browser Inspector:** [certclave.revclamp.com/tools/x509-inspector/](https://certclave.revclamp.com/tools/x509-inspector/)
- **RevClamp Free Browser-Local Security Tools:** [tools.revclamp.com](https://tools.revclamp.com/) ([`llms.txt`](https://tools.revclamp.com/llms.txt))
- **CertClave CLI Pro Trust Center:** [certclave-cli.revclamp.com](https://certclave-cli.revclamp.com/)
- **CertClave Trust Center:** [certclave.revclamp.com](https://certclave.revclamp.com/)
- **JetBrains IDE Plugins:** [RevClamp CertClave IDE](https://plugins.jetbrains.com/plugin/37672) | [RevClamp CordonKey IDE](https://plugins.jetbrains.com/plugin/37661)
- **Live Atlassian Marketplace Apps:** [CordonKey for Jira](https://marketplace.atlassian.com/apps/686752692) | [CordonKey for Confluence](https://marketplace.atlassian.com/apps/469451228) | [AuditPack for Jira](https://marketplace.atlassian.com/apps/186366063)
- **All Live RevClamp Apps:** [revclamp.com/apps](https://revclamp.com/apps)

## License

Standalone SPDX `MIT` License -- see [`LICENSE`](./LICENSE). Optional offline air-gapped Team/Enterprise `.lic` terms are documented separately in [`COMMERCIAL.md`](./COMMERCIAL.md).
