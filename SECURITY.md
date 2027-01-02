# Security Policy - RevClamp CertClave CI Gate

## Mandatory Workflow Hardening: Avoid `pull_request_target`

Never run `lhphong09t2/certclave-github-action` under `on: pull_request_target` when checking out untrusted fork code (`actions/checkout` with `ref: ${{ github.event.pull_request.head.sha }}` or `head.ref`):

1. `pull_request_target` executes with base-repository write privileges and access to repository secrets (including `REVCLAVE_LICENSE_KEY` or `GITHUB_TOKEN`).
2. An untrusted fork PR could modify repository files, workflow scripts, or symlinks in an attempt to exfiltrate secrets or tamper with base-branch checks.
3. Always use `on: pull_request` (which isolates untrusted forks from repository secrets) with least-privilege permissions:

```yaml
permissions:
  contents: read
  security-events: write
```

If you require sticky PR comments on fork PRs, use GitHub's two-workflow `workflow_run` artifact pattern instead of `pull_request_target` with fork checkout.

## Built-In Runtime Security Controls

- **Zero Shell Execution:** Pure `node20` ESM entrypoint (`src/index.mjs`); zero `bash`, zero `child_process` shell interpolation, zero external npm dependencies (`dependencies: {}`).
- **Zero Outbound Network Egress by Default:** `post-pr-comment` defaults to `'false'`. Offline Ed25519 `.lic` verification runs 100% locally via `node:crypto` against a pinned 44-byte Ed25519 SPKI DER public key (environment-variable public-key overrides are permanently disabled).
- **Fail-Closed Private-Key Refusal:** Rejects PEM, binary DER, mislabelled PEM-wrapped DER private keys, PuTTY PPK, unencrypted PKCS#12 `keyBag`, and DER private keys smuggled inside `.jks`/`.p12` certificate entries with exit code `2` (`PRIVATE_KEY_REFUSED`) and zero private-key bytes echoed. Public `.jks` and `.p12` readers perform pre-allocation DER key checks, validate 64-bit timestamps, and skip encrypted key blobs without decrypting them.
- **Strict RFC 5280 DER & Hostname Validation:** Enforces strict DER decoding (rejects BER indefinite length `0x80`, non-DER BOOLEAN bytes outside `0x00`/`0xFF`, non-constructed Name/RDN/ATV/Extensions/CSR-attribute tags, primitive or duplicate `[3]` extensions blocks, invalid framing, and constructed `OCTET STRING`/`BIT STRING` values), flags empty/zero/negative/overlong/non-minimal serial numbers, guards `SC-081v3` checks against inverted validity ranges (`notAfter < notBefore`), tracks critical/unrecognized/malformed/duplicate extension OIDs, compresses IPv6 SANs per RFC 5952 (rejecting invalid IP lengths), and forbids Subject CN fallback whenever any SAN extension is present (RFC 2818/6125).
- **Symlink & Dangling-Symlink Root Containment:** Canonicalizes workspace roots via `fs.realpathSync` and walks every path segment with `fs.lstatSync`, rejecting escaping symlinks on reads (`path`, `manifest`, `license-file`), enforcing bounded `readSync` loops with `O_NOFOLLOW` on file/manifest/license/event reads, refusing ANY symlink (including dangling leaf symlinks) on output writes (`sarif-file`, `junit-file`, `json-file`, `baseline-out`), and opening output files with `O_NOFOLLOW`.
- **Immediate Secret Masking & Active Output Redaction:** Emits `::add-mask::` for both real GitHub runner hyphenated env vars (`INPUT_LICENSE-KEY`, `INPUT_GITHUB-TOKEN`) and underscore/env aliases (`INPUT_LICENSE_KEY`, `REVCLAVE_LICENSE_KEY`, `CERTCLAVE_LICENSE_JSON`, `INPUT_GITHUB_TOKEN`, `GITHUB_TOKEN`, plus contained `license-file`) before processing. Structured `.lic` JSON secrets mask only full/compact JSON, `signature`, and `licenseId` without corrupting generic JSON fields. Secrets and detected tokens/PEM blocks are recursively scrubbed BEFORE SARIF, JUnit XML, JSON, Markdown, and baseline serialization (as well as before HTML/Markdown escaping and final UTF-8 truncation).
- **SSRF & Redirect Hardening (Opt-In PR Comment Only):** Validates `GITHUB_API_URL` strictly (`https:` only, no credentials/query/fragments/`..`, blocks loopback/private/link-local/metadata IPs), enforces `redirect: 'error'` on every `fetch()`, handles non-JSON responses safely, and paginates PR comments across bounded `1..10` same-origin `Link: rel="next"` pages.
- **Injection & Size Defenses:**
  - Escapes workflow command characters (`%`, `\r`, `\n`, `:`, `,`) in annotations and uses cryptographic random heredoc delimiters for `GITHUB_OUTPUT`.
  - Escapes HTML (`&`, `<`, `>`, `"`, `'`) and Markdown control characters (`|`, `` ` ``, `[`, `]`, `(`, `)`) and strips Unicode BiDi control characters (`U+202A..U+202E`, `U+2066..U+2069`) and line/paragraph separators (`\u2028`, `\u2029`) across untrusted certificate CNs/SANs/filenames, workflow annotations, SARIF, JUnit XML, JSON, Markdown, and terminal output.
  - Scrubs traversal segments (including `file://` prefixes and percent-encoded dot/slash sequences) in SARIF artifact URIs and redacts PEM private-key blocks and credential tokens across SARIF v2.1.0, JUnit XML 1.0, and JSON outputs.
  - Enforces XML 1.0 control-byte and lone UTF-16 surrogate stripping in JUnit XML output.
  - Enforces hard UTF-8 caps of `1,048,576` bytes (`1 MiB`) for `GITHUB_STEP_SUMMARY` and `65,536` bytes (`64 KiB`) for PR comments.

## Reporting a Vulnerability

Report security issues privately to `support@apps.revclamp.com`. Do not attach real private keys, production `.lic` signatures, or GitHub tokens to public GitHub issues.
