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
- **Fail-Closed Private-Key Refusal:** Rejects PEM, binary DER, PuTTY PPK, and unencrypted PKCS#12 `keyBag` private keys with exit code `2` and zero private-key bytes echoed. Public `.jks` and `.p12` readers skip encrypted key blobs without decrypting them.
- **Symlink & Dangling-Symlink Root Containment:** Canonicalizes workspace roots via `fs.realpathSync` and walks every path segment with `fs.lstatSync`, rejecting escaping symlinks on reads (`path`, `manifest`, `license-file`), refusing ANY symlink (including dangling leaf symlinks) on output writes (`sarif-file`, `junit-file`, `json-file`, `baseline-out`), and opening output files with `O_NOFOLLOW`.
- **Immediate Secret Masking & Active Output Redaction:** Emits `::add-mask::` for both real GitHub runner hyphenated env vars (`INPUT_LICENSE-KEY`, `INPUT_GITHUB-TOKEN`) and underscore/env aliases (`INPUT_LICENSE_KEY`, `REVCLAVE_LICENSE_KEY`, `CERTCLAVE_LICENSE_JSON`, `INPUT_GITHUB_TOKEN`, `GITHUB_TOKEN`, plus contained `license-file`) before processing. Structured `.lic` JSON secrets mask only full/compact JSON, `signature`, and `licenseId` without corrupting generic JSON fields. Secrets are scrubbed BEFORE HTML/Markdown escaping and BEFORE final UTF-8 truncation.
- **SSRF & Redirect Hardening (Opt-In PR Comment Only):** Validates `GITHUB_API_URL` strictly (`https:` only, no credentials/query/fragments/`..`, blocks loopback/private/link-local/metadata IPs), enforces `redirect: 'error'` on every `fetch()`, handles non-JSON responses safely, and paginates PR comments across bounded `1..10` same-origin `Link: rel="next"` pages.
- **Injection & Size Defenses:**
  - Escapes workflow command characters (`%`, `\r`, `\n`, `:`, `,`) in annotations and uses cryptographic random heredoc delimiters for `GITHUB_OUTPUT`.
  - Escapes HTML (`&`, `<`, `>`, `"`, `'`) and Markdown control characters (`|`, `` ` ``, `[`, `]`, `(`, `)`) across untrusted certificate CNs/SANs/filenames.
  - Enforces XML 1.0 control-byte and lone UTF-16 surrogate stripping in JUnit XML output.
  - Enforces hard UTF-8 caps of `1,048,576` bytes (`1 MiB`) for `GITHUB_STEP_SUMMARY` and `65,536` bytes (`64 KiB`) for PR comments.

## Reporting a Vulnerability

Report security issues privately to `support@apps.revclamp.com`. Do not attach real private keys, production `.lic` signatures, or GitHub tokens to public GitHub issues.
