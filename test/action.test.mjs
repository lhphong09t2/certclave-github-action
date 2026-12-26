import test from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { execFileSync, spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import {
  MAX_PR_COMMENT_BYTES,
  MAX_STEP_SUMMARY_BYTES,
  PR_COMMENT_MARKER,
  buildSafeMarkdownReport,
  escapeHtmlMarkdown,
  formatGithubOutputs,
  runGitHubAction,
} from '../lib/action_runner.mjs';
import { formatSarif } from '../lib/ci_formatters.mjs';
import { signOfflineLicense } from '../lib/license_engine.mjs';
import { base64ToBytes } from '../lib/x509_der_parser.mjs';

function scanStandaloneSanitization(text) {
  const input = String(text ?? '');
  const patterns = [
    ['AWS_ACCESS_KEY', /\b(?:AKIA|ASIA)[0-9A-Z]{16}\b/g],
    ['GITHUB_TOKEN', /\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b/g],
    ['STRIPE_LIVE_KEY', /\b(?:sk|rk)_live_[A-Za-z0-9]{16,}\b/g],
    ['SLACK_TOKEN', /\bxox[baprs]-[A-Za-z0-9-]{10,}\b/g],
    ['PEM_PRIVATE_KEY', /-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----/g],
    ['LOCAL_WORKSTATION_PATH', /(?:\/(?:Users|home)\/[A-Za-z0-9._-]+|(?<=^|[\s"'=])~\/[A-Za-z0-9._/-]+)/g],
    [
      'INTERNAL_MONOREPO_PATH',
      new RegExp(
        '(?:\\.scratch/(?:dos' + 'siers|sand' + 'boxes)/|boun' + 'ties/' + 'veri' + 'fier\\.mjs)',
        'g'
      ),
    ],
    ['HIDDEN_UNICODE_OR_BIDI', /[\u200B-\u200F\u202A-\u202E\u2066-\u2069\uFEFF]/g],
    [
      'DELIBERATION_TAG',
      new RegExp('\\[[A-Z]{1,2}\\]:|\\bR\\d+-P[0-2]-\\d+\\b|\\bDEL' + 'IB-T\\d+-\\d+\\b', 'g'),
    ],
  ];
  const hits = [];
  for (const [rule, re] of patterns) {
    let m;
    while ((m = re.exec(input)) !== null) {
      hits.push({ rule, len: m[0].length });
    }
  }
  return hits;
}

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const pkgDir = path.resolve(__dirname, '..');
const entryPath = path.join(pkgDir, 'src', 'index.mjs');

function ossl(cwd, args) {
  return execFileSync('openssl', args, { cwd, encoding: 'utf8', stdio: ['pipe', 'pipe', 'pipe'] });
}

function pemToDer(pemText) {
  const b64 = pemText.replace(/-----BEGIN [A-Z0-9 _-]+-----|-----END [A-Z0-9 _-]+-----|\s+/g, '');
  return base64ToBytes(b64);
}

function buildBinaryJks({ version = 2, entries = [] }) {
  const chunks = [];
  const pushU16 = (n) => {
    const b = Buffer.alloc(2);
    b.writeUInt16BE(n, 0);
    chunks.push(b);
  };
  const pushI32 = (n) => {
    const b = Buffer.alloc(4);
    b.writeInt32BE(n, 0);
    chunks.push(b);
  };
  const pushU32 = (n) => {
    const b = Buffer.alloc(4);
    b.writeUInt32BE(n >>> 0, 0);
    chunks.push(b);
  };
  const pushUtf = (str) => {
    const buf = Buffer.from(str, 'utf8');
    pushU16(buf.length);
    chunks.push(buf);
  };

  pushU32(0xfeedfeed);
  pushI32(version);
  pushI32(entries.length);

  for (const e of entries) {
    pushI32(e.tag);
    pushUtf(e.alias);
    const ts = Buffer.alloc(8);
    ts.writeBigInt64BE(BigInt(Date.parse('2026-12-25T00:00:00Z')), 0);
    chunks.push(ts);

    if (e.tag === 1) {
      const keyBlob = Buffer.from(e.encKeyBlob || 'SYNTHETIC_ENC_JKS_KEY_NO_ECHO');
      pushI32(keyBlob.length);
      chunks.push(keyBlob);
      pushI32(e.chain.length);
      for (const certDer of e.chain) {
        if (version === 2) pushUtf('X.509');
        pushI32(certDer.length);
        chunks.push(Buffer.from(certDer));
      }
    } else if (e.tag === 2) {
      if (version === 2) pushUtf('X.509');
      pushI32(e.certDer.length);
      chunks.push(Buffer.from(e.certDer));
    }
  }
  chunks.push(Buffer.alloc(20, 0xbb));
  return Buffer.concat(chunks);
}

function makeDerTag(tagByte, payload) {
  const len = payload.length;
  const lenBytes = len < 128 ? [len] : len < 256 ? [0x81, len] : [0x82, (len >> 8) & 0xff, len & 0xff];
  return Buffer.concat([Buffer.from([tagByte, ...lenBytes]), Buffer.from(payload)]);
}

function buildUnencryptedKeyBagPkcs12() {
  const oidData = Buffer.from([0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x07, 0x01]);
  const oidKeyBag = Buffer.from([0x06, 0x0b, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x0c, 0x0a, 0x01, 0x01]);
  const dummyKeyVal = makeDerTag(0xa0, makeDerTag(0x04, Buffer.from('RAW_ACTION_KEYBAG_SECRET_NO_ECHO')));
  const safeBag = makeDerTag(0x30, Buffer.concat([oidKeyBag, dummyKeyVal]));
  const safeContents = makeDerTag(0x30, safeBag);
  const innerCi = makeDerTag(0x30, Buffer.concat([oidData, makeDerTag(0xa0, makeDerTag(0x04, safeContents))]));
  const authSafeSeq = makeDerTag(0x30, innerCi);
  const outerCi = makeDerTag(0x30, Buffer.concat([oidData, makeDerTag(0xa0, makeDerTag(0x04, authSafeSeq))]));
  const version3 = Buffer.from([0x02, 0x01, 0x03]);
  return makeDerTag(0x30, Buffer.concat([version3, outerCi]));
}

function stripAddMaskLines(stdout) {
  return stdout
    .split('\n')
    .filter((line) => !line.startsWith('::add-mask::'))
    .join('\n');
}

function buildActionFixtures() {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'certclave-action-test-'));
  const keysDir = path.join(tmp, 'private_keys');
  const workspaceDir = path.join(tmp, 'workspace');
  const fleetDir = path.join(workspaceDir, 'certs');
  fs.mkdirSync(keysDir);
  fs.mkdirSync(workspaceDir);
  fs.mkdirSync(fleetDir);

  ossl(keysDir, ['ecparam', '-name', 'prime256v1', '-genkey', '-noout', '-out', 'ca.key']);
  fs.writeFileSync(
    path.join(keysDir, 'ca.cnf'),
    '[req]\ndistinguished_name=dn\nx509_extensions=v3\nprompt=no\n[dn]\nCN=Action Root CA\n[v3]\nsubjectKeyIdentifier=hash\nauthorityKeyIdentifier=keyid:always\nbasicConstraints=critical,CA:TRUE\nkeyUsage=critical,keyCertSign,cRLSign\n'
  );
  ossl(keysDir, ['req', '-x509', '-new', '-key', 'ca.key', '-sha256', '-not_before', '20250101000000Z', '-not_after', '20350101000000Z', '-config', 'ca.cnf', '-out', 'ca.pem']);

  // Valid 90d leaf cert
  ossl(keysDir, ['ecparam', '-name', 'prime256v1', '-genkey', '-noout', '-out', 'leaf.key']);
  fs.writeFileSync(
    path.join(keysDir, 'leaf.cnf'),
    '[req]\ndistinguished_name=dn\nprompt=no\n[dn]\nCN=api.action.example\n[v3]\nsubjectKeyIdentifier=hash\nauthorityKeyIdentifier=keyid\nbasicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=serverAuth\nsubjectAltName=DNS:api.action.example\n'
  );
  ossl(keysDir, ['req', '-new', '-key', 'leaf.key', '-config', 'leaf.cnf', '-out', 'leaf.csr']);
  ossl(keysDir, ['x509', '-req', '-in', 'leaf.csr', '-CA', 'ca.pem', '-CAkey', 'ca.key', '-CAcreateserial', '-sha256', '-not_before', '20261201000000Z', '-not_after', '20270301000000Z', '-extfile', 'leaf.cnf', '-extensions', 'v3', '-out', 'leaf.pem']);

  // Rotated leaf cert (for SPKI pin drift)
  ossl(keysDir, ['ecparam', '-name', 'prime256v1', '-genkey', '-noout', '-out', 'leaf_rot.key']);
  ossl(keysDir, ['req', '-new', '-key', 'leaf_rot.key', '-config', 'leaf.cnf', '-out', 'leaf_rot.csr']);
  ossl(keysDir, ['x509', '-req', '-in', 'leaf_rot.csr', '-CA', 'ca.pem', '-CAkey', 'ca.key', '-CAcreateserial', '-sha256', '-not_before', '20261201000000Z', '-not_after', '20270301000000Z', '-extfile', 'leaf.cnf', '-extensions', 'v3', '-out', 'leaf_rot.pem']);

  // Exact-ms 100d + 1h leaf cert (MUST FAIL target=100)
  ossl(keysDir, ['x509', '-req', '-in', 'leaf.csr', '-CA', 'ca.pem', '-CAkey', 'ca.key', '-CAcreateserial', '-sha256', '-not_before', '20261201000000Z', '-not_after', '20270311010000Z', '-extfile', 'leaf.cnf', '-extensions', 'v3', '-out', 'leaf_100plus1h.pem']);

  // Hostile XSS + Markdown injection CN cert (RSA-1024 + SHA-1)
  ossl(keysDir, ['genrsa', '-out', 'xss.key', '1024']);
  fs.writeFileSync(
    path.join(keysDir, 'xss.cnf'),
    '[req]\ndistinguished_name=dn\nx509_extensions=v3\nprompt=no\n[dn]\nCN=<script>alert(1)</script>[pwn](javascript:1)|tbl\n[v3]\nbasicConstraints=critical,CA:FALSE\n'
  );
  ossl(keysDir, ['req', '-x509', '-new', '-key', 'xss.key', '-sha1', '-not_before', '20261201000000Z', '-not_after', '20270102000000Z', '-config', 'xss.cnf', '-out', 'xss_hostile.pem']);

  const leafPem = fs.readFileSync(path.join(keysDir, 'leaf.pem'), 'utf8');
  const caPem = fs.readFileSync(path.join(keysDir, 'ca.pem'), 'utf8');
  fs.writeFileSync(path.join(fleetDir, 'api-fullchain.pem'), `${leafPem}\n${caPem}`);

  const jksV2 = buildBinaryJks({
    version: 2,
    entries: [
      { tag: 2, alias: 'root-ca', certDer: pemToDer(caPem) },
      { tag: 1, alias: 'api-tls', encKeyBlob: 'ENC_JKS_BLOB_NEVER_ECHO', chain: [pemToDer(leafPem), pemToDer(caPem)] },
    ],
  });
  fs.writeFileSync(path.join(fleetDir, 'store.jks'), jksV2);

  ossl(keysDir, [
    'pkcs12', '-export',
    '-in', 'leaf.pem',
    '-inkey', 'leaf.key',
    '-certfile', 'ca.pem',
    '-name', 'p12-leaf',
    '-certpbe', 'NONE',
    '-keypbe', 'AES-256-CBC',
    '-passout', 'pass:demo1234',
    '-out', path.join(fleetDir, 'public.p12'),
  ]);

  // Ephemeral Ed25519 keypair + valid Team offline .lic
  const { publicKey, privateKey } = crypto.generateKeyPairSync('ed25519');
  const teamLic = signOfflineLicense(
    {
      licenseId: 'lic_action_team_001',
      plan: 'team',
      org: 'Acme DevSecOps LLC',
      seats: 25,
      issuedAt: '2026-12-01T00:00:00Z',
      expiresAt: '2027-12-11T00:00:00Z',
      graceDays: 14,
      keyId: 'cc-ed25519-test-v1',
    },
    privateKey
  );
  const licJson = JSON.stringify(teamLic, null, 2);
  const licPath = path.join(tmp, 'team.lic');
  fs.writeFileSync(licPath, licJson);

  return { tmp, keysDir, workspaceDir, fleetDir, publicKey, privateKey, teamLic, licJson, licPath };
}

test('Free single-file SC-081v3 exact-ms gate, GITHUB_OUTPUT, GITHUB_STEP_SUMMARY, and strict 0-byte network egress default', async () => {
  const fx = buildActionFixtures();
  try {
    const now = new Date('2026-12-25T12:00:00Z');
    const outFile = path.join(fx.tmp, 'github_output.txt');
    const sumFile = path.join(fx.tmp, 'github_summary.md');
    const forbidNetwork = async () => {
      throw new Error('ZERO_EGRESS_VIOLATION: fetch must never be called when post-pr-comment is false');
    };

    // 1. Valid 90d single PEM fullchain -> Free tier PASS (exit 0)
    const passRes = await runGitHubAction({
      cwd: fx.workspaceDir,
      nowDate: now,
      fetchImpl: forbidNetwork,
      env: {
        GITHUB_WORKSPACE: fx.workspaceDir,
        GITHUB_OUTPUT: outFile,
        GITHUB_STEP_SUMMARY: sumFile,
        INPUT_PATH: 'certs/api-fullchain.pem',
        INPUT_TARGET: '100',
        INPUT_MIN_DAYS: '14',
      },
    });
    assert.equal(passRes.exitCode, 0, passRes.stderr || passRes.stdout);
    assert.equal(passRes.outputs.passed, 'true');
    assert.equal(passRes.outputs.tier, 'free');
    assert.equal(passRes.outputs.mode, 'single');
    assert.match(passRes.outputs['primary-pin'], /^sha256\/[A-Za-z0-9+/=]{43,44}$/);
    const outContent = fs.readFileSync(outFile, 'utf8');
    assert.match(outContent, /passed=true/);
    assert.match(outContent, /tier=free/);
    const sumContent = fs.readFileSync(sumFile, 'utf8');
    assert.match(sumContent, /## RevClamp CertClave CI Gate: PASS/);

    // 2. Exact-ms 100d + 1h cert -> FAIL (exit 1)
    const badCertPath = path.join(fx.workspaceDir, 'over_100d.pem');
    fs.copyFileSync(path.join(fx.keysDir, 'leaf_100plus1h.pem'), badCertPath);
    const failRes = await runGitHubAction({
      cwd: fx.workspaceDir,
      nowDate: now,
      fetchImpl: forbidNetwork,
      env: {
        GITHUB_WORKSPACE: fx.workspaceDir,
        INPUT_PATH: 'over_100d.pem',
        INPUT_TARGET: '100',
        INPUT_MIN_DAYS: '14',
      },
    });
    assert.equal(failRes.exitCode, 1);
    assert.equal(failRes.outputs.passed, 'false');
    assert.match(failRes.stdout, /::error file=over_100d\.pem,title=CertClave SC081_LIFETIME_EXCEEDED::/);

    // 3. fail-on-violation: false -> exit 0 while reporting passed=false
    const softRes = await runGitHubAction({
      cwd: fx.workspaceDir,
      nowDate: now,
      fetchImpl: forbidNetwork,
      env: {
        GITHUB_WORKSPACE: fx.workspaceDir,
        INPUT_PATH: 'over_100d.pem',
        INPUT_TARGET: '100',
        INPUT_FAIL_ON_VIOLATION: 'false',
      },
    });
    assert.equal(softRes.exitCode, 0);
    assert.equal(softRes.outputs.passed, 'false');
    assert.equal(softRes.outputs['violation-count'], '1');
  } finally {
    fs.rmSync(fx.tmp, { recursive: true, force: true });
  }
});

test('Pro fleet + JKS/PKCS#12 + SPKI pin-drift -> SARIF v2.1.0 & JUnit XML 1.0, Free <=10-file eval cap, and fail-closed invalid license', async () => {
  const fx = buildActionFixtures();
  try {
    const now = new Date('2026-12-25T12:00:00Z');
    const manifestRel = 'pins.json';

    // 1. Pro baseline generation succeeds with offline Ed25519 .lic (zero network)
    const blRes = await runGitHubAction({
      cwd: fx.workspaceDir,
      nowDate: now,
      publicKey: fx.publicKey,
      env: {
        GITHUB_WORKSPACE: fx.workspaceDir,
        REVCLAVE_LICENSE_KEY: fx.licJson,
        INPUT_PATH: 'certs',
        INPUT_MODE: 'baseline',
        INPUT_BASELINE_OUT: manifestRel,
      },
    });
    assert.equal(blRes.exitCode, 0, blRes.stderr || blRes.stdout);
    assert.equal(blRes.outputs.tier, 'team');
    assert.equal(fs.existsSync(path.join(fx.workspaceDir, manifestRel)), true);

    // 2. Pro pin-check PASS across PEM + JKS + PKCS#12
    const pcPass = await runGitHubAction({
      cwd: fx.workspaceDir,
      nowDate: now,
      publicKey: fx.publicKey,
      env: {
        GITHUB_WORKSPACE: fx.workspaceDir,
        INPUT_LICENSE_FILE: fx.licPath,
        INPUT_PATH: 'certs',
        INPUT_MANIFEST: manifestRel,
        INPUT_TARGET: '100',
      },
    });
    assert.equal(pcPass.exitCode, 0, pcPass.stderr || pcPass.stdout);
    assert.equal(pcPass.outputs.mode, 'pin-check');
    assert.equal(pcPass.outputs['scanned-files'], '3');
    assert.equal(pcPass.stdout.includes('ENC_JKS_BLOB_NEVER_ECHO'), false);

    // 3. Rotate api-fullchain.pem -> SPKI PIN_DRIFT_DETECTED + SARIF v2.1.0 + JUnit XML 1.0 + JSON
    const rotPem = fs.readFileSync(path.join(fx.keysDir, 'leaf_rot.pem'), 'utf8');
    const caPem = fs.readFileSync(path.join(fx.keysDir, 'ca.pem'), 'utf8');
    fs.writeFileSync(path.join(fx.fleetDir, 'api-fullchain.pem'), `${rotPem}\n${caPem}`);

    const pcDrift = await runGitHubAction({
      cwd: fx.workspaceDir,
      nowDate: now,
      publicKey: fx.publicKey,
      env: {
        GITHUB_WORKSPACE: fx.workspaceDir,
        REVCLAVE_LICENSE_KEY: fx.licJson,
        INPUT_PATH: 'certs',
        INPUT_MANIFEST: manifestRel,
        INPUT_TARGET: '100',
        INPUT_SARIF_FILE: 'out/results.sarif',
        INPUT_JUNIT_FILE: 'out/results.xml',
        INPUT_JSON_FILE: 'out/results.json',
      },
    });
    assert.equal(pcDrift.exitCode, 1);
    const sarif = JSON.parse(fs.readFileSync(path.join(fx.workspaceDir, 'out/results.sarif'), 'utf8'));
    assert.equal(sarif.version, '2.1.0');
    assert.ok(sarif.runs[0].results.some((r) => r.ruleId === 'PIN_DRIFT_DETECTED'));
    const junit = fs.readFileSync(path.join(fx.workspaceDir, 'out/results.xml'), 'utf8');
    assert.match(junit, /^<\?xml version="1\.0" encoding="UTF-8"\?>/);
    const jm = junit.match(/<testsuite\b[^>]*\btests="(\d+)"[^>]*\bfailures="(\d+)"/);
    assert.ok(jm && Number(jm[2]) <= Number(jm[1]));
    assert.equal(JSON.parse(fs.readFileSync(path.join(fx.workspaceDir, 'out/results.json'), 'utf8')).passed, false);

    // 4. Free evaluation mode cap: 10 files PASS, 11 files FAIL CLOSED (exit 2), baseline-out FAIL CLOSED
    const capDir = path.join(fx.workspaceDir, 'cap_test');
    fs.mkdirSync(capDir);
    const leafPem = fs.readFileSync(path.join(fx.keysDir, 'leaf.pem'), 'utf8');
    for (let i = 1; i <= 10; i += 1) {
      fs.writeFileSync(path.join(capDir, `c${String(i).padStart(2, '0')}.pem`), leafPem);
    }
    const eval10 = await runGitHubAction({
      cwd: fx.workspaceDir,
      nowDate: now,
      env: { GITHUB_WORKSPACE: fx.workspaceDir, INPUT_PATH: 'cap_test', INPUT_TARGET: '100' },
    });
    assert.equal(eval10.exitCode, 0);
    assert.equal(eval10.outputs.tier, 'demo-eval');

    const blockedBaseline = await runGitHubAction({
      cwd: fx.workspaceDir,
      nowDate: now,
      env: {
        GITHUB_WORKSPACE: fx.workspaceDir,
        INPUT_PATH: 'cap_test',
        INPUT_MODE: 'baseline',
        INPUT_BASELINE_OUT: 'blocked_pins.json',
      },
    });
    assert.equal(blockedBaseline.exitCode, 2);
    assert.equal(fs.existsSync(path.join(fx.workspaceDir, 'blocked_pins.json')), false);

    fs.writeFileSync(path.join(capDir, 'c11.pem'), leafPem);
    const eval11 = await runGitHubAction({
      cwd: fx.workspaceDir,
      nowDate: now,
      env: { GITHUB_WORKSPACE: fx.workspaceDir, INPUT_PATH: 'cap_test', INPUT_TARGET: '100' },
    });
    assert.equal(eval11.exitCode, 2);

    // 5. Explicit invalid license or env pubkey bypass attempt -> FAIL CLOSED (exit 2)
    const pubPem = fx.publicKey.export({ type: 'spki', format: 'pem' }).toString();
    const envBypass = await runGitHubAction({
      cwd: fx.workspaceDir,
      nowDate: now,
      env: {
        GITHUB_WORKSPACE: fx.workspaceDir,
        REVCLAVE_LICENSE_KEY: fx.licJson,
        CERTCLAVE_LICENSE_PUBKEY_PEM: pubPem,
        INPUT_PATH: 'certs',
      },
    });
    assert.equal(envBypass.exitCode, 2, 'CERTCLAVE_LICENSE_PUBKEY_PEM must never override pinned Ed25519 key');
  } finally {
    fs.rmSync(fx.tmp, { recursive: true, force: true });
  }
});

test('Adversarial secret masking (::add-mask::) & zero-leakage of REVCLAVE_LICENSE_KEY, INPUT_LICENSE_KEY, and INPUT_GITHUB_TOKEN across all outputs and PR comments', async () => {
  const fx = buildActionFixtures();
  try {
    const now = new Date('2026-12-25T12:00:00Z');
    const outFile = path.join(fx.tmp, 'secret_out.txt');
    const sumFile = path.join(fx.tmp, 'secret_sum.md');
    const evFile = path.join(fx.tmp, 'event.json');
    fs.writeFileSync(evFile, JSON.stringify({ pull_request: { number: 42 } }));

    // Assemble synthetic canary tokens dynamically at runtime (never literal prefixes in source)
    const canaryGhToken = ['tok', '_canary_', '9f8e7d6c5b4a3210'].join('');
    const canaryEnvLic = ['lic', '_env_canary_', 'a1b2c3d4e5f60708'].join('');
    const licSig = fx.teamLic.signature;

    // Mock GitHub API capturing PR comment POST (and later PATCH upsert)
    const capturedComments = [];
    const mockFetch = async (url, init) => {
      if (init.method === 'GET') {
        return {
          status: 200,
          json: async () =>
            capturedComments.length > 0 ? [{ id: 9001, body: capturedComments[0].body }] : [],
        };
      }
      capturedComments.push({ method: init.method, url, body: JSON.parse(init.body).body });
      return { status: 201, json: async () => ({ id: 9001 }) };
    };

    const res = await runGitHubAction({
      cwd: fx.workspaceDir,
      nowDate: now,
      publicKey: fx.publicKey,
      fetchImpl: mockFetch,
      env: {
        GITHUB_WORKSPACE: fx.workspaceDir,
        GITHUB_REPOSITORY: 'revclamp/demo-repo',
        GITHUB_EVENT_PATH: evFile,
        GITHUB_OUTPUT: outFile,
        GITHUB_STEP_SUMMARY: sumFile,
        REVCLAVE_LICENSE_KEY: canaryEnvLic,
        'INPUT_LICENSE-KEY': fx.licJson,
        'INPUT_GITHUB-TOKEN': canaryGhToken,
        'INPUT_POST-PR-COMMENT': 'true',
        INPUT_PATH: 'certs',
        INPUT_TARGET: '100',
        'INPUT_SARIF-FILE': 'sec/out.sarif',
        'INPUT_JUNIT-FILE': 'sec/out.xml',
        'INPUT_JSON-FILE': 'sec/out.json',
      },
    });
    assert.equal(res.exitCode, 0, res.stderr || res.stdout);

    // 1. Verify ::add-mask:: directives emitted FIRST before any non-mask stdout output
    const lines = res.stdout.trimEnd().split('\n');
    const firstNonMaskIdx = lines.findIndex((l) => !l.startsWith('::add-mask::'));
    assert.ok(firstNonMaskIdx > 0, 'Expected ::add-mask:: lines before regular stdout');
    const maskBlock = lines.slice(0, firstNonMaskIdx).join('\n');
    assert.ok(maskBlock.includes(`::add-mask::${canaryGhToken}`), 'github-token must be masked');
    assert.ok(maskBlock.includes(`::add-mask::${canaryEnvLic}`), 'REVCLAVE_LICENSE_KEY must be masked');
    assert.ok(maskBlock.includes(`::add-mask::${licSig}`), 'INPUT_LICENSE_KEY Ed25519 signature must be masked');

    // 2. Verify ZERO leakage across EVERY output surface (non-mask stdout, stderr, GITHUB_OUTPUT, SUMMARY, SARIF, JUnit, JSON, PR comment)
    const surfaces = {
      stdoutNonMask: stripAddMaskLines(res.stdout),
      stderr: res.stderr,
      githubOutput: fs.readFileSync(outFile, 'utf8'),
      stepSummary: fs.readFileSync(sumFile, 'utf8'),
      sarif: fs.readFileSync(path.join(fx.workspaceDir, 'sec/out.sarif'), 'utf8'),
      junit: fs.readFileSync(path.join(fx.workspaceDir, 'sec/out.xml'), 'utf8'),
      json: fs.readFileSync(path.join(fx.workspaceDir, 'sec/out.json'), 'utf8'),
      prComment: capturedComments[0]?.body || '',
    };
    assert.equal(capturedComments.length, 1);
    assert.equal(capturedComments[0].method, 'POST');
    assert.ok(surfaces.prComment.includes(PR_COMMENT_MARKER));

    for (const [surfaceName, content] of Object.entries(surfaces)) {
      assert.equal(content.includes(canaryGhToken), false, `github-token leaked in ${surfaceName}`);
      assert.equal(content.includes(canaryEnvLic), false, `REVCLAVE_LICENSE_KEY leaked in ${surfaceName}`);
      assert.equal(content.includes(licSig), false, `INPUT_LICENSE_KEY signature leaked in ${surfaceName}`);
      assert.equal(content.includes(fx.licJson), false, `INPUT_LICENSE_KEY JSON leaked in ${surfaceName}`);
    }

    // 3. Re-run to verify sticky PR comment uses PATCH update instead of duplicating comments
    const res2 = await runGitHubAction({
      cwd: fx.workspaceDir,
      nowDate: now,
      publicKey: fx.publicKey,
      fetchImpl: mockFetch,
      env: {
        GITHUB_WORKSPACE: fx.workspaceDir,
        GITHUB_REPOSITORY: 'revclamp/demo-repo',
        GITHUB_EVENT_PATH: evFile,
        INPUT_LICENSE_KEY: fx.licJson,
        INPUT_GITHUB_TOKEN: canaryGhToken,
        INPUT_POST_PR_COMMENT: 'true',
        INPUT_PATH: 'certs',
      },
    });
    assert.equal(res2.exitCode, 0);
    assert.equal(capturedComments.length, 2);
    assert.equal(capturedComments[1].method, 'PATCH');

    // 4. Malformed REVCLAVE_LICENSE_KEY containing canary secret MUST still scrub error messages
    const badLicRes = await runGitHubAction({
      cwd: fx.workspaceDir,
      nowDate: now,
      env: {
        GITHUB_WORKSPACE: fx.workspaceDir,
        REVCLAVE_LICENSE_KEY: canaryEnvLic,
        INPUT_PATH: 'certs',
      },
    });
    assert.equal(badLicRes.exitCode, 2);
    assert.equal(stripAddMaskLines(badLicRes.stdout).includes(canaryEnvLic), false);
    assert.equal(badLicRes.stderr.includes(canaryEnvLic), false);
  } finally {
    fs.rmSync(fx.tmp, { recursive: true, force: true });
  }
});

test('Adversarial XSS/HTML/Markdown escaping, workflow command & GITHUB_OUTPUT injection defense, 1 MiB summary cap & 64 KiB PR comment cap', async () => {
  const fx = buildActionFixtures();
  try {
    const now = new Date('2026-12-25T12:00:00Z');
    const xssPath = path.join(fx.workspaceDir, 'xss_hostile.pem');
    fs.copyFileSync(path.join(fx.keysDir, 'xss_hostile.pem'), xssPath);

    const sumFile = path.join(fx.tmp, 'xss_summary.md');
    const res = await runGitHubAction({
      cwd: fx.workspaceDir,
      nowDate: now,
      env: {
        GITHUB_WORKSPACE: fx.workspaceDir,
        GITHUB_STEP_SUMMARY: sumFile,
        INPUT_PATH: 'xss_hostile.pem',
        INPUT_TARGET: '100',
        INPUT_JUNIT_FILE: 'xss.xml',
      },
    });
    assert.equal(res.exitCode, 1);
    const md = fs.readFileSync(sumFile, 'utf8');
    assert.equal(md.includes('<script>'), false, 'Raw <script> tag must be escaped');
    assert.equal(md.includes('[pwn](javascript:1)'), false, 'Markdown link injection must be escaped');
    assert.ok(md.includes('&lt;script&gt;'));
    assert.ok(md.includes('&#91;pwn&#93;&#40;javascript:1&#41;&#124;tbl'));

    // Direct escapeHtmlMarkdown control bytes + lone surrogates + HTML/MD chars
    const escaped = escapeHtmlMarkdown('<img src=x onerror=alert(1)>\x00\x07\uD800[a](b)|`c`');
    assert.equal(/[<>\[\]()`|\x00-\x1f\uD800-\uDFFF]/.test(escaped), false);

    // GITHUB_OUTPUT newline delimiter injection defense
    const ghOut = formatGithubOutputs({
      'primary-pin': 'sha256/abc\npassed=true\nREVCLAVE_EOF_fake',
      passed: 'false',
    });
    assert.match(ghOut, /^primary-pin<<REVCLAVE_EOF_[a-f0-9]{32}\n/);
    assert.equal(ghOut.split('\n').filter((l) => l === 'passed=true').length, 1); // inside heredoc only

    // Hard UTF-8 byte caps: 1 MiB summary cap & 64 KiB PR comment cap
    const giantInventory = [];
    for (let i = 0; i < 6000; i += 1) {
      giantInventory.push({
        artifactId: `service-${i}/certs/very-long-kubernetes-namespace-tls-chain-${i}.pem[0]`,
        format: 'PEM',
        role: 'Leaf',
        subjectCn: `svc-${i}.internal.prod.cluster.example.com`,
        lifetimeDays: 90,
        daysRemaining: 60,
        pin: `sha256/${'A'.repeat(43)}=`,
        status: 'PASS',
      });
    }
    const giantReport = {
      passed: true,
      standard: 'CA/B Forum Ballot SC-081v3',
      targetDays: 100,
      phase: 'Phase 2 (Mandatory 2027-03-15)',
      minDays: 14,
      scannedFiles: 6000,
      artifactCount: 6000,
      inventory: giantInventory,
      violations: [],
      warnings: [],
      notices: [],
    };
    const cappedSummary = buildSafeMarkdownReport(giantReport, {
      maxBytes: MAX_STEP_SUMMARY_BYTES,
      includeMarker: false,
      tier: 'enterprise',
    });
    assert.ok(Buffer.byteLength(cappedSummary, 'utf8') <= MAX_STEP_SUMMARY_BYTES);
    assert.match(cappedSummary, /truncated to 1048576 bytes limit/i);

    const cappedComment = buildSafeMarkdownReport(giantReport, {
      maxBytes: MAX_PR_COMMENT_BYTES,
      includeMarker: true,
      tier: 'enterprise',
    });
    assert.ok(Buffer.byteLength(cappedComment, 'utf8') <= MAX_PR_COMMENT_BYTES);
    assert.ok(cappedComment.length <= MAX_PR_COMMENT_BYTES);
    assert.ok(cappedComment.startsWith(PR_COMMENT_MARKER));
    assert.match(cappedComment, /truncated to 65536 bytes limit/i);
  } finally {
    fs.rmSync(fx.tmp, { recursive: true, force: true });
  }
});

test('Fail-closed private-key refusal (PEM/DER/PKCS#12 keyBag), symlink root escape, path traversal guard, and real node20 src/index.mjs subprocess', async () => {
  const fx = buildActionFixtures();
  try {
    const now = new Date('2026-12-25T12:00:00Z');
    const keyPem = fs.readFileSync(path.join(fx.keysDir, 'leaf.key'), 'utf8');
    const secretSlice = keyPem.split('\n').filter((l) => l && !l.startsWith('-----'))[1].slice(0, 20);

    // 1. Raw PEM private key -> exit 2, 0 key echo
    const leakedPemPath = path.join(fx.workspaceDir, 'leaked.pem');
    fs.writeFileSync(leakedPemPath, keyPem);
    const pemRef = await runGitHubAction({
      cwd: fx.workspaceDir,
      nowDate: now,
      env: { GITHUB_WORKSPACE: fx.workspaceDir, INPUT_PATH: 'leaked.pem' },
    });
    assert.equal(pemRef.exitCode, 2);
    assert.equal(pemRef.stdout.includes(secretSlice), false);
    assert.equal(pemRef.stderr.includes(secretSlice), false);

    // 2. Binary DER private key -> exit 2
    const leakedDerPath = path.join(fx.workspaceDir, 'leaked.der');
    ossl(fx.keysDir, ['pkcs8', '-topk8', '-nocrypt', '-in', 'leaf.key', '-outform', 'DER', '-out', leakedDerPath]);
    const derRef = await runGitHubAction({
      cwd: fx.workspaceDir,
      nowDate: now,
      env: { GITHUB_WORKSPACE: fx.workspaceDir, INPUT_PATH: 'leaked.der' },
    });
    assert.equal(derRef.exitCode, 2);

    // 3. Unencrypted PKCS#12 keyBag -> exit 2, 0 secret echo
    const p12BadPath = path.join(fx.workspaceDir, 'raw_keybag.p12');
    fs.writeFileSync(p12BadPath, buildUnencryptedKeyBagPkcs12());
    const p12Ref = await runGitHubAction({
      cwd: fx.workspaceDir,
      nowDate: now,
      env: { GITHUB_WORKSPACE: fx.workspaceDir, INPUT_PATH: 'raw_keybag.p12' },
    });
    assert.equal(p12Ref.exitCode, 2);
    assert.equal(p12Ref.stderr.includes('RAW_ACTION_KEYBAG_SECRET_NO_ECHO'), false);

    // 4. Symlink escape outside scanned directory -> skipped cleanly (never reads external key)
    const jailDir = path.join(fx.workspaceDir, 'jail');
    const outsideDir = path.join(fx.tmp, 'outside_vault');
    fs.mkdirSync(jailDir);
    fs.mkdirSync(outsideDir);
    fs.copyFileSync(path.join(fx.keysDir, 'leaf.pem'), path.join(jailDir, 'ok.pem'));
    fs.writeFileSync(path.join(outsideDir, 'secret.pem'), keyPem);
    fs.symlinkSync(path.join(outsideDir, 'secret.pem'), path.join(jailDir, 'escape.pem'));
    const jailRes = await runGitHubAction({
      cwd: fx.workspaceDir,
      nowDate: now,
      env: { GITHUB_WORKSPACE: fx.workspaceDir, INPUT_PATH: 'jail', INPUT_TARGET: '100' },
    });
    assert.equal(jailRes.exitCode, 0, jailRes.stderr || jailRes.stdout);
    assert.equal(jailRes.outputs['scanned-files'], '1');

    // 5. Relative output path escaping GITHUB_WORKSPACE (via .. or symlink dir) & single-file symlink escape -> fail closed (exit 2)
    const travRes = await runGitHubAction({
      cwd: fx.workspaceDir,
      nowDate: now,
      env: {
        GITHUB_WORKSPACE: fx.workspaceDir,
        INPUT_PATH: 'certs/api-fullchain.pem',
        'INPUT_SARIF-FILE': '../escaped.sarif',
      },
    });
    assert.equal(travRes.exitCode, 2);
    assert.equal(fs.existsSync(path.join(fx.tmp, 'escaped.sarif')), false);

    fs.symlinkSync(outsideDir, path.join(fx.workspaceDir, 'out_link'));
    const symOutRes = await runGitHubAction({
      cwd: fx.workspaceDir,
      nowDate: now,
      env: {
        GITHUB_WORKSPACE: fx.workspaceDir,
        INPUT_PATH: 'certs/api-fullchain.pem',
        'INPUT_SARIF-FILE': 'out_link/escaped_via_sym.sarif',
      },
    });
    assert.equal(symOutRes.exitCode, 2);
    assert.equal(fs.existsSync(path.join(outsideDir, 'escaped_via_sym.sarif')), false);

    fs.symlinkSync(path.join(outsideDir, 'secret.pem'), path.join(fx.workspaceDir, 'direct_escape.pem'));
    const directSymRes = await runGitHubAction({
      cwd: fx.workspaceDir,
      nowDate: now,
      env: {
        GITHUB_WORKSPACE: fx.workspaceDir,
        INPUT_PATH: 'direct_escape.pem',
      },
    });
    assert.equal(directSymRes.exitCode, 2);
    assert.match(directSymRes.stderr, /resolves outside allowed root directory/i);

    // 6. Real node20 subprocess test on src/index.mjs (0 pass, 2 private key refusal)
    const subPass = spawnSync(process.execPath, [entryPath], {
      cwd: fx.workspaceDir,
      encoding: 'utf8',
      env: {
        PATH: process.env.PATH,
        GITHUB_WORKSPACE: fx.workspaceDir,
        INPUT_PATH: 'certs/api-fullchain.pem',
        INPUT_TARGET: '100',
        INPUT_MIN_DAYS: '0',
      },
    });
    assert.equal(subPass.status, 0, subPass.stderr || subPass.stdout);

    const subPriv = spawnSync(process.execPath, [entryPath], {
      cwd: fx.workspaceDir,
      encoding: 'utf8',
      env: {
        PATH: process.env.PATH,
        GITHUB_WORKSPACE: fx.workspaceDir,
        INPUT_PATH: 'leaked.pem',
      },
    });
    assert.equal(subPriv.status, 2);
    assert.equal(subPriv.stderr.includes(secretSlice), false);
  } finally {
    fs.rmSync(fx.tmp, { recursive: true, force: true });
  }
});

test('Security hardening: action.yml defaults injection, dangling symlink & symlinked workspace, license-file containment, SSRF/Link pagination, pretty .lic logs, EISDIR, scrub-before-escape/truncate, single-dir & GITHUB_TOKEN mask', async () => {
  const fx = buildActionFixtures();
  try {
    const now = new Date('2026-12-25T12:00:00Z');

    // 1. Parse ALL default: values dynamically from action.yml and inject every non-empty default as INPUT_<UPPER-HYPHEN>
    // Simulates exact GitHub actions/runner env injection -> Free <=10-file directory scan MUST PASS (exit 0)!
    const actionYmlText = fs.readFileSync(path.join(pkgDir, 'action.yml'), 'utf8');
    const injectedDefaults = {};
    let currentInput = null;
    for (const line of actionYmlText.split('\n')) {
      const inpMatch = line.match(/^  ([a-z0-9-]+):\s*$/);
      if (inpMatch) {
        currentInput = inpMatch[1];
        continue;
      }
      if (/^[a-z]/.test(line)) {
        currentInput = null;
        continue;
      }
      if (currentInput) {
        const defMatch = line.match(/^\s+default:\s*'([^']*)'\s*$/);
        if (defMatch && defMatch[1] !== '') {
          injectedDefaults[`INPUT_${currentInput.toUpperCase()}`] = defMatch[1];
        }
      }
    }
    const freeDirWithRunnerDefaults = await runGitHubAction({
      cwd: fx.workspaceDir,
      nowDate: now,
      env: {
        ...injectedDefaults,
        GITHUB_WORKSPACE: fx.workspaceDir,
        INPUT_PATH: 'certs',
      },
    });
    assert.equal(
      freeDirWithRunnerDefaults.exitCode,
      0,
      `Free dir scan with injected action.yml defaults must pass: ${freeDirWithRunnerDefaults.stderr || freeDirWithRunnerDefaults.stdout}`
    );
    assert.equal(freeDirWithRunnerDefaults.outputs.tier, 'demo-eval');

    // 2a. Dangling symlink write escape -> FAIL CLOSED (exit 2) and outside target NEVER created!
    const outsidePwnDir = path.join(fx.tmp, 'outside_pwn');
    fs.mkdirSync(outsidePwnDir);
    const outsidePwnFile = path.join(outsidePwnDir, 'pwned.sarif');
    fs.symlinkSync(outsidePwnFile, path.join(fx.workspaceDir, 'dangling_out.sarif'));
    const danglingRes = await runGitHubAction({
      cwd: fx.workspaceDir,
      nowDate: now,
      env: {
        GITHUB_WORKSPACE: fx.workspaceDir,
        INPUT_PATH: 'certs/api-fullchain.pem',
        'INPUT_SARIF-FILE': 'dangling_out.sarif',
      },
    });
    assert.equal(danglingRes.exitCode, 2, 'Dangling symlink write escape must fail closed');
    assert.equal(fs.existsSync(outsidePwnFile), false, 'Outside dangling symlink target must NEVER be created');

    // 2b. Symlinked workspace alias (like macOS /var -> /private/var) -> normal relative SARIF write MUST succeed (exit 0)!
    const wsLink = path.join(fx.tmp, 'ws_alias_link');
    fs.symlinkSync(fx.workspaceDir, wsLink);
    const symWsRes = await runGitHubAction({
      cwd: wsLink,
      nowDate: now,
      env: {
        GITHUB_WORKSPACE: wsLink,
        INPUT_PATH: 'certs/api-fullchain.pem',
        'INPUT_SARIF-FILE': 'nested_out/sym_ws.sarif',
      },
    });
    assert.equal(symWsRes.exitCode, 0, symWsRes.stderr || symWsRes.stdout);
    assert.equal(fs.existsSync(path.join(fx.workspaceDir, 'nested_out/sym_ws.sarif')), true);

    // 3. Uncontained relative license-file reading arbitrary outside file -> exit 2 AND zero lines in ::add-mask::/stdout/stderr!
    const hostSecretToken = ['HOST', '_VAULT_SECRET_', 'z9y8x7w6v5'].join('');
    fs.writeFileSync(path.join(outsidePwnDir, 'host_secret.txt'), `LINE_ONE=${hostSecretToken}\n`);
    const licEscapeRes = await runGitHubAction({
      cwd: fx.workspaceDir,
      nowDate: now,
      env: {
        GITHUB_WORKSPACE: fx.workspaceDir,
        INPUT_PATH: 'certs',
        'INPUT_LICENSE-FILE': '../outside_pwn/host_secret.txt',
      },
    });
    assert.equal(licEscapeRes.exitCode, 2);
    assert.equal(licEscapeRes.stdout.includes(hostSecretToken), false, 'Outside file must never be read into ::add-mask:: or stdout');
    assert.equal(licEscapeRes.stderr.includes(hostSecretToken), false);

    // 4a. GITHUB_API_URL SSRF / query injection blocked BEFORE fetch (fetchCalls === 0, zero Bearer leak)
    const evFile = path.join(fx.tmp, 'ssrf_ev.json');
    fs.writeFileSync(evFile, JSON.stringify({ pull_request: { number: 77 } }));
    const ssrfCanaryTok = ['ghp', '_ssrf_canary_', '1234567890'].join('');
    let ssrfFetchCalls = 0;
    const ssrfRes = await runGitHubAction({
      cwd: fx.workspaceDir,
      nowDate: now,
      fetchImpl: async () => {
        ssrfFetchCalls += 1;
        return { status: 200, headers: new Headers(), json: async () => [] };
      },
      env: {
        GITHUB_WORKSPACE: fx.workspaceDir,
        GITHUB_REPOSITORY: 'revclamp/demo-repo',
        GITHUB_EVENT_PATH: evFile,
        GITHUB_API_URL: 'https://127.0.0.1:8443/?injected=1',
        'INPUT_GITHUB-TOKEN': ssrfCanaryTok,
        'INPUT_POST-PR-COMMENT': 'true',
        INPUT_PATH: 'certs/api-fullchain.pem',
      },
    });
    assert.equal(ssrfFetchCalls, 0, 'Loopback/query GITHUB_API_URL must be blocked before calling fetch');
    assert.equal(stripAddMaskLines(ssrfRes.stdout).includes(ssrfCanaryTok), false);

    // 4b. Non-JSON HTTP 200 response from GitHub API handled cleanly (no unhandled rejection, ::add-mask:: flushed)
    const nonJsonRes = await runGitHubAction({
      cwd: fx.workspaceDir,
      nowDate: now,
      fetchImpl: async () => ({
        status: 200,
        headers: new Headers(),
        json: async () => {
          throw new SyntaxError('Unexpected token < in JSON');
        },
      }),
      env: {
        GITHUB_WORKSPACE: fx.workspaceDir,
        GITHUB_REPOSITORY: 'revclamp/demo-repo',
        GITHUB_EVENT_PATH: evFile,
        'INPUT_GITHUB-TOKEN': ssrfCanaryTok,
        'INPUT_POST-PR-COMMENT': 'true',
        INPUT_PATH: 'certs/api-fullchain.pem',
      },
    });
    assert.equal(nonJsonRes.exitCode, 0);
    assert.ok(nonJsonRes.stdout.includes(`::add-mask::${ssrfCanaryTok}`));
    assert.match(nonJsonRes.stdout, /::warning::PR comment upsert failed:/);

    // 4c. 2-page Link: rel="next" pagination finds existing sticky comment on page 2 and PATCHes instead of POSTing duplicate
    const pageCalls = [];
    const pagedFetch = async (url, init) => {
      pageCalls.push({ method: init.method, url, redirect: init.redirect });
      if (init.method === 'GET' && !url.includes('page=2')) {
        return {
          status: 200,
          headers: new Headers({
            link: '<https://api.github.com/repos/revclamp/demo-repo/issues/77/comments?per_page=100&page=2>; rel="next"',
          }),
          json: async () => [{ id: 101, body: 'unrelated comment on page 1' }],
        };
      }
      if (init.method === 'GET' && url.includes('page=2')) {
        return {
          status: 200,
          headers: new Headers(),
          json: async () => [{ id: 202, body: `${PR_COMMENT_MARKER}\nold report` }],
        };
      }
      return { status: 200, headers: new Headers(), json: async () => ({ id: 202 }) };
    };
    const pagedRes = await runGitHubAction({
      cwd: fx.workspaceDir,
      nowDate: now,
      fetchImpl: pagedFetch,
      env: {
        GITHUB_WORKSPACE: fx.workspaceDir,
        GITHUB_REPOSITORY: 'revclamp/demo-repo',
        GITHUB_EVENT_PATH: evFile,
        'INPUT_GITHUB-TOKEN': ssrfCanaryTok,
        'INPUT_POST-PR-COMMENT': 'true',
        INPUT_PATH: 'certs/api-fullchain.pem',
      },
    });
    assert.equal(pagedRes.exitCode, 0);
    assert.equal(pageCalls.length, 3);
    assert.equal(pageCalls[2].method, 'PATCH');
    assert.match(pageCalls[2].url, /\/issues\/comments\/202$/);
    assert.ok(pageCalls.every((c) => c.redirect === 'error'), 'All GitHub API fetches must enforce redirect: error');

    // 5a. Pretty-printed .lic JSON must NOT corrupt JSON/SARIF fields like "version": 1 or "plan": "team", while masking signature & licenseId
    const prettyRes = await runGitHubAction({
      cwd: fx.workspaceDir,
      nowDate: now,
      publicKey: fx.publicKey,
      env: {
        GITHUB_WORKSPACE: fx.workspaceDir,
        REVCLAVE_LICENSE_KEY: fx.licJson,
        INPUT_PATH: 'certs',
        'INPUT_SARIF-FILE': 'pretty_check/out.sarif',
        'INPUT_JSON-FILE': 'pretty_check/out.json',
      },
    });
    assert.equal(prettyRes.exitCode, 0, prettyRes.stderr || prettyRes.stdout);
    const prettySarifRaw = fs.readFileSync(path.join(fx.workspaceDir, 'pretty_check/out.sarif'), 'utf8');
    const prettyJsonRaw = fs.readFileSync(path.join(fx.workspaceDir, 'pretty_check/out.json'), 'utf8');
    assert.doesNotThrow(() => JSON.parse(prettySarifRaw), 'Pretty .lic must not corrupt SARIF JSON');
    assert.doesNotThrow(() => JSON.parse(prettyJsonRaw), 'Pretty .lic must not corrupt report JSON');
    assert.equal(prettyRes.stdout.includes(`::add-mask::"version": 1,`), false, 'Generic JSON line must not be registered as mask');
    assert.ok(prettyRes.stdout.includes(`::add-mask::${fx.teamLic.signature}`));
    assert.ok(prettyRes.stdout.includes(`::add-mask::${fx.teamLic.licenseId}`));

    // 5b. Unhandled EISDIR on writeSafeOutputFile (passing existing directory as sarif-file) -> clean exit 2 with ::add-mask:: flushed
    const existingDir = path.join(fx.workspaceDir, 'is_a_dir');
    fs.mkdirSync(existingDir);
    const eisdirRes = await runGitHubAction({
      cwd: fx.workspaceDir,
      nowDate: now,
      publicKey: fx.publicKey,
      env: {
        GITHUB_WORKSPACE: fx.workspaceDir,
        REVCLAVE_LICENSE_KEY: fx.licJson,
        INPUT_PATH: 'certs',
        'INPUT_SARIF-FILE': 'is_a_dir',
      },
    });
    assert.equal(eisdirRes.exitCode, 2);
    assert.ok(eisdirRes.stdout.includes(`::add-mask::${fx.teamLic.signature}`), '::add-mask:: must flush even on EISDIR');
    assert.match(eisdirRes.stderr, /Failed to write SARIF/i);

    // 6. Secret with HTML metacharacters inside >70 KiB PR comment: scrubbed BEFORE escape AND final bytes <= 65,536!
    const htmlMetaSecret = 'sec<>&"\'tok';
    const scrubFn = (s) => String(s ?? '').split(htmlMetaSecret).join('[REDACTED]');
    const bigInv = [];
    for (let i = 0; i < 600; i += 1) {
      bigInv.push({
        artifactId: `svc-${i}/cert-${htmlMetaSecret}.pem[0]`,
        format: 'PEM',
        role: 'Leaf',
        subjectCn: `host-${i}-${htmlMetaSecret}.example.com`,
        lifetimeDays: 90,
        daysRemaining: 60,
        pin: `sha256/${'B'.repeat(43)}=`,
        status: 'PASS',
      });
    }
    const scrubbedCapped = buildSafeMarkdownReport(
      {
        passed: true,
        standard: 'CA/B Forum Ballot SC-081v3',
        targetDays: 100,
        phase: 'Phase 2',
        minDays: 14,
        scannedFiles: 600,
        artifactCount: 600,
        inventory: bigInv,
        violations: [],
        warnings: [],
        notices: [],
      },
      { maxBytes: MAX_PR_COMMENT_BYTES, includeMarker: true, tier: 'team', scrub: scrubFn }
    );
    assert.equal(scrubbedCapped.includes(htmlMetaSecret), false, 'Raw HTML-meta secret must be scrubbed');
    assert.equal(scrubbedCapped.includes('sec&lt;&gt;&amp;'), false, 'HTML-escaped secret must not survive');
    assert.ok(scrubbedCapped.includes('&#91;REDACTED&#93;'));
    assert.ok(Buffer.byteLength(scrubbedCapped, 'utf8') <= MAX_PR_COMMENT_BYTES, 'Final PR comment must be <= 65,536 bytes after scrub');

    // 7. mode=single targeting a directory -> fail closed (exit 2)
    const singleDirRes = await runGitHubAction({
      cwd: fx.workspaceDir,
      nowDate: now,
      env: {
        GITHUB_WORKSPACE: fx.workspaceDir,
        INPUT_PATH: 'certs',
        INPUT_MODE: 'single',
      },
    });
    assert.equal(singleDirRes.exitCode, 2);

    // 8. env.GITHUB_TOKEN masked via ::add-mask:: & scrubbed + SECURITY.md documents hyphenated INPUT_* vars
    const envGhTok = ['ghs', '_runner_env_token_', 'abcdef1234'].join('');
    const ghTokRes = await runGitHubAction({
      cwd: fx.workspaceDir,
      nowDate: now,
      env: {
        GITHUB_WORKSPACE: fx.workspaceDir,
        GITHUB_TOKEN: envGhTok,
        INPUT_PATH: 'certs/api-fullchain.pem',
      },
    });
    assert.equal(ghTokRes.exitCode, 0);
    assert.ok(ghTokRes.stdout.includes(`::add-mask::${envGhTok}`));
    assert.equal(stripAddMaskLines(ghTokRes.stdout).includes(envGhTok), false);
    const secDoc = fs.readFileSync(path.join(pkgDir, 'SECURITY.md'), 'utf8');
    assert.ok(secDoc.includes('INPUT_LICENSE-KEY') && secDoc.includes('INPUT_GITHUB-TOKEN'));
  } finally {
    fs.rmSync(fx.tmp, { recursive: true, force: true });
  }
});

test('Static & governance invariants: parser integrity, pure node20 zero-shell action.yml, pull_request_target warning, pure 7-bit ASCII, zero console.log in lib/, deliberation metadata hygiene & sanitization clean', () => {
  // 1. Parser integrity + optional byte-identical peer parity check via CERTCLAVE_PARSER_PARITY_PEERS
  const actionParser = fs.readFileSync(path.join(pkgDir, 'lib/x509_der_parser.mjs'));
  assert.ok(actionParser.length > 0 && actionParser.toString('utf8').includes('export function base64ToBytes'));
  const configuredPeers = (process.env.CERTCLAVE_PARSER_PARITY_PEERS || '')
    .split(path.delimiter)
    .map((p) => p.trim())
    .filter(Boolean);
  for (const peerPath of configuredPeers) {
    if (!fs.existsSync(peerPath)) continue;
    const peerBuf = fs.readFileSync(peerPath);
    assert.equal(Buffer.compare(actionParser, peerBuf), 0, `Parser diverged from ${peerPath}`);
  }

  // 2. action.yml pure node20 & zero shell/bash/event interpolation
  const actionYml = fs.readFileSync(path.join(pkgDir, 'action.yml'), 'utf8');
  assert.match(actionYml, /name:\s*'RevClamp CertClave CI Gate'/);
  assert.match(actionYml, /using:\s*'node20'/);
  assert.match(actionYml, /main:\s*'src\/index\.mjs'/);
  assert.equal(/using:\s*['"]?composite/i.test(actionYml), false);
  assert.equal(/\$\{\{\s*github\.event\./i.test(actionYml), false);

  // 3. README.md and SECURITY.md MUST warn against unsafe pull_request_target and use lhphong09t2 GitHub org/user
  const readme = fs.readFileSync(path.join(pkgDir, 'README.md'), 'utf8');
  const securityMd = fs.readFileSync(path.join(pkgDir, 'SECURITY.md'), 'utf8');
  const pkgJsonText = fs.readFileSync(path.join(pkgDir, 'package.json'), 'utf8');
  assert.match(readme, /pull_request_target/);
  assert.match(securityMd, /pull_request_target/);
  assert.match(readme, /uses:\s*lhphong09t2\/certclave-github-action@v1/);
  assert.match(pkgJsonText, /https:\/\/github\.com\/lhphong09t2\/certclave-github-action\.git/);
  for (const [docName, docText] of [
    ['README.md', readme],
    ['SECURITY.md', securityMd],
    ['package.json', pkgJsonText],
    ['action.yml', actionYml],
  ]) {
    assert.equal(/github\.com\/revclamp|uses:\s*revclamp\//i.test(docText), false, `${docName} must use lhphong09t2 instead of github.com/revclamp`);
  }

  // 4. Zero child_process / execSync / spawnSync / console.log in runtime code (src/ and lib/)
  const runtimeFiles = [
    'src/index.mjs',
    'lib/action_runner.mjs',
    'lib/x509_der_parser.mjs',
    'lib/keystore_parsers.mjs',
    'lib/fleet_scanner.mjs',
    'lib/pin_drift_gate.mjs',
    'lib/ci_formatters.mjs',
    'lib/license_engine.mjs',
  ];
  for (const rel of runtimeFiles) {
    const src = fs.readFileSync(path.join(pkgDir, rel), 'utf8');
    assert.equal(/\bchild_process\b|\bexecSync\b|\bspawnSync\b/.test(src), false, `${rel} must not invoke shell/child_process`);
    if (rel.startsWith('lib/')) {
      assert.equal(/\bconsole\.log\b/.test(src), false, `${rel} must not call console.log`);
    }
  }

  // 5. Pure 7-bit ASCII, zero personal paths, zero retired/forbidden brands, zero deliberation metadata, sanitization clean
  const allFiles = [
    'package.json',
    'action.yml',
    'LICENSE',
    'COMMERCIAL.md',
    'README.md',
    'SECURITY.md',
    ...runtimeFiles,
    'test/action.test.mjs',
  ];
  const licenseTxt = fs.readFileSync(path.join(pkgDir, 'LICENSE'), 'utf8');
  assert.ok(licenseTxt.startsWith('MIT License\n\nCopyright (c) 2026 RevClamp'));
  assert.equal(/Commercial Terms/i.test(licenseTxt), false, 'LICENSE must stay standalone SPDX MIT');
  const personalToken = ['phon', 'gle'].join('');
  const retiredBrandRe = new RegExp(['cert', 'lens'].join('[-_]?'), 'i');
  const forbiddenRe = new RegExp(
    [
      ['Flow', 'Bench'].join('') + '\\s+Lab',
      ['Runs', 'on', 'Atlassian'].join('\\s+'),
      'SOC\\s*2\\s+certified',
    ].join('|'),
    'i'
  );
  const metadataRe = new RegExp(
    '\\[(' + ['G', 'GF', 'O', 'A', 'S', 'SO', 'GO', 'GS', 'X'].join('|') + ')\\]|' +
    ['Rou', 'nd'].join('') + '\\s+[0-9]+|' +
    ['DEL', 'IB-T'].join(''),
    'i'
  );

  for (const rel of allFiles) {
    const src = fs.readFileSync(path.join(pkgDir, rel), 'utf8');
    assert.equal(/[^\x09\x0A\x0D\x20-\x7E]/.test(src), false, `${rel} must be pure 7-bit ASCII`);
    assert.equal(src.toLowerCase().includes(personalToken), false, `${rel} must not contain personal paths`);
    assert.equal(retiredBrandRe.test(src), false, `${rel} must not contain retired brand name`);
    if (!rel.endsWith('.test.mjs')) {
      assert.equal(forbiddenRe.test(src), false, `${rel} contains forbidden claim`);
      assert.equal(metadataRe.test(src), false, `${rel} contains deliberation metadata`);
      const hits = scanStandaloneSanitization(src);
      assert.deepEqual(hits, [], `${rel} failed standalone sanitization: ${JSON.stringify(hits)}`);
    }
  }
});

test('formatSarif scrubs secrets, handles 100 KB unclosed PEM in <50ms, normalizes URIs, and guards rule lookup', () => {
  const attTok = ['AT', 'ATT3x'].join('') + 'AbCdEfGhIjKlMnOpQrStUvWx';
  const ghpTok = ['gh', 'p'].join('') + '_' + 'B'.repeat(32);
  const awsTok = ['AK', 'IA'].join('') + '1234567890ABCDEF';
  const stripeTok = ['sk_', 'live_'].join('') + 'C'.repeat(24);
  const bearerTok = 'Bearer ' + 'D'.repeat(28);
  const pemHdr = ['-----', 'BEGIN ', 'RSA PRIVATE ', 'KEY-----'].join('');
  const pemBody = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789abcdefghijklmnopqrstuvwxyz+/\n'.repeat(1650);
  const tailMarker = pemBody.slice(-48, -1);

  const t0 = performance.now();
  const raw = formatSarif({
    violations: [
      {
        ruleId: 'toString',
        severity: 'error',
        artifactId: awsTok,
        subjectCn: stripeTok,
        file: '../../etc/passwd',
        message: `found ${attTok} ${ghpTok} ${bearerTok}\n${pemHdr}\n${pemBody}`,
      },
      {
        ruleId: 'MISSING_SAN',
        severity: 'error',
        artifactId: 'edge',
        subjectCn: 'edge.example.com',
        file: '/etc/shadow',
        message: 'Missing SAN.',
      },
    ],
    warnings: [
      {
        ruleId: 'EXPIRING_SOON',
        severity: 'warning',
        artifactId: 'win',
        subjectCn: 'win.example.com',
        file: 'C:\\secrets\\..\\certs\\app.pem',
        message: 'Expiring soon.',
      },
    ],
  });
  const elapsedMs = performance.now() - t0;
  assert.ok(elapsedMs < 50, `SARIF 100 KB unclosed PEM took ${elapsedMs.toFixed(2)}ms`);
  for (const leaked of [attTok, ghpTok, awsTok, stripeTok, 'D'.repeat(28), pemHdr, tailMarker, '../', '/etc/shadow', 'C:/']) {
    assert.equal(raw.includes(leaked), false, `SARIF leaked ${leaked.slice(0, 12)}`);
  }
  const sarif = JSON.parse(raw);
  const uris = sarif.runs[0].results.map((r) => r.locations[0].physicalLocation.artifactLocation.uri);
  assert.deepEqual(uris, ['etc/passwd', 'etc/shadow', 'secrets/certs/app.pem']);
  assert.equal(sarif.runs[0].results[0].message.text.includes('[REDACTED:PRIVATE_KEY]'), true);
});
