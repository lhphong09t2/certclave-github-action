import test from 'node:test';
import assert from 'node:assert/strict';

import { formatSarif, formatJunitXml, sanitizeXml10, scrubSarifText } from '../lib/ci_formatters.mjs';

function makeRng(seed) {
  let a = seed >>> 0;
  return () => {
    a |= 0;
    a = (a + 0x6d2b79f5) | 0;
    let t = Math.imul(a ^ (a >>> 15), 1 | a);
    t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

const PEM_HDR_RSA = ['-----', 'BEGIN ', 'RSA PRIVATE ', 'KEY-----'].join('');
const PEM_END_RSA = ['-----', 'END ', 'RSA PRIVATE ', 'KEY-----'].join('');
const PEM_HDR_EC = ['-----', 'BEGIN ', 'EC PRIVATE ', 'KEY-----'].join('');
const PEM_END_EC = ['-----', 'END ', 'EC PRIVATE ', 'KEY-----'].join('');
const PEM_END_CERT = ['-----', 'END ', 'CERTIFICATE-----'].join('');
const FAKE_GH = ['gh', 'p_', 'aBcDeFgHiJkLmNoPqRsTuVwXyZ012345'].join('');
const FAKE_AWS = ['AK', 'IA', 'IOSFODNN7EXAMPLE'].join('');
const NOISE = ['', '\x00', '\x07', '\x1B', '\x7F', '\u0085', '\u009B', '\uD800', '\uDC00'];

test('fuzz: scrubSarifText resists spoofed END markers, multi-block PEM, and 100 KB unclosed PEM in linear time', () => {
  const rng = makeRng(0xce27c101);
  const t0 = performance.now();

  const spoofed = `${PEM_HDR_RSA}\nMIIEpAIBAAKCAQEASECRET1\n${PEM_END_CERT}\nMIIEpAIBAAKCAQEA_LEAKED_KEY_BODY\n${PEM_END_RSA}\n${PEM_HDR_EC}\nMHcCAQEEI_LEAKED_EC_KEY\n${PEM_END_EC}`;
  const scrubbed = scrubSarifText(spoofed);
  assert.equal(scrubbed.includes('LEAKED_KEY_BODY'), false);
  assert.equal(scrubbed.includes('LEAKED_EC_KEY'), false);
  assert.equal(scrubbed.includes('SECRET1'), false);

  const pBeg = ['-----', 'BEGIN ', 'PRIVATE ', 'KEY-----'].join('');
  const pEnd = ['-----', 'END ', 'PRIVATE ', 'KEY-----'].join('');
  const adj = `${pBeg}\nFIRST_KEY_SECRET\n${pEnd} ${pBeg}\nSECOND_KEY_LEAK\n${pEnd}`;
  const adjScrub = scrubSarifText(adj);
  assert.equal(adjScrub.includes('FIRST_KEY_SECRET'), false);
  assert.equal(adjScrub.includes('SECOND_KEY_LEAK'), false);
  const spoofUncl = scrubSarifText(`${pBeg}\nSECRET_ONE\n${PEM_END_CERT}\nSPOOF_UNCLOSED_LEAK`);
  assert.equal(spoofUncl.includes('SECRET_ONE'), false);
  assert.equal(spoofUncl.includes('SPOOF_UNCLOSED_LEAK'), false);
  assert.equal(/[\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\x9f]/.test(sanitizeXml10('\x7f\u0085\u009b\uD800')), false);

  const unclosed100k = `${PEM_HDR_RSA} `.repeat(4000);
  const t1 = performance.now();
  const res100k = scrubSarifText(unclosed100k);
  assert.ok(performance.now() - t1 < 50, '100 KB unclosed PEM must stay linear < 50ms');
  assert.ok(res100k.includes('[REDACTED:PRIVATE_KEY]'));

  for (let i = 0; i < 500; i += 1) {
    const n = NOISE[Math.floor(rng() * NOISE.length)];
    const out = scrubSarifText(`${n}prefix ${i} ${FAKE_GH} ${FAKE_AWS} suffix`);
    assert.equal(out.includes(FAKE_GH), false);
    assert.equal(out.includes(FAKE_AWS), false);
    assert.equal(/[\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\x9f]/.test(out), false);
  }
  assert.ok(performance.now() - t0 < 250);
});

test('fuzz: formatSarif and formatJunitXml scrub tokens, PEM keys, and illegal XML 1.0 chars (500 seeded cases)', () => {
  const rng = makeRng(0xce27c102);
  const t0 = performance.now();

  const report = {
    inventory: [{ artifactId: 'cert-1', format: 'PEM', subjectCn: `${FAKE_GH}.example` }],
    violations: [
      {
        ruleId: 'EXPIRED',
        severity: 'error',
        artifactId: 'cert-1',
        file: `certs/${FAKE_GH}.pem`,
        subjectCn: `${FAKE_GH}.example`,
        message: `bad ${FAKE_AWS} ${PEM_HDR_RSA}\nSECRETKEYBODY\n${PEM_END_CERT}\nLEAKEDTAIL\n${PEM_END_RSA}`,
      },
    ],
    warnings: [],
  };
  const sarifRaw = formatSarif(report, '1.0.1');
  const sarif = JSON.parse(sarifRaw);
  assert.equal(sarif.version, '2.1.0');
  assert.equal(sarifRaw.includes(FAKE_GH), false);
  assert.equal(sarifRaw.includes(FAKE_AWS), false);
  assert.equal(sarifRaw.includes('SECRETKEYBODY'), false);
  assert.equal(sarifRaw.includes('LEAKEDTAIL'), false);

  const junit = formatJunitXml(report);
  assert.equal(junit.includes(FAKE_GH), false);
  assert.equal(junit.includes(FAKE_AWS), false);
  assert.equal(junit.includes('SECRETKEYBODY'), false);
  assert.equal(junit.includes('LEAKEDTAIL'), false);

  for (let i = 0; i < 500; i += 1) {
    const n = NOISE[Math.floor(rng() * NOISE.length)];
    const xml = formatJunitXml({
      inventory: [{ artifactId: `a-${i}`, format: 'PEM', subjectCn: `${n}host<&>"'${i}` }],
      violations: [],
      warnings: [],
    });
    assert.equal(/[\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\x9f]/.test(xml), false);
    assert.ok(xml.includes('<testsuites'));
  }
  assert.ok(performance.now() - t0 < 250);
});
