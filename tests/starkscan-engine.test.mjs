import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import vm from 'node:vm';

const code = fs.readFileSync(path.resolve('js/starkscan-engine.js'), 'utf8');
const sandbox = { window: {}, globalThis: {} };
sandbox.globalThis = sandbox;
vm.runInNewContext(code, sandbox);
const engine = sandbox.StarkScanEngine;

test('redacts secret middle while keeping head 4 and tail 2 characters', () => {
  const token = 'ghp_1234567890abcdefghijklmnopqrstuvwxyz';
  const redacted = engine.redactSecret(token);
  assert.ok(redacted.startsWith('ghp_'));
  assert.ok(redacted.endsWith('yz'));
  assert.ok(!redacted.includes('1234567890'));
});

test('confinement gate refuses sibling prefix and outside symlinks', () => {
  assert.equal(engine.isPathInsideScope('/data/secrets/key.pem', ['/data/sec']), false);
  assert.equal(engine.isPathInsideScope('/data/sec/file.txt', ['/data/sec']), true);

  const res = engine.runVirtualScan({
    scopeRoots: ['/workspace/audit'],
    minSeverity: 'INFO',
    files: [
      {
        path: '/workspace/audit/escape_link',
        symlinkTarget: '/etc/passwd',
        content: 'ghp_7Kx9mPqR2vN8wL4sT6yB1zC3dF5gH8jK0mN2p',
      },
    ],
  });

  assert.equal(res.scannedFiles, 0);
  assert.equal(res.refusedScope, 1);
  assert.equal(res.findings.length, 1);
  assert.equal(res.findings[0].rule_id, 'SCOPE01');
});

test('detects SEC003, MAL011, and sets exit code 1 when above -fail-on', () => {
  const res = engine.runVirtualScan({
    scopeRoots: ['/workspace/northstar-audit'],
    files: engine.PRESETS['repo-leak'].files,
    minSeverity: 'LOW',
    failOn: 'HIGH',
  });

  const ids = res.findings.map((f) => f.rule_id);
  assert.ok(ids.includes('SEC003'));
  assert.ok(ids.includes('SEC007'));
  assert.ok(ids.includes('SEC014'));
  assert.ok(ids.includes('MAL011'));
  assert.ok(ids.includes('EXP003'));
  assert.ok(ids.includes('EXP005'));
  assert.ok(ids.includes('SCOPE01') === false, 'INFO SCOPE01 filtered at -min-severity LOW');
  assert.equal(res.exitCode, 1);

  const sec003 = res.findings.find((f) => f.rule_id === 'SEC003');
  assert.equal(sec003.evidence, 'ghp_***********************************2p');

  const downloads = engine.runVirtualScan({
    scopeRoots: ['/users/manoj/Downloads'],
    files: engine.PRESETS['downloads-triage'].files,
    minSeverity: 'LOW',
    failOn: 'HIGH',
  });
  const dlIds = downloads.findings.map((f) => f.rule_id);
  assert.ok(dlIds.includes('TRT001'));
  assert.ok(dlIds.includes('TRT004'));
  assert.ok(dlIds.includes('MAL003'));
  assert.ok(dlIds.includes('MAL013'));
  assert.ok(dlIds.includes('SCOPE02'));
});

test('clean preset returns exitCode 0 and zero high findings', () => {
  const res = engine.runVirtualScan({
    scopeRoots: ['/workspace/clean-app'],
    files: engine.PRESETS['clean-tree'].files,
    minSeverity: 'LOW',
    failOn: 'HIGH',
  });
  assert.equal(res.findings.length, 0);
  assert.equal(res.exitCode, 0);
  assert.equal(res.skippedSize, 1);
});

test('windows-docs preset enforces Windows backslash confinement and redacts documents', () => {
  assert.equal(engine.isPathInsideScope('c:\\users\\manoj\\documents\\Q3-Finance-Audit\\file.pdf', ['C:\\Users\\Manoj\\Documents\\Q3-Finance-Audit']), true);
  assert.equal(engine.isPathInsideScope('C:\\Windows\\System32\\config\\SAM', ['C:\\Users\\Manoj\\Documents\\Q3-Finance-Audit']), false);

  const res = engine.runVirtualScan({
    scopeRoots: engine.PRESETS['windows-docs'].scopeRoots,
    files: engine.PRESETS['windows-docs'].files,
    minSeverity: 'INFO',
    failOn: 'HIGH',
  });

  const ids = res.findings.map((f) => f.rule_id);
  assert.ok(ids.includes('SEC001'));
  assert.ok(ids.includes('SEC003'));
  assert.ok(ids.includes('SEC006'));
  assert.ok(ids.includes('MAL010'));
  assert.ok(ids.includes('MAL012'));
  assert.ok(ids.includes('TRT001'));
  assert.ok(ids.includes('TRT004'));
  assert.ok(ids.includes('EXP003'));
  assert.ok(ids.includes('EXP005'));
  assert.ok(ids.includes('SCOPE01'));
  assert.ok(ids.includes('SCOPE02'));
  assert.equal(res.refusedScope, 2);
  assert.equal(res.scannedFiles, 4);
  assert.equal(res.exitCode, 1);
});
