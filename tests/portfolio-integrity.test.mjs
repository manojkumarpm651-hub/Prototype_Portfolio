import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';

const HTML_PAGES = [
  'index.html',
  'work/northstar.html',
  'work/snapledger.html',
  'work/starkscan.html',
  'writing/duolingo-india.html',
  'writing/swiggy-instamart.html',
];

test('all HTML pages enforce strict CSP and valid local assets/links', () => {
  for (const page of HTML_PAGES) {
    const html = fs.readFileSync(page, 'utf8');
    assert.match(html, /script-src 'self'/, `${page} missing strict CSP`);

    const dir = path.dirname(page);
    for (const match of html.matchAll(/\b(?:href|src)="([^"]+)"/g)) {
      const ref = match[1];
      if (/^(https?:|mailto:|#)/.test(ref)) continue;
      const cleanRef = ref.split('#')[0].split('?')[0];
      if (!cleanRef) continue;
      const resolved = path.resolve(dir === '.' ? '.' : dir, cleanRef);
      assert.equal(
        fs.existsSync(resolved),
        true,
        `${page} references missing local asset/route: ${ref}`
      );
    }
  }
});

test('obsolete Win11 Lab simulator references are removed everywhere', () => {
  const files = [...HTML_PAGES, 'README.md', 'js/dossier.js', 'css/dossier.css'];
  for (const file of files) {
    const content = fs.readFileSync(file, 'utf8');
    assert.doesNotMatch(content, /Win11 Lab|starkscan-workbench|starkscan-engine\.js|win11-gui\.png/i, `${file} still references Win11 Lab`);
  }
});

test('StarkScan live deployment URL and captured screenshots are wired properly', () => {
  const home = fs.readFileSync('index.html', 'utf8');
  const starkscan = fs.readFileSync('work/starkscan.html', 'utf8');

  assert.match(home, /https:\/\/starkscan\.ai\.studio\//);
  assert.match(home, /assets\/starkscan\/results-findings\.png/);
  assert.match(starkscan, /https:\/\/starkscan\.ai\.studio\//);
  for (const img of [
    'scanner-loaded.png',
    'results-findings.png',
    'finding-detail.png',
    'results-sbom.png',
    'app-firewall.png',
    'definitions.png',
  ]) {
    assert.match(starkscan, new RegExp(`assets/starkscan/${img}`), `Missing screenshot ${img} in work/starkscan.html`);
  }
});
