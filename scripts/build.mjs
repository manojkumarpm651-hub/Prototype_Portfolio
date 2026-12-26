import fs from 'node:fs';
import path from 'node:path';

const ROOT = process.cwd();
const DIST = path.join(ROOT, 'dist');

const COPY_FILES = [
  '.nojekyll',
  'index.html',
  'favicon.ico',
  'og-image.png',
  'Manoj-Kumar-PM-Resume.pdf',
];

const COPY_DIRS = ['work', 'writing', 'css', 'js', 'assets'];

const HTML_PAGES = [
  'index.html',
  'work/northstar.html',
  'work/snapledger.html',
  'work/starkscan.html',
  'writing/duolingo-india.html',
  'writing/swiggy-instamart.html',
];

for (const page of HTML_PAGES) {
  const full = path.join(ROOT, page);
  if (!fs.existsSync(full)) {
    throw new Error(`Missing required HTML page: ${page}`);
  }
  const html = fs.readFileSync(full, 'utf8');
  if (!html.includes("script-src 'self'")) {
    throw new Error(`Missing strict CSP in ${page}`);
  }
  const dir = path.dirname(page);
  for (const match of html.matchAll(/\b(?:href|src)="([^"]+)"/g)) {
    const ref = match[1];
    if (/^(https?:|mailto:|#)/.test(ref)) continue;
    const cleanRef = ref.split('#')[0].split('?')[0];
    if (!cleanRef) continue;
    const resolved = path.resolve(ROOT, dir === '.' ? '' : dir, cleanRef);
    if (!fs.existsSync(resolved)) {
      throw new Error(`${page} references missing local asset/route: ${ref}`);
    }
  }
}

fs.rmSync(DIST, { recursive: true, force: true });
fs.mkdirSync(DIST, { recursive: true });

for (const file of COPY_FILES) {
  const src = path.join(ROOT, file);
  if (!fs.existsSync(src)) {
    throw new Error(`Missing root deliverable: ${file}`);
  }
  fs.copyFileSync(src, path.join(DIST, file));
}

for (const dir of COPY_DIRS) {
  const srcDir = path.join(ROOT, dir);
  if (!fs.existsSync(srcDir)) {
    throw new Error(`Missing directory: ${dir}`);
  }
  fs.cpSync(srcDir, path.join(DIST, dir), { recursive: true });
}

console.log(`Built static portfolio bundle to ${DIST} (${HTML_PAGES.length} pages verified).`);
