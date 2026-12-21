import express from 'express';
import fs from 'fs';
import path from 'path';
import { fileURLToPath } from 'url';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

const app = express();
const PORT = Number(process.env.PORT) || 3000;
const HOST = '0.0.0.0';

const PUBLIC_ROOT_FILES = new Set([
  'index.html',
  'Manoj-Kumar-PM-Resume.pdf',
  'og-image.png',
  'favicon.ico',
]);

const PUBLIC_DIRS = ['work/', 'writing/', 'css/', 'js/', 'assets/'];

const ALLOWED_EXTS = new Set([
  '.html',
  '.css',
  '.js',
  '.pdf',
  '.png',
  '.jpg',
  '.jpeg',
  '.svg',
  '.webp',
  '.gif',
  '.ico',
]);

app.disable('x-powered-by');

app.use((req, res) => {
  if (req.method !== 'GET' && req.method !== 'HEAD') {
    return res.status(405).end();
  }

  let reqPath = req.path === '/' ? '/index.html' : req.path;
  if (reqPath.endsWith('/') && reqPath.length > 1) {
    reqPath = reqPath + 'index.html';
  }

  const normalized = path.posix.normalize(reqPath).replace(/^\/+/, '');
  if (!normalized || normalized.startsWith('..') || normalized.includes('\0')) {
    return res.status(404).type('text').send('Not Found');
  }

  const isPublicRoot = PUBLIC_ROOT_FILES.has(normalized);
  const isPublicDir = PUBLIC_DIRS.some((prefix) => normalized.startsWith(prefix));
  const ext = path.extname(normalized).toLowerCase();

  if ((!isPublicRoot && !isPublicDir) || !ALLOWED_EXTS.has(ext)) {
    return res.status(404).type('text').send('Not Found');
  }

  const fullPath = path.resolve(__dirname, normalized);
  if (!fullPath.startsWith(__dirname + path.sep)) {
    return res.status(404).type('text').send('Not Found');
  }

  fs.stat(fullPath, (err, stat) => {
    if (err || !stat.isFile()) {
      return res.status(404).type('text').send('Not Found');
    }
    return res.sendFile(fullPath);
  });
});

app.listen(PORT, HOST, () => {
  console.log(`Server listening on http://${HOST}:${PORT}`);
});
