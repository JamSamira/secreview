const EXERCISE_02 = {
  id: 2,
  framework: 'express',
  title: 'Document Upload Service',
  difficulty: 1,
  briefing: '<p>You are reviewing a document management API. Authenticated users can upload files that are stored on the server. A scanner flagged the upload handler for possible path traversal. Investigate whether a user could write files outside the intended upload directory.</p>',
  hasVuln: true,
  files: {
    'routes/upload.js': {
      language: 'javascript',
      content: `const express = require('express');
const { requireAuth } = require('../middleware/auth');
const { sanitize } = require('../utils/sanitize');
const fileService = require('../services/fileService');

const router = express.Router();

// POST /upload
// Body: { filename: string, content: string }
router.post('/upload', requireAuth, async (req, res) => {
  const { filename, content } = req.body;

  if (typeof filename !== 'string' || typeof content !== 'string') {
    return res.status(400).json({ error: 'filename and content are required' });
  }

  if (content.length > 5 * 1024 * 1024) {
    return res.status(413).json({ error: 'File too large' });
  }

  try {
    const sanitizedName = sanitize(filename);
    const saved = await fileService.saveFile(sanitizedName, content);
    res.status(201).json({ ok: true, path: saved.relativePath });
  } catch (err) {
    console.error('upload failed', err.message);
    res.status(500).json({ error: 'Upload failed' });
  }
});

module.exports = router;
`
    },
    'middleware/auth.js': {
      language: 'javascript',
      content: `const jwt = require('jsonwebtoken');

const JWT_SECRET = process.env.JWT_SECRET;

// Verifies the bearer token and attaches the decoded user to the request.
function requireAuth(req, res, next) {
  const header = req.headers.authorization || '';
  const [scheme, token] = header.split(' ');

  if (scheme !== 'Bearer' || !token) {
    return res.status(401).json({ error: 'Missing credentials' });
  }

  try {
    const payload = jwt.verify(token, JWT_SECRET, { algorithms: ['HS256'] });
    req.user = { id: payload.sub, email: payload.email };
    return next();
  } catch (err) {
    return res.status(401).json({ error: 'Invalid or expired token' });
  }
}

module.exports = { requireAuth };
`
    },
    'services/fileService.js': {
      language: 'javascript',
      content: `const fs = require('fs');
const { UPLOAD_DIR } = require('../config/storage');

// Persists an uploaded document to disk and returns its location.
async function saveFile(filename, content) {
  const target = UPLOAD_DIR + '/' + filename;

  // Make sure the destination folder exists before writing
  fs.mkdirSync(UPLOAD_DIR, { recursive: true });

  fs.writeFileSync(target, content, 'utf8');

  return {
    relativePath: filename,
    size: Buffer.byteLength(content, 'utf8'),
    savedAt: new Date().toISOString(),
  };
}

function readFile(filename) {
  return fs.readFileSync(UPLOAD_DIR + '/' + filename, 'utf8');
}

module.exports = { saveFile, readFile };
`
    },
    'utils/sanitize.js': {
      language: 'javascript',
      content: `// Cleans user-supplied filenames before they touch the filesystem.
// Strips directory traversal sequences and surrounding whitespace.
function sanitize(name) {
  const trimmed = name.trim();
  return trimmed.replace('../', '');
}

// Lowercases the extension so downstream MIME checks are consistent
function normalizeExtension(name) {
  const idx = name.lastIndexOf('.');
  if (idx === -1) return name;
  return name.slice(0, idx) + name.slice(idx).toLowerCase();
}

module.exports = { sanitize, normalizeExtension };
`
    },
    'config/storage.js': {
      language: 'javascript',
      content: `// Storage configuration for uploaded documents.
// The directory is mounted from a persistent volume in production.
const UPLOAD_DIR = '/var/data/uploads';

const MAX_UPLOAD_BYTES = 5 * 1024 * 1024;

module.exports = { UPLOAD_DIR, MAX_UPLOAD_BYTES };
`
    },
    'package.json': {
      language: 'json',
      content: `{
  "name": "document-service",
  "version": "1.4.2",
  "private": true,
  "main": "server.js",
  "scripts": {
    "start": "node server.js",
    "test": "jest"
  },
  "dependencies": {
    "express": "^4.18.2",
    "jsonwebtoken": "^9.0.2",
    "helmet": "^7.1.0",
    "morgan": "^1.10.0"
  },
  "devDependencies": {
    "jest": "^29.7.0",
    "supertest": "^6.3.3"
  }
}
`
    },
  },
  fileTree: [
    { name: 'config', type: 'dir', children: [
      { name: 'storage.js', type: 'file', language: 'javascript' }
    ]},
    { name: 'middleware', type: 'dir', children: [
      { name: 'auth.js', type: 'file', language: 'javascript' }
    ]},
    { name: 'routes', type: 'dir', children: [
      { name: 'upload.js', type: 'file', language: 'javascript' }
    ]},
    { name: 'services', type: 'dir', children: [
      { name: 'fileService.js', type: 'file', language: 'javascript' }
    ]},
    { name: 'utils', type: 'dir', children: [
      { name: 'sanitize.js', type: 'file', language: 'javascript' }
    ]},
    { name: 'package.json', type: 'file', language: 'json' }
  ],
  requiredFiles: [
    'routes/upload.js',
    'utils/sanitize.js',
    'services/fileService.js'
  ],
  optimalOrder: [
    'routes/upload.js',
    'utils/sanitize.js',
    'services/fileService.js',
    'config/storage.js'
  ],
  expertVerdict: 'Vulnerable',
  expertAnalysis: {
    summary: 'The filename sanitizer strips ../ with a single replace() call. Input like ....// becomes ../ after sanitization, allowing path traversal to write files outside the upload directory.',
    vulnDetails: '<p><code>String.prototype.replace</code> with a string pattern removes only the first occurrence and does not re-scan the result, so <code>....//</code> collapses to <code>../</code>. Backslash variants and encoded sequences are not handled either. <code>fileService.saveFile</code> then concatenates <code>UPLOAD_DIR + \'/\' + filename</code> and writes it with <code>fs.writeFileSync</code>, with no <code>path.resolve</code> and prefix check to confirm the final path stays inside the upload directory.</p>',
    exploitability: '<p>An authenticated user can write arbitrary files by crafting filenames like <code>....//....//etc/cron.d/backdoor</code>. Since <code>fs.writeFileSync</code> is used, existing files can be overwritten. Impact depends on the process permissions, but application files or scheduled job definitions are typical targets for code execution.</p>',
    optimalPath: '<p>Start with the upload route to see the data flow. The sanitize utility is the crux: recognise the single-pass replace weakness. Confirm that <code>fileService</code> does no additional validation, then glance at the storage config to see where the traversal lands.</p>',
  },
};