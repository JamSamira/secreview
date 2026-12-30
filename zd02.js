const SCENARIO_02 = {
  id: 2,
  title: 'CVE-2024-38891: Prototype Pollution in deep-extend',
  difficulty: 2,
  cve: {
    id: 'CVE-2024-38891',
    severity: 'HIGH',
    cvss: 7.5,
    description: '<p>The <code>deep-extend</code> package before 0.6.0 does not block the <code>__proto__</code> key when recursively merging objects. Merging attacker-controlled JSON can add properties to <code>Object.prototype</code>, leading to denial of service or logic bypass in code that later reads those properties.</p>',
    affectedPackage: 'deep-extend',
    affectedVersions: '< 0.6.0',
    exploitationDetails: 'Public PoC available. No known exploitation in the wild.',
  },
  framework: 'express',
  files: {
    'package.json': {
      language: 'json',
      content: `{
  "name": "orders-api",
  "version": "2.4.0",
  "private": true,
  "main": "server.js",
  "scripts": {
    "start": "node server.js",
    "build": "node scripts/build.js",
    "test": "jest"
  },
  "dependencies": {
    "express": "^4.18.2",
    "pg": "^8.11.3",
    "helmet": "^7.1.0",
    "jsonwebtoken": "^9.0.2"
  },
  "devDependencies": {
    "deep-extend": "^0.5.1",
    "jest": "^29.7.0",
    "esbuild": "^0.19.8"
  }
}
`
    },
    'package-lock.json': {
      language: 'json',
      content: `{
  "name": "orders-api",
  "version": "2.4.0",
  "lockfileVersion": 3,
  "packages": {
    "": {
      "name": "orders-api",
      "dependencies": {
        "express": "^4.18.2",
        "pg": "^8.11.3"
      },
      "devDependencies": {
        "deep-extend": "^0.5.1",
        "jest": "^29.7.0"
      }
    },
    "node_modules/deep-extend": {
      "version": "0.5.1",
      "resolved": "https://registry.npmjs.org/deep-extend/-/deep-extend-0.5.1.tgz",
      "dev": true,
      "engines": { "node": ">=4.0.0" }
    },
    "node_modules/express": {
      "version": "4.18.2",
      "resolved": "https://registry.npmjs.org/express/-/express-4.18.2.tgz"
    },
    "node_modules/pg": {
      "version": "8.11.3",
      "resolved": "https://registry.npmjs.org/pg/-/pg-8.11.3.tgz"
    }
  }
}
`
    },
    'scripts/build.js': {
      language: 'javascript',
      content: `// Build-time only: bundles the server with environment specific config.
const fs = require('fs');
const path = require('path');
const extend = require('deep-extend');
const esbuild = require('esbuild');

const base = JSON.parse(fs.readFileSync(path.join(__dirname, '../build/base.json'), 'utf8'));
const envName = process.env.BUILD_ENV || 'production';
const overridePath = path.join(__dirname, '../build/' + envName + '.json');
const overrides = fs.existsSync(overridePath)
  ? JSON.parse(fs.readFileSync(overridePath, 'utf8'))
  : {};

// Merge shared and per-environment build options
const options = extend({}, base, overrides);

esbuild
  .build({
    entryPoints: ['server.js'],
    outfile: 'dist/server.js',
    bundle: true,
    platform: 'node',
    ...options,
  })
  .then(() => console.log('Build complete for', envName))
  .catch(() => process.exit(1));
`
    },
    'routes/api.js': {
      language: 'javascript',
      content: `const express = require('express');
const db = require('../db');
const { requireAuth } = require('../middleware/auth');

const router = express.Router();

router.use(requireAuth);

router.get('/orders', async (req, res) => {
  const { rows } = await db.query(
    'SELECT id, status, total FROM orders WHERE user_id = $1 ORDER BY id DESC LIMIT 50',
    [req.user.id]
  );
  res.json(rows);
});

router.post('/orders', async (req, res) => {
  const { sku, quantity } = req.body;
  if (!sku || !Number.isInteger(quantity) || quantity < 1) {
    return res.status(400).json({ error: 'Invalid order' });
  }
  const { rows } = await db.query(
    'INSERT INTO orders (user_id, sku, quantity) VALUES ($1, $2, $3) RETURNING id',
    [req.user.id, sku, quantity]
  );
  res.status(201).json({ id: rows[0].id });
});

module.exports = router;
`
    },
    'middleware/bodyParser.js': {
      language: 'javascript',
      content: `// Minimal JSON body parser with a size cap.
const MAX_BYTES = 100 * 1024;

module.exports = function bodyParser(req, res, next) {
  if (!req.is('application/json')) return next();

  let size = 0;
  const chunks = [];
  req.on('data', (chunk) => {
    size += chunk.length;
    if (size > MAX_BYTES) {
      req.destroy();
      return;
    }
    chunks.push(chunk);
  });
  req.on('end', () => {
    try {
      req.body = JSON.parse(Buffer.concat(chunks).toString('utf8'));
      next();
    } catch (err) {
      res.status(400).json({ error: 'Malformed JSON' });
    }
  });
};
`
    },
    'config/defaults.js': {
      language: 'javascript',
      content: `const defaults = {
  port: 3000,
  logLevel: 'info',
  db: {
    poolSize: 10,
    idleTimeoutMs: 30000,
  },
};

// Environment values replace defaults at the top level only
function load(env = process.env) {
  return Object.assign({}, defaults, {
    port: Number(env.PORT) || defaults.port,
    logLevel: env.LOG_LEVEL || defaults.logLevel,
  });
}

module.exports = { load };
`
    },
  },
  fileTree: [
    { name: 'package.json', type: 'file', language: 'json' },
    { name: 'package-lock.json', type: 'file', language: 'json' },
    { name: 'config', type: 'dir', children: [
      { name: 'defaults.js', type: 'file', language: 'javascript' }
    ]},
    { name: 'middleware', type: 'dir', children: [
      { name: 'bodyParser.js', type: 'file', language: 'javascript' }
    ]},
    { name: 'routes', type: 'dir', children: [
      { name: 'api.js', type: 'file', language: 'javascript' }
    ]},
    { name: 'scripts', type: 'dir', children: [
      { name: 'build.js', type: 'file', language: 'javascript' }
    ]}
  ],
  expertConditions: [
    { title: 'Vulnerable version installed', detail: 'package-lock.json shows deep-extend@0.5.1' },
    { title: 'Package loaded in production runtime', detail: 'NOT MET: deep-extend is in devDependencies only, used in scripts/build.js (build-time tool)' },
    { title: 'Attacker-controlled input reaches merge/set function', detail: 'NOT MET: deep-extend is never imported in any production file' },
  ],
  expertVerdict: 'Not Exploitable',
  expertConfidence: 'HIGH',
  expertAnalysis: {
    summary: '<p>Not exploitable. The vulnerable <code>deep-extend</code> version is present in the lockfile, but only as a dev dependency used by the build script, and no runtime code path passes request data into it.</p>',
    vulnDetails: '<p>deep-extend before 0.6.0 recursively merges keys without filtering <code>__proto__</code>, so a merge of attacker-controlled JSON can pollute <code>Object.prototype</code>. The risk exists only where untrusted input is merged at runtime.</p>',
    exploitability: '<p>No attack path exists. <code>deep-extend</code> is marked <code>"dev": true</code> in the lockfile, so production installs (<code>npm ci --omit=dev</code>) do not ship it. In <code>scripts/build.js</code> it merges two JSON files from the repository, not user input. The API routes, body parser and config loader never import it.</p>',
    optimalPath: '<p>Read <code>package.json</code> first: the package sits in <code>devDependencies</code>. Confirm the version in <code>package-lock.json</code>, then find the one consumer, <code>scripts/build.js</code>, and see that its inputs are repo files. A glance at <code>routes/api.js</code> confirms request handling does not touch it. The body parser and <code>Object.assign</code> config are distractors.</p>',
    conditionTable: [
      { condition: 'Vulnerable version installed', met: true, evidence: 'deep-extend@0.5.1 in package-lock.json' },
      { condition: 'Package loaded in production runtime', met: false, evidence: 'devDependencies only, used by scripts/build.js' },
      { condition: 'Attacker-controlled input reaches merge/set function', met: false, evidence: 'Never imported in production code; build inputs are repo files' },
    ],
  },
  requiredFiles: ['package.json', 'package-lock.json', 'scripts/build.js'],
  optimalOrder: ['package.json', 'package-lock.json', 'scripts/build.js', 'routes/api.js'],
};
