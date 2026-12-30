const SCENARIO_05 = {
  id: 5,
  title: 'CVE-2024-Nunjucks: Template Path Traversal in Debug Mode',
  difficulty: 3,
  cve: {
    id: 'CVE-2024-Nunjucks',
    severity: 'CRITICAL',
    cvss: 9.1,
    description: '<p><code>nunjucks</code> 3.2.3 resolves include/import paths without confinement when the environment runs with <code>noCache</code> (debug) enabled. An attacker who controls the template name can read arbitrary files, and with template injection can escalate to remote code execution.</p>',
    affectedPackage: 'nunjucks',
    affectedVersions: 'nunjucks == 3.2.3',
    exploitationDetails: 'Exploitation requires the engine to run in debug mode and an attacker-controlled template path. Public PoC reads /etc/passwd.',
  },
  framework: 'express',
  files: {
    'package.json': {
      language: 'javascript',
      content: `{
  "name": "marketing-site",
  "version": "2.4.1",
  "private": true,
  "scripts": {
    "start": "NODE_ENV=production node server.js",
    "dev": "node server.js"
  },
  "dependencies": {
    "express": "^4.18.2",
    "helmet": "^7.1.0",
    "jsonwebtoken": "^9.0.2",
    "nunjucks": "3.2.3"
  }
}
`
    },
    'package-lock.json': {
      language: 'javascript',
      content: `{
  "name": "marketing-site",
  "version": "2.4.1",
  "lockfileVersion": 3,
  "packages": {
    "": {
      "name": "marketing-site",
      "dependencies": {
        "express": "^4.18.2",
        "nunjucks": "3.2.3"
      }
    },
    "node_modules/express": {
      "version": "4.18.2"
    },
    "node_modules/nunjucks": {
      "version": "3.2.3",
      "resolved": "https://registry.npmjs.org/nunjucks/-/nunjucks-3.2.3.tgz"
    }
  }
}
`
    },
    'config/server.js': {
      language: 'javascript',
      content: `// Loads the environment-specific settings.
// NODE_ENV falls back to 'development' when the variable is not set.
const env = process.env.NODE_ENV || 'development';

const envConfig = require(\`./\${env}.js\`);

module.exports = {
  env,
  views: 'views',
  ...envConfig,
};

// Deployment note:
//   npm start   -> NODE_ENV=production node server.js
//   npm run dev -> node server.js (NODE_ENV unset)
`
    },
    'config/production.js': {
      language: 'javascript',
      content: `module.exports = {
  templateDebug: false,
  port: 8080,
  trustProxy: true,
};
`
    },
    'config/development.js': {
      language: 'javascript',
      content: `module.exports = {
  // Re-read templates on every request and relax path checks
  templateDebug: true,
  port: 3000,
  trustProxy: false,
};
`
    },
    'routes/render.js': {
      language: 'javascript',
      content: `const express = require('express');

const router = express.Router();

// Renders marketing pages and email previews by template name
router.get('/render/:template', (req, res) => {
  const name = req.params.template;
  const context = {
    user: req.query.user || 'guest',
    campaign: req.query.campaign || 'default',
  };

  req.app.get('nunjucks').render(name, context, (err, html) => {
    if (err) {
      req.log && req.log.warn({ err }, 'template render failed');
      return res.status(404).send('Template not found');
    }
    res.send(html);
  });
});

module.exports = router;
`
    },
    'middleware/auth.js': {
      language: 'javascript',
      content: `const jwt = require('jsonwebtoken');

function requireAuth(req, res, next) {
  const header = req.headers.authorization || '';
  const token = header.startsWith('Bearer ') ? header.slice(7) : null;
  if (!token) {
    return res.status(401).json({ error: 'Unauthorized' });
  }

  try {
    req.user = jwt.verify(token, process.env.JWT_SECRET);
    return next();
  } catch (err) {
    return res.status(401).json({ error: 'Invalid token' });
  }
}

module.exports = { requireAuth };
`
    },
    'server.js': {
      language: 'javascript',
      content: `const express = require('express');
const helmet = require('helmet');
const nunjucks = require('nunjucks');

const config = require('./config/server');
const renderRoutes = require('./routes/render');
const { requireAuth } = require('./middleware/auth');

const app = express();
app.use(helmet());
app.set('trust proxy', config.trustProxy);

// In debug mode (noCache) nunjucks re-reads templates and
// resolves include/import paths without restriction
const env = nunjucks.configure(config.views, {
  express: app,
  autoescape: true,
  noCache: config.templateDebug,
});
app.set('nunjucks', env);

app.get('/health', (req, res) => res.json({ status: 'ok' }));
app.use('/admin', requireAuth);
app.use('/', renderRoutes);

app.listen(config.port, () => {
  console.log(\`Listening on \${config.port} (\${config.env})\`);
});
`
    },
  },
  fileTree: [
    { name: 'package.json', type: 'file', language: 'javascript' },
    { name: 'package-lock.json', type: 'file', language: 'javascript' },
    { name: 'server.js', type: 'file', language: 'javascript' },
    { name: 'config', type: 'dir', children: [
      { name: 'development.js', type: 'file', language: 'javascript' },
      { name: 'production.js', type: 'file', language: 'javascript' },
      { name: 'server.js', type: 'file', language: 'javascript' }
    ]},
    { name: 'middleware', type: 'dir', children: [
      { name: 'auth.js', type: 'file', language: 'javascript' }
    ]},
    { name: 'routes', type: 'dir', children: [
      { name: 'render.js', type: 'file', language: 'javascript' }
    ]}
  ],
  expertConditions: [
    { title: 'Vulnerable version installed', detail: 'package-lock.json shows nunjucks@3.2.3, which is vulnerable to path traversal in debug mode' },
    { title: 'Template engine in debug/dev mode', detail: 'CONDITIONALLY MET — config/development.js enables templateDebug:true; config/production.js disables it. Exploitable when NODE_ENV is not production (staging, dev, missing env var)' },
    { title: 'Attacker-controlled template path', detail: 'routes/render.js takes template name from URL parameter (:template) and passes directly to nunjucks.render()' },
    { title: 'Attacker can reach the endpoint', detail: 'GET /render/:template has no auth middleware — publicly accessible' },
  ],
  expertVerdict: 'Exploitable',
  expertConfidence: 'MEDIUM',
  expertAnalysis: {
    summary: '<p>The template engine has a path traversal vulnerability in debug mode. The app defaults to development mode if NODE_ENV is not set, and the render route takes a user-controlled template name without authentication.</p>',
    vulnDetails: '<p>nunjucks@3.2.3 allows include/import of arbitrary files when noCache (debug mode) is enabled. <code>config/server.js</code> defaults to \'development\' when NODE_ENV is unset, activating <code>templateDebug: true</code>. The render route passes URL params directly to nunjucks.</p>',
    exploitability: '<p>Exploitable when NODE_ENV != \'production\' — which includes staging, development, and any environment where the env var is not set. The route is unauthenticated. An attacker can read /etc/passwd or achieve RCE via template injection. Confidence is MEDIUM because the actual deployment environment is not visible in the code.</p>',
    optimalPath: '<p>Check package versions, then follow the config chain: <code>server.js</code> loads env-specific config, <code>development.js</code> enables debug. Find the render route with user-controlled template name and no auth. The gap is condition 2 — it depends on deployment.</p>',
    conditionTable: [
      { condition: 'Vulnerable version installed', met: true, evidence: 'nunjucks@3.2.3 in package.json and package-lock.json' },
      { condition: 'Template engine in debug/dev mode', met: true, evidence: 'Conditional: development.js sets templateDebug:true; used whenever NODE_ENV is not production' },
      { condition: 'Attacker-controlled template path', met: true, evidence: 'req.params.template passed straight to nunjucks render()' },
      { condition: 'Attacker can reach the endpoint', met: true, evidence: 'requireAuth only guards /admin; render routes are public' },
    ],
  },
  requiredFiles: ['package.json', 'config/server.js', 'config/development.js', 'routes/render.js'],
  optimalOrder: ['package.json', 'package-lock.json', 'config/server.js', 'config/production.js', 'config/development.js', 'routes/render.js'],
};
