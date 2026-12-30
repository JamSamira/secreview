const EXERCISE_06 = {
  id: 6,
  framework: 'express',
  title: 'PR Review: User Export Endpoint',
  difficulty: 3,
  briefing: '<p>You are reviewing a pull request that adds a new user data export endpoint to an Express API. The diff is available as <code>diff.patch</code> alongside the surrounding code.</p><p>Decide whether this PR is safe to merge.</p>',
  hasVuln: true,
  files: {
    'diff.patch': {
      language: 'diff',
      content: `diff --git a/routes/api.js b/routes/api.js
index abc1234..def5678 100644
--- a/routes/api.js
+++ b/routes/api.js
@@ -15,6 +15,9 @@ router.get('/users', authenticate, userController.list);
 router.put('/users/:id', authenticate, userController.update);
 router.delete('/users/:id', authenticate, adminMiddleware, userController.delete);

+// User data export endpoint
+router.get('/users/:id/export', userController.exportData);
+
 module.exports = router;
`,
    },
    'routes/api.js': {
      language: 'javascript',
      content: `const express = require('express');
const { authenticate } = require('../middleware/jwt');
const userController = require('../controllers/userController');

const router = express.Router();

// Admin-only guard used on destructive routes
const adminMiddleware = (req, res, next) => {
  if (!req.user || req.user.role !== 'admin') {
    return res.status(403).json({ error: 'Forbidden' });
  }
  next();
};

// Users
router.get('/users', authenticate, userController.list);
router.get('/users/:id', authenticate, userController.get);
router.post('/users', authenticate, userController.create);
router.put('/users/:id', authenticate, userController.update);
router.delete('/users/:id', authenticate, adminMiddleware, userController.delete);

// User data export endpoint
router.get('/users/:id/export', userController.exportData);

// Profile
router.get('/me', authenticate, userController.me);

router.get('/health', (req, res) => res.json({ status: 'ok' }));

module.exports = router;
`,
    },
    'routes/admin.js': {
      language: 'javascript',
      content: `const express = require('express');
const { authenticate } = require('../middleware/jwt');
const adminController = require('../controllers/adminController');

const router = express.Router();

// Every admin route requires a valid session
router.use(authenticate);
router.use((req, res, next) => {
  if (req.user.role !== 'admin') {
    return res.status(403).json({ error: 'Admin access required' });
  }
  next();
});

router.get('/stats', adminController.stats);
router.post('/users/:id/suspend', adminController.suspendUser);
router.get('/audit', adminController.auditLog);

module.exports = router;
`,
    },
    'middleware/jwt.js': {
      language: 'javascript',
      content: `const jwt = require('jsonwebtoken');

const JWT_SECRET = process.env.JWT_SECRET;

function authenticate(req, res, next) {
  const header = req.headers.authorization || '';
  const [scheme, token] = header.split(' ');

  if (scheme !== 'Bearer' || !token) {
    return res.status(401).json({ error: 'Missing bearer token' });
  }

  try {
    const payload = jwt.verify(token, JWT_SECRET, { algorithms: ['HS256'] });
    req.user = { id: payload.sub, role: payload.role };
    return next();
  } catch (err) {
    if (err.name === 'TokenExpiredError') {
      return res.status(401).json({ error: 'Token expired' });
    }
    return res.status(401).json({ error: 'Invalid token' });
  }
}

module.exports = { authenticate };
`,
    },
    'middleware/rateLimiter.js': {
      language: 'javascript',
      content: `const rateLimit = require('express-rate-limit');

// Applied globally in app.js before any router is mounted
const limiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  max: 300,
  standardHeaders: true,
  legacyHeaders: false,
  message: { error: 'Too many requests, please try again later' },
});

module.exports = limiter;
`,
    },
    'controllers/userController.js': {
      language: 'javascript',
      content: `const User = require('../models/user');
const logger = require('../lib/logger');

exports.list = async (req, res) => {
  const users = await User.findAll({ attributes: ['id', 'name', 'email'] });
  res.json(users);
};

exports.get = async (req, res) => {
  const user = await User.findByPk(req.params.id);
  if (!user) return res.status(404).json({ error: 'Not found' });
  res.json(user);
};

exports.exportData = async (req, res) => {
  const user = await User.findByPk(req.params.id);
  if (!user) return res.status(404).json({ error: 'Not found' });

  logger.info(\`Export requested for user \${user.id} by \${req.user?.id}\`);

  const rows = [
    ['id', 'name', 'email', 'phone', 'address', 'created_at'],
    [user.id, user.name, user.email, user.phone, user.address, user.createdAt],
  ];
  const csv = rows.map((r) => r.map((v) => \`"\${v ?? ''}"\`).join(',')).join('\\n');

  res.setHeader('Content-Type', 'text/csv');
  res.setHeader('Content-Disposition', \`attachment; filename="user-\${user.id}.csv"\`);
  res.send(csv);
};

exports.me = async (req, res) => {
  const user = await User.findByPk(req.user.id);
  res.json(user);
};
`,
    },
    'controllers/adminController.js': {
      language: 'javascript',
      content: `const User = require('../models/user');
const AuditLog = require('../models/auditLog');

exports.stats = async (req, res) => {
  const total = await User.count();
  const suspended = await User.count({ where: { suspended: true } });
  res.json({ total, suspended });
};

exports.suspendUser = async (req, res) => {
  await User.update({ suspended: true }, { where: { id: req.params.id } });
  await AuditLog.create({ actor: req.user.id, action: 'suspend', target: req.params.id });
  res.status(204).end();
};

exports.auditLog = async (req, res) => {
  const entries = await AuditLog.findAll({ order: [['createdAt', 'DESC']], limit: 100 });
  res.json(entries);
};
`,
    },
    'models/user.js': {
      language: 'javascript',
      content: `const { DataTypes } = require('sequelize');
const sequelize = require('../lib/db');

const User = sequelize.define('User', {
  name: { type: DataTypes.STRING, allowNull: false },
  email: { type: DataTypes.STRING, allowNull: false, unique: true },
  phone: DataTypes.STRING,
  address: DataTypes.TEXT,
  role: { type: DataTypes.STRING, defaultValue: 'member' },
  suspended: { type: DataTypes.BOOLEAN, defaultValue: false },
});

module.exports = User;
`,
    },
    'package.json': {
      language: 'json',
      content: `{
  "name": "customer-api",
  "version": "2.3.0",
  "main": "app.js",
  "scripts": {
    "start": "node app.js",
    "test": "jest"
  },
  "dependencies": {
    "express": "^4.19.2",
    "express-rate-limit": "^7.2.0",
    "jsonwebtoken": "^9.0.2",
    "sequelize": "^6.37.3"
  }
}
`,
    },
  },
  fileTree: [
    { name: 'diff.patch', type: 'file', language: 'diff' },
    { name: 'package.json', type: 'file', language: 'json' },
    { name: 'routes', type: 'dir', children: [
      { name: 'api.js', type: 'file', language: 'javascript' },
      { name: 'admin.js', type: 'file', language: 'javascript' },
    ] },
    { name: 'middleware', type: 'dir', children: [
      { name: 'jwt.js', type: 'file', language: 'javascript' },
      { name: 'rateLimiter.js', type: 'file', language: 'javascript' },
    ] },
    { name: 'controllers', type: 'dir', children: [
      { name: 'userController.js', type: 'file', language: 'javascript' },
      { name: 'adminController.js', type: 'file', language: 'javascript' },
    ] },
    { name: 'models', type: 'dir', children: [
      { name: 'user.js', type: 'file', language: 'javascript' },
    ] },
  ],
  requiredFiles: ['diff.patch', 'routes/api.js', 'middleware/jwt.js'],
  optimalOrder: ['diff.patch', 'routes/api.js', 'middleware/jwt.js', 'controllers/userController.js'],
  expertVerdict: 'Vulnerable',
  expertAnalysis: {
    summary: 'The new `/users/:id/export` route is missing the `authenticate` middleware that all other routes have. This allows unauthenticated access to user data export.',
    vulnDetails: 'Every other route in `api.js` uses `authenticate`. The new route omits it. The controller\'s `req.user?.id` optional chaining prevents a crash on the undefined user, masking the fact that auth isn\'t applied. The global rate limiter only slows requests and does not authenticate them.',
    exploitability: 'Any unauthenticated user can call `GET /users/:id/export` to download any user\'s data as CSV, including PII. Sequential IDs make enumeration trivial.',
    optimalPath: 'Start with the diff to see what changed. The missing `authenticate` middleware is visible in the diff itself. Cross-reference with other routes in api.js to confirm the pattern. Check jwt.js to understand what `authenticate` does.',
  },
};