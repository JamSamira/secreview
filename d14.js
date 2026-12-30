const CHALLENGES_D14 = [
  // ============================================================
  // Day 14: Final Assessment (mixed categories, all difficulties)
  // ============================================================

  {
    id: "d14_01",
    day: 14,
    order: 1,
    title: "Search Autocomplete",
    language: "javascript",
    difficulty: 3,
    category: "xss",
    code: `const express = require('express');
const router = express.Router();
const db = require('../db');

router.get('/api/search/suggest', async (req, res) => {
  const { q } = req.query;
  if (!q || q.length < 2) {
    return res.json({ suggestions: [] });
  }

  const result = await db.query(
    'SELECT name FROM products WHERE name ILIKE $1 LIMIT 10',
    [\`%\${q}%\`]
  );

  const html = result.rows.map(r =>
    \`<div class="suggestion" onclick="select('\${r.name}')">\${r.name}</div>\`
  ).join('');

  res.send(html);
});

module.exports = router;`,
    vulnerableLine: 17,
    options: [
      { text: "Stored Cross-Site Scripting (XSS)", correct: true },
      { text: "SQL Injection", correct: false },
      { text: "Command Injection", correct: false },
      { text: "No vulnerability present", correct: false }
    ],
    explanation: "Product names from the database are interpolated directly into an HTML string without escaping. If a product name contains '<script>alert(1)</script>', it will be executed in the user's browser. The SQL query is properly parameterized (preventing SQLi), but the output is not encoded for HTML context. This is stored XSS because the malicious data comes from the database.",
    inputTrace: "db query → r.name → template literal HTML string → res.send(html) — database values rendered as raw HTML without encoding; if any product name contains HTML/JS, it executes in the browser",
    trap: "The SQL query is perfectly safe — parameterized with $1. This draws the reviewer's attention to the input path. But the vulnerability is in the OUTPUT: database values are trusted and rendered as raw HTML. Even if the product names were inserted by an admin, one compromised product record means XSS for every user.",
    fix: `function escapeHtml(str) {
  return str
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

router.get('/api/search/suggest', async (req, res) => {
  // ... query logic same ...

  const html = result.rows.map(r => {
    const safe = escapeHtml(r.name);
    return \`<div class="suggestion" onclick="select('\${safe}')">\${safe}</div>\`;
  }).join('');

  // Better: return JSON and let the frontend render safely
  // res.json({ suggestions: result.rows.map(r => r.name) });

  res.send(html);
});`,
    filename: "search_suggest",
    impact: `<div class="impact-highlight"><strong>Exploitability:</strong> High. Reflected XSS requires a crafted link; stored XSS fires for every visitor. <strong>Business impact:</strong> Session hijacking (steal cookies), account takeover, phishing within the trusted domain, keylogging, cryptocurrency wallet theft. Stored XSS in admin panels gives full application control.</div>`,
    prevention: `<div class="prevention-item"><strong>Test:</strong> Inject <code>&lt;script&gt;alert(1)&lt;/script&gt;</code>, <code>&lt;img onerror=alert(1)&gt;</code>, and event handlers in every user-rendered field. Assert HTML encoding in output.</div><div class="prevention-item"><strong>Prevention at scale:</strong> Content-Security-Policy headers. Auto-escaping templates (enabled by default in React, Django, Rails). Semgrep rules for dangerouslySetInnerHTML, raw(), mark_safe().</div>`,
  },

  {
    id: "d14_02",
    day: 14,
    order: 2,
    title: "API Key Rotation",
    language: "python",
    difficulty: 4,
    category: "weak-crypto",
    code: `import hashlib
import time
from flask import Flask, request, jsonify
from models import db, ApiKey

app = Flask(__name__)

@app.route("/api/keys/rotate", methods=["POST"])
def rotate_api_key():
    """Generate a new API key for the authenticated user."""
    user_id = request.user.id

    # Generate a new key based on user ID and timestamp
    seed = f"{user_id}:{int(time.time())}"
    new_key = hashlib.sha256(seed.encode()).hexdigest()[:32]

    # Store the hash of the key
    key_hash = hashlib.sha256(new_key.encode()).hexdigest()

    old_key = ApiKey.query.filter_by(user_id=user_id, active=True).first()
    if old_key:
        old_key.active = False

    api_key = ApiKey(user_id=user_id, key_hash=key_hash, active=True)
    db.session.add(api_key)
    db.session.commit()

    return jsonify({"api_key": new_key})`,
    vulnerableLine: 15,
    options: [
      { text: "Predictable Key Generation", correct: true },
      { text: "Information Disclosure", correct: false },
      { text: "Broken Authentication", correct: false },
      { text: "No vulnerability present", correct: false }
    ],
    explanation: "The API key is generated from SHA256(user_id + timestamp). Both values are known or guessable: user_id is typically sequential, and the timestamp can be approximated to within a few seconds. An attacker who knows a user's ID can brute-force the key by trying SHA256('{userId}:{t}') for timestamps around the key creation time. Use os.urandom() or secrets.token_hex() instead.",
    inputTrace: "user_id + time.time() → SHA256 → first 32 hex chars → API key — the key's entropy comes only from the timestamp (user_id is known), making it predictable within a narrow window",
    trap: "SHA256 looks cryptographically strong, and hashing the key before storage is correct practice. The code properly deactivates the old key and returns the new one. But the INPUT to the hash is predictable. SHA256 of a predictable input produces a predictable output — the hash function doesn't add randomness, it only mixes what you give it.",
    fix: `import secrets

@app.route("/api/keys/rotate", methods=["POST"])
def rotate_api_key():
    user_id = request.user.id

    # Use cryptographically secure random bytes
    new_key = secrets.token_hex(32)

    key_hash = hashlib.sha256(new_key.encode()).hexdigest()

    # ... rest of logic same`,
    filename: "api_key_rotation",
    impact: `<div class="impact-highlight"><strong>Exploitability:</strong> Medium. Requires intercepted ciphertext or hashes, but weak algorithms (MD5, SHA1, DES) have known attacks and rainbow tables. <strong>Business impact:</strong> Password database compromise, forged signatures, decrypted sensitive data. Compliance failures (PCI-DSS requires strong crypto).</div>`,
    prevention: `<div class="prevention-item"><strong>Test:</strong> Assert hashing uses bcrypt/argon2/scrypt (not MD5/SHA1/SHA256 for passwords). Assert encryption uses AES-256-GCM or ChaCha20. Check key lengths.</div><div class="prevention-item"><strong>Prevention at scale:</strong> Centralized crypto library that only exposes safe primitives. Ban weak algorithms via linter rules. Rotate keys on a schedule.</div>`,
  },

  {
    id: "d14_03",
    day: 14,
    order: 3,
    title: "Password Change Handler",
    language: "ruby",
    difficulty: 4,
    category: "broken-auth",
    code: `class PasswordsController < ApplicationController
  before_action :authenticate_user!

  def update
    unless current_user.authenticate(params[:current_password])
      return render json: { error: "Current password incorrect" }, status: :unauthorized
    end

    new_password = params[:new_password]

    if new_password.length < 8
      return render json: { error: "Password must be at least 8 characters" }, status: :unprocessable_entity
    end

    current_user.update!(password: new_password)

    # Regenerate session to prevent session fixation
    reset_session
    sign_in(current_user)

    render json: { status: "password_updated" }
  end
end`,
    vulnerableLine: 17,
    options: [
      { text: "Missing session invalidation on other devices", correct: true },
      { text: "Broken Authentication", correct: false },
      { text: "Weak Password Policy", correct: false },
      { text: "No vulnerability present", correct: false }
    ],
    explanation: "The code resets the CURRENT session and re-authenticates, but it doesn't invalidate sessions on OTHER devices. If an attacker has compromised a session token (stolen cookie, XSS, etc.), changing the password doesn't kick them out. All existing sessions remain valid. The user thinks they're secure after changing their password, but the attacker retains access.",
    inputTrace: "password change → reset_session (current only) → sign_in → other devices' sessions remain valid — only the current session is regenerated, not all sessions",
    trap: "The developer correctly verifies the current password, checks password length, regenerates the session (preventing session fixation), and re-authenticates. This looks like a thorough password change implementation. But reset_session only affects the current session — other sessions (other browsers, stolen tokens) are untouched.",
    fix: `def update
    unless current_user.authenticate(params[:current_password])
      return render json: { error: "Current password incorrect" }, status: :unauthorized
    end

    new_password = params[:new_password]
    if new_password.length < 8
      return render json: { error: "Password must be at least 8 characters" }, status: :unprocessable_entity
    end

    current_user.update!(password: new_password)

    # Invalidate ALL sessions for this user
    current_user.session_tokens.destroy_all  # or increment a session_version column
    reset_session
    sign_in(current_user)

    render json: { status: "password_updated" }
  end`,
    filename: "passwords_controller",
    impact: `<div class="impact-highlight"><strong>Exploitability:</strong> Varies. Weak password storage is exploited post-breach; broken token validation is exploitable directly. <strong>Business impact:</strong> Mass account takeover if password hashes are weak. Credential stuffing amplified. Regulatory breach notification requirements triggered.</div>`,
    prevention: `<div class="prevention-item"><strong>Test:</strong> Verify password hashing uses bcrypt/argon2 (not MD5/SHA). Test that expired/invalid tokens are rejected. Test brute-force lockout.</div><div class="prevention-item"><strong>Prevention at scale:</strong> Centralize authentication in a shared library. Require MFA for sensitive operations. Automated credential scanning in CI (detect plaintext passwords).</div>`,
  },

  {
    id: "d14_04",
    day: 14,
    order: 4,
    title: "GraphQL Resolver",
    language: "javascript",
    difficulty: 5,
    category: "missing-authz",
    code: `const { GraphQLObjectType, GraphQLString, GraphQLList, GraphQLSchema } = require('graphql');
const db = require('../db');

const UserType = new GraphQLObjectType({
  name: 'User',
  fields: () => ({
    id: { type: GraphQLString },
    name: { type: GraphQLString },
    email: { type: GraphQLString },
    ssn: { type: GraphQLString },
    salary: { type: GraphQLString },
    documents: {
      type: new GraphQLList(DocumentType),
      resolve: (user) => db.query(
        'SELECT * FROM documents WHERE user_id = $1', [user.id]
      ).then(r => r.rows)
    }
  })
});

const QueryType = new GraphQLObjectType({
  name: 'Query',
  fields: {
    user: {
      type: UserType,
      args: { id: { type: GraphQLString } },
      resolve: async (_, { id }, context) => {
        if (!context.user) throw new Error('Authentication required');
        const result = await db.query('SELECT * FROM users WHERE id = $1', [id]);
        return result.rows[0];
      }
    }
  }
});

module.exports = new GraphQLSchema({ query: QueryType });`,
    vulnerableLine: 27,
    options: [
      { text: "IDOR + Excessive Data Exposure in GraphQL", correct: true },
      { text: "SQL Injection", correct: false },
      { text: "N+1 Query Problem", correct: false },
      { text: "No vulnerability present", correct: false }
    ],
    explanation: "The resolver checks authentication (context.user exists) but NOT authorization — any authenticated user can query any other user by ID, including their SSN, salary, and documents. GraphQL's field-level resolution means requesting { user(id:\"admin\") { ssn salary documents { ... } } } returns sensitive data for any user. The UserType exposes SSN and salary fields with no field-level access control.",
    inputTrace: "args.id (any user ID) → db.query('SELECT * FROM users WHERE id = $1') → all fields returned including ssn, salary → nested documents resolver fetches all documents — no authorization check on who is requesting whose data",
    trap: "The resolver has authentication (checks context.user). The queries are parameterized. The schema is well-structured with proper types. But GraphQL's flexibility is a double-edged sword: the client chooses which fields to request, and the resolver exposes every field without per-field or per-row authorization. IDOR + excessive exposure is a common GraphQL vulnerability pattern.",
    fix: `const QueryType = new GraphQLObjectType({
  name: 'Query',
  fields: {
    user: {
      type: UserType,
      args: { id: { type: GraphQLString } },
      resolve: async (_, { id }, context) => {
        if (!context.user) throw new Error('Authentication required');
        // Authorization: users can only query themselves; admins can query anyone
        if (context.user.id !== id && context.user.role !== 'admin') {
          throw new Error('Not authorized');
        }
        const result = await db.query('SELECT * FROM users WHERE id = $1', [id]);
        return result.rows[0];
      }
    }
  }
});

// Also: remove ssn/salary from UserType, or add field-level resolvers with auth checks`,
    filename: "graphql_schema",
    impact: `<div class="impact-highlight"><strong>Exploitability:</strong> High. Attacker calls the endpoint directly, bypassing UI-only restrictions. <strong>Business impact:</strong> Privilege escalation — regular users performing admin actions, accessing restricted data, or modifying system configuration. Can cascade into full application compromise.</div>`,
    prevention: `<div class="prevention-item"><strong>Test:</strong> Call every API endpoint with an unprivileged token and verify 403. Test horizontal (same role, different user) and vertical (lower role) access.</div><div class="prevention-item"><strong>Prevention at scale:</strong> Default-deny authorization middleware. Route-level permission decorators. Automated endpoint inventory + auth coverage reports in CI.</div>`,
  },

  {
    id: "d14_05",
    day: 14,
    order: 5,
    title: "Subprocess Command Builder",
    language: "python",
    difficulty: 3,
    category: "command-injection",
    code: `import subprocess
import shlex
from flask import Flask, request, jsonify

app = Flask(__name__)

@app.route("/api/tools/dns-lookup", methods=["POST"])
def dns_lookup():
    """Perform a DNS lookup for a given domain."""
    domain = request.json.get("domain", "")

    if not domain:
        return jsonify({"error": "Domain required"}), 400

    # Sanitize input
    safe_domain = shlex.quote(domain)

    result = subprocess.run(
        f"dig +short {safe_domain}",
        shell=True,
        capture_output=True,
        text=True,
        timeout=10
    )

    return jsonify({
        "domain": domain,
        "records": result.stdout.strip().split("\\n") if result.stdout else []
    })`,
    vulnerableLine: 19,
    options: [
      { text: "Command Injection risk despite shlex.quote", correct: true },
      { text: "Information Disclosure", correct: false },
      { text: "Denial of Service", correct: false },
      { text: "No vulnerability present", correct: false }
    ],
    explanation: "While shlex.quote() properly quotes the domain for shell interpretation, the fundamental issue is using shell=True at all. shlex.quote is a defense-in-depth measure, but it has had bypasses in the past and may not handle all edge cases across shells. The safe approach is to use an argument list without shell=True, which eliminates the entire class of shell injection regardless of input sanitization.",
    inputTrace: "request.json['domain'] → shlex.quote() → f-string → subprocess.run(shell=True) — user input is shell-quoted and inserted into a shell command; shlex.quote mitigates but shell=True still processes the string through /bin/sh",
    trap: "The developer used shlex.quote() — the standard library function specifically designed to prevent shell injection. This looks like the correct fix. But relying on escaping for shell commands is defense-in-depth at best, not prevention. The truly safe pattern is to avoid shell=True entirely and pass arguments as a list.",
    fix: `@app.route("/api/tools/dns-lookup", methods=["POST"])
def dns_lookup():
    domain = request.json.get("domain", "")
    if not domain:
        return jsonify({"error": "Domain required"}), 400

    # Validate domain format
    import re
    if not re.match(r'^[a-zA-Z0-9][a-zA-Z0-9\\-\\.]+[a-zA-Z0-9]$', domain):
        return jsonify({"error": "Invalid domain format"}), 400

    # Use argument list — no shell interpretation at all
    result = subprocess.run(
        ["dig", "+short", domain],
        capture_output=True,
        text=True,
        timeout=10
    )

    return jsonify({
        "domain": domain,
        "records": result.stdout.strip().split("\\n") if result.stdout else []
    })`,
    filename: "dns_lookup",
    impact: `<div class="impact-highlight"><strong>Exploitability:</strong> Critical. A single semicolon or backtick gives the attacker a shell on your server. <strong>Business impact:</strong> Full server compromise — lateral movement, data exfiltration, cryptomining, ransomware. The attacker inherits the application's OS privileges and network access.</div>`,
    prevention: `<div class="prevention-item"><strong>Test:</strong> Pass <code>; id</code>, <code>$(whoami)</code>, <code>\`cat /etc/passwd\`</code> as input and verify the application doesn't execute them.</div><div class="prevention-item"><strong>Prevention at scale:</strong> Ban os.system/subprocess with shell=True, backticks in Ruby, child_process.exec in JS. Require array-form commands (subprocess.run([...])).</div>`,
  },

  {
    id: "d14_06",
    day: 14,
    order: 6,
    title: "Account Deletion",
    language: "ruby",
    difficulty: 5,
    category: "logic-bug",
    code: `class AccountsController < ApplicationController
  before_action :authenticate_user!

  def destroy
    password = params[:password]

    unless current_user.authenticate(password)
      return render json: { error: "Password incorrect" }, status: :unauthorized
    end

    ActiveRecord::Base.transaction do
      # Anonymize personal data
      current_user.update!(
        email: "deleted_#{current_user.id}@removed.local",
        name: "Deleted User",
        phone: nil,
        avatar_url: nil
      )

      # Soft delete
      current_user.update!(deleted_at: Time.current)

      # Remove from teams
      current_user.team_memberships.destroy_all

      # Cancel subscriptions
      current_user.subscriptions.active.each(&:cancel!)

      # Revoke API keys
      current_user.api_keys.update_all(revoked_at: Time.current)
    end

    reset_session
    render json: { status: "account_deleted" }
  end
end`,
    vulnerableLine: 13,
    options: [
      { text: "Incomplete Account Deletion (session tokens not revoked)", correct: true },
      { text: "Race Condition", correct: false },
      { text: "Broken Authentication", correct: false },
      { text: "No vulnerability present", correct: false }
    ],
    explanation: "The deletion is thorough — data anonymization, soft delete, team removal, subscription cancellation, API key revocation. But session tokens for OTHER devices aren't invalidated (only the current session is reset). The soft-deleted user's existing sessions on other devices remain valid. If the app checks only 'does this session token exist' and not 'is the user deleted', the user (or an attacker with a stolen session) retains access after 'deletion'. This is the same pattern as the password change issue: reset_session is per-request, not global.",
    inputTrace: "account deletion flow → reset_session (current only) → other sessions still valid → authenticate_user! may still pass for the soft-deleted record",
    trap: "This is remarkably thorough: password verification, transaction wrapping, data anonymization, soft delete, team cleanup, subscription cancellation, API key revocation, and session reset. It looks like a senior developer wrote it. But session tokens on other devices are not invalidated, and depending on how authenticate_user! is implemented, a soft-deleted user's existing sessions may still work.",
    fix: `ActiveRecord::Base.transaction do
      # ... anonymization and soft delete ...

      # Revoke ALL session tokens globally (not just current session)
      current_user.sessions.destroy_all  # or invalidate via version increment

      # Revoke API keys
      current_user.api_keys.update_all(revoked_at: Time.current)
    end

    reset_session
    render json: { status: "account_deleted" }`,
    filename: "accounts_controller",
    impact: `<div class="impact-highlight"><strong>Exploitability:</strong> Varies. Business logic flaws often require understanding the application flow. <strong>Business impact:</strong> Financial loss (negative quantities, price manipulation), privilege escalation, bypassing security controls. Harder to detect with scanners — requires manual review.</div>`,
    prevention: `<div class="prevention-item"><strong>Test:</strong> Test boundary conditions: zero, negative, maximum values. Test out-of-order operations. Test with expired/revoked entities.</div><div class="prevention-item"><strong>Prevention at scale:</strong> State machine validation (don't allow invalid transitions). Property-based testing for business rules. Code review focused on "what happens if" scenarios.</div>`,
  },

  {
    id: "d14_07",
    day: 14,
    order: 7,
    title: "Microservice Auth Proxy",
    language: "javascript",
    difficulty: 5,
    category: "framework",
    code: `const express = require('express');
const axios = require('axios');
const router = express.Router();

const INTERNAL_SERVICES = {
  users: 'http://user-service:3001',
  billing: 'http://billing-service:3002',
  analytics: 'http://analytics-service:3003'
};

router.all('/api/internal/:service/*', async (req, res) => {
  const { service } = req.params;
  const targetBase = INTERNAL_SERVICES[service];

  if (!targetBase) {
    return res.status(404).json({ error: 'Service not found' });
  }

  // Forward the request to the internal service
  const targetPath = req.params[0];
  const targetUrl = \`\${targetBase}/\${targetPath}\`;

  try {
    const response = await axios({
      method: req.method,
      url: targetUrl,
      data: req.body,
      headers: {
        'Content-Type': req.headers['content-type'],
        'X-Forwarded-For': req.ip,
        'X-Internal-Auth': process.env.INTERNAL_AUTH_TOKEN
      },
      params: req.query,
      timeout: 10000
    });

    res.status(response.status).json(response.data);
  } catch (err) {
    const status = err.response?.status || 502;
    res.status(status).json(err.response?.data || { error: 'Service unavailable' });
  }
});

module.exports = router;`,
    vulnerableLine: 21,
    options: [
      { text: "SSRF via Service Path Injection", correct: true },
      { text: "Information Disclosure", correct: false },
      { text: "Broken Authentication", correct: false },
      { text: "No vulnerability present", correct: false }
    ],
    explanation: "The targetPath comes from the wildcard URL parameter and is concatenated directly into the target URL. An attacker can send a request to /api/internal/users/../../admin-service/secret and the resulting URL becomes 'http://user-service:3001/../../admin-service/secret'. URL path traversal in the internal network reaches services outside the whitelist. Additionally, the internal auth token is forwarded to whichever service is reached — including unintended ones.",
    inputTrace: "req.params[0] (wildcard path) → string concatenation → axios request URL — user-controlled path appended to internal service URL, allowing path traversal to other internal endpoints",
    trap: "The developer created a whitelist of allowed services and validates the service name. This looks like a secure API gateway. But the PATH after the service name is not validated — it's forwarded verbatim. Combined with the internal auth token being forwarded to any reached service, this gives an attacker authenticated access to any internal endpoint reachable from the proxy.",
    fix: `router.all('/api/internal/:service/*', async (req, res) => {
  const { service } = req.params;
  const targetBase = INTERNAL_SERVICES[service];

  if (!targetBase) {
    return res.status(404).json({ error: 'Service not found' });
  }

  // Sanitize the path — reject traversal sequences
  const targetPath = req.params[0];
  if (targetPath.includes('..') || targetPath.includes('//')) {
    return res.status(400).json({ error: 'Invalid path' });
  }

  // Use URL constructor to safely resolve the path
  const targetUrl = new URL(targetPath, targetBase + '/');

  // Verify the resolved URL still points to the intended service
  if (!targetUrl.href.startsWith(targetBase)) {
    return res.status(400).json({ error: 'Invalid path' });
  }

  // ... rest of proxy logic using targetUrl.href
});`,
    filename: "auth_proxy",
    impact: `<div class="impact-highlight"><strong>Exploitability:</strong> Varies by specific framework method misuse. Often high because developers trust framework methods to be safe by default. <strong>Business impact:</strong> Framework-specific vulnerabilities are often in authentication, authorization, or data handling — meaning account takeover, data breach, or privilege escalation.</div>`,
    prevention: `<div class="prevention-item"><strong>Test:</strong> Write tests specific to the framework method being used — verify mark_safe only on static content, raw() only on pre-sanitized strings, etc.</div><div class="prevention-item"><strong>Prevention at scale:</strong> Semgrep rules for dangerous framework methods. Code review checklist per framework. Keep framework security guides bookmarked and updated.</div>`,
  }
];
