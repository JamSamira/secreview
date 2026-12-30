const CHALLENGES_D11 = [
  // Day 11: The Deception Day (looks secure, isn't)
  // ============================================================

  {
    id: "d11_01",
    day: 11,
    order: 1,
    title: "Secure Input Sanitizer",
    language: "python",
    difficulty: 4,
    category: "deceptive",
    code: `import re
from flask import Flask, request, jsonify
from markupsafe import Markup

app = Flask(__name__)

def sanitize_html(text):
    """Remove dangerous HTML tags while keeping safe formatting."""
    # Remove script tags
    cleaned = re.sub(r'<script[^>]*>.*?</script>', '', text, flags=re.IGNORECASE)
    # Remove event handlers
    cleaned = re.sub(r'\\bon\\w+\\s*=', '', cleaned, flags=re.IGNORECASE)
    # Remove javascript: URLs
    cleaned = re.sub(r'javascript:', '', cleaned, flags=re.IGNORECASE)
    return cleaned

@app.route("/api/comments", methods=["POST"])
def post_comment():
    body = request.json.get("body", "")
    safe_body = sanitize_html(body)
    # Mark as safe since we sanitized it
    return jsonify({"html": Markup(safe_body)})`,
    vulnerableLine: 10,
    options: [
      { text: "Cross-Site Scripting (XSS) via Sanitizer Bypass", correct: true },
      { text: "SQL Injection", correct: false },
      { text: "Server-Side Template Injection", correct: false },
      { text: "No vulnerability present", correct: false }
    ],
    explanation: "The regex-based sanitizer has multiple bypasses: (1) <script> removal doesn't handle nested/broken tags like <scr<script>ipt>, (2) The re.DOTALL flag is missing so multi-line scripts aren't matched, (3) Event handlers can use alternate syntax like onmouseover (the regex expects a space or = after 'on'), (4) 'javascript:' can be bypassed with 'java\\nscript:' or '&#106;avascript:'. After 'sanitization', Markup() marks the result as safe, disabling Jinja2's auto-escaping.",
    inputTrace: "request.json['body'] → sanitize_html() → Markup() — user input 'sanitized' with bypassable regex, then explicitly marked as safe HTML via Markup()",
    trap: "The function is NAMED sanitize_html. It removes three categories of dangerous content. It even uses MarkupSafe's Markup class. Everything screams 'this is properly sanitized'. But regex-based HTML sanitization is fundamentally flawed — there are always bypasses. And Markup() tells the template engine to skip escaping, amplifying any bypass into XSS.",
    fix: `import bleach

def sanitize_html(text):
    """Use a proper HTML sanitizer, not regex."""
    return bleach.clean(
        text,
        tags=['p', 'br', 'b', 'i', 'em', 'strong', 'a', 'ul', 'ol', 'li'],
        attributes={'a': ['href', 'title']},
        protocols=['http', 'https'],
        strip=True
    )`,
    filename: "comment_sanitizer",
    impact: `<div class="impact-highlight"><strong>Exploitability:</strong> High. The apparent security measure gives false confidence, so the vulnerability persists longer in production. <strong>Business impact:</strong> Same as the underlying vulnerability type, but worse because the deceptive pattern delays discovery and may survive security audits.</div>`,
    prevention: `<div class="prevention-item"><strong>Test:</strong> Write tests that specifically try to bypass the security measure. If there's a sanitizer, test it with known bypass strings for that sanitizer.</div><div class="prevention-item"><strong>Prevention at scale:</strong> Use well-tested library functions instead of custom sanitizers. If you write a security check, write a test for every known bypass technique. Peer review all security-critical code.</div>`,
  },

  {
    id: "d11_02",
    day: 11,
    order: 2,
    title: "Secure Password Comparison",
    language: "ruby",
    difficulty: 4,
    category: "deceptive",
    code: `require 'digest'

class ApiAuthService
  # Constant-time comparison to prevent timing attacks
  def self.verify_api_key(provided_key, stored_hash)
    provided_hash = Digest::SHA256.hexdigest(provided_key)
    secure_compare(provided_hash, stored_hash)
  end

  private

  def self.secure_compare(a, b)
    return false unless a.length == b.length

    result = 0
    a.bytes.zip(b.bytes) do |x, y|
      result |= x ^ y
    end
    result == 0
  end
end`,
    vulnerableLine: 12,
    options: [
      { text: "Timing Attack (Length Leak)", correct: true },
      { text: "Weak Cryptography", correct: false },
      { text: "Broken Authentication", correct: false },
      { text: "No vulnerability present", correct: false }
    ],
    explanation: "The secure_compare method short-circuits on length mismatch (line 12), returning false immediately if the lengths differ. While the XOR loop is constant-time, the length check leaks information: an attacker can determine the expected hash length by timing responses. Since both inputs are SHA256 hex digests (always 64 chars), this specific case is mitigated — but it's still a flawed implementation pattern that will be vulnerable if reused with variable-length inputs like tokens.",
    inputTrace: "provided_key → SHA256 → secure_compare(provided_hash, stored_hash) — the length check on line 12 returns early, breaking the constant-time guarantee",
    trap: "The developer explicitly wrote a constant-time comparison function and even commented about preventing timing attacks. The XOR-based comparison loop IS correct. But the early return on length mismatch breaks the constant-time property. The function's name and purpose create a false sense of security.",
    fix: `require 'rack/utils'

class ApiAuthService
  def self.verify_api_key(provided_key, stored_hash)
    provided_hash = Digest::SHA256.hexdigest(provided_key)
    # Use Rack's built-in constant-time comparison
    Rack::Utils.secure_compare(provided_hash, stored_hash)
  end
end

# Or use ActiveSupport::SecurityUtils.secure_compare in Rails`,
    filename: "api_auth_service",
    impact: `<div class="impact-highlight"><strong>Exploitability:</strong> High. The apparent security measure gives false confidence, so the vulnerability persists longer in production. <strong>Business impact:</strong> Same as the underlying vulnerability type, but worse because the deceptive pattern delays discovery and may survive security audits.</div>`,
    prevention: `<div class="prevention-item"><strong>Test:</strong> Write tests that specifically try to bypass the security measure. If there's a sanitizer, test it with known bypass strings for that sanitizer.</div><div class="prevention-item"><strong>Prevention at scale:</strong> Use well-tested library functions instead of custom sanitizers. If you write a security check, write a test for every known bypass technique. Peer review all security-critical code.</div>`,
  },

  {
    id: "d11_03",
    day: 11,
    order: 3,
    title: "SQL Query Builder",
    language: "javascript",
    difficulty: 4,
    category: "deceptive",
    code: `const express = require('express');
const router = express.Router();
const db = require('../db');

function sanitizeInput(input) {
  // Escape single quotes to prevent SQL injection
  return input.replace(/'/g, "''");
}

router.get('/api/products/search', async (req, res) => {
  const { name, category, sort } = req.query;

  let query = 'SELECT id, name, price FROM products WHERE 1=1';
  const params = [];

  if (name) {
    params.push(\`%\${sanitizeInput(name)}%\`);
    query += \` AND name ILIKE $\${params.length}\`;
  }

  if (category) {
    params.push(sanitizeInput(category));
    query += \` AND category = $\${params.length}\`;
  }

  // Sort by user preference
  if (sort) {
    const allowedSorts = ['name', 'price', 'created_at'];
    if (allowedSorts.includes(sort)) {
      query += \` ORDER BY \${sort}\`;
    }
  }

  const result = await db.query(query, params);
  res.json(result.rows);
});

module.exports = router;`,
    vulnerableLine: 17,
    options: [
      { text: "SQL Injection via Parameterized Query Misuse", correct: true },
      { text: "Cross-Site Scripting (XSS)", correct: false },
      { text: "Broken Access Control", correct: false },
      { text: "No vulnerability present", correct: false }
    ],
    explanation: "The sanitizeInput function escapes quotes, but the name and category values are ALSO passed through parameterized queries ($1, $2). The sanitization double-escapes the input — turning a user's intentional apostrophe into two single quotes in the actual query parameter. While this doesn't create an injection per se, it corrupts data. More critically, the sanitizeInput function creates a FALSE sense of security — a future developer might use it WITHOUT parameterization, believing it's sufficient SQL protection.",
    inputTrace: "req.query.name → sanitizeInput() → params[] → parameterized query — the sanitization is redundant (params already handle escaping) and creates a false sense of security for the codebase",
    trap: "The code uses BOTH a custom sanitizer AND parameterized queries. This looks extra-secure — defense in depth! But it's actually defense in confusion. The sanitizer is unnecessary for the parameterized paths and might mislead someone into thinking it's sufficient alone. The sort field is correctly whitelisted, adding to the impression of careful security work.",
    fix: `router.get('/api/products/search', async (req, res) => {
  const { name, category, sort } = req.query;

  let query = 'SELECT id, name, price FROM products WHERE 1=1';
  const params = [];

  if (name) {
    // Parameterized queries handle escaping — no manual sanitization needed
    params.push(\`%\${name}%\`);
    query += \` AND name ILIKE $\${params.length}\`;
  }

  if (category) {
    params.push(category);
    query += \` AND category = $\${params.length}\`;
  }

  if (sort) {
    const allowedSorts = ['name', 'price', 'created_at'];
    if (allowedSorts.includes(sort)) {
      query += \` ORDER BY \${sort}\`;
    }
  }

  const result = await db.query(query, params);
  res.json(result.rows);
});`,
    filename: "product_search",
    impact: `<div class="impact-highlight"><strong>Exploitability:</strong> High. The apparent security measure gives false confidence, so the vulnerability persists longer in production. <strong>Business impact:</strong> Same as the underlying vulnerability type, but worse because the deceptive pattern delays discovery and may survive security audits.</div>`,
    prevention: `<div class="prevention-item"><strong>Test:</strong> Write tests that specifically try to bypass the security measure. If there's a sanitizer, test it with known bypass strings for that sanitizer.</div><div class="prevention-item"><strong>Prevention at scale:</strong> Use well-tested library functions instead of custom sanitizers. If you write a security check, write a test for every known bypass technique. Peer review all security-critical code.</div>`,
  },

  {
    id: "d11_04",
    day: 11,
    order: 4,
    title: "JWT Validation Middleware",
    language: "python",
    difficulty: 4,
    category: "deceptive",
    code: `import jwt
from functools import wraps
from flask import Flask, request, jsonify, g

app = Flask(__name__)
SECRET_KEY = "production-jwt-secret-2024"

def require_auth(f):
    @wraps(f)
    def decorated(*args, **kwargs):
        token = request.headers.get("Authorization", "").replace("Bearer ", "")
        if not token:
            return jsonify({"error": "Token required"}), 401

        try:
            payload = jwt.decode(token, SECRET_KEY, algorithms=["HS256"])
            g.user_id = payload["sub"]
            g.role = payload.get("role", "user")
        except jwt.ExpiredSignatureError:
            return jsonify({"error": "Token expired"}), 401
        except jwt.InvalidTokenError:
            return jsonify({"error": "Invalid token"}), 401

        return f(*args, **kwargs)
    return decorated

@app.route("/api/admin/users")
@require_auth
def list_users():
    if g.role != "admin":
        return jsonify({"error": "Admin only"}), 403
    return jsonify(get_all_users())`,
    vulnerableLine: 17,
    options: [
      { text: "Trusting JWT Claims for Authorization", correct: true },
      { text: "Hardcoded Secret", correct: false },
      { text: "Broken Authentication", correct: false },
      { text: "No vulnerability present", correct: false }
    ],
    explanation: "The role is read from the JWT payload (payload.get('role', 'user')) and used for authorization. But the JWT's role claim is set at token issuance time — if the signing secret is compromised (and 'production-jwt-secret-2024' IS a weak, guessable secret), an attacker can forge a token with role='admin'. Even with a strong secret, the role should come from the database, not the token, because roles can be revoked and tokens can't.",
    inputTrace: "JWT header → jwt.decode() → payload['role'] → g.role → authorization check — role for access control comes from the token itself, not from a trusted database lookup",
    trap: "The JWT middleware looks solid: it validates the signature, handles expiration, catches invalid tokens, and uses a specific algorithm (preventing 'none' algorithm attacks). The admin endpoint checks the role. Everything appears correct. But the authorization decision trusts the token's self-declared role instead of looking up the user's current role in the database. Also, the secret is hardcoded in source code.",
    fix: `import jwt
from functools import wraps
from flask import Flask, request, jsonify, g
from models import User

app = Flask(__name__)
# SECRET_KEY should come from environment variable
SECRET_KEY = os.environ["JWT_SECRET_KEY"]

def require_auth(f):
    @wraps(f)
    def decorated(*args, **kwargs):
        token = request.headers.get("Authorization", "").replace("Bearer ", "")
        if not token:
            return jsonify({"error": "Token required"}), 401

        try:
            payload = jwt.decode(token, SECRET_KEY, algorithms=["HS256"])
            user = User.query.get(payload["sub"])
            if not user:
                return jsonify({"error": "User not found"}), 401
            g.user = user  # Look up role from DB, not token
        except (jwt.ExpiredSignatureError, jwt.InvalidTokenError):
            return jsonify({"error": "Invalid token"}), 401

        return f(*args, **kwargs)
    return decorated`,
    filename: "auth_middleware",
    impact: `<div class="impact-highlight"><strong>Exploitability:</strong> High. The apparent security measure gives false confidence, so the vulnerability persists longer in production. <strong>Business impact:</strong> Same as the underlying vulnerability type, but worse because the deceptive pattern delays discovery and may survive security audits.</div>`,
    prevention: `<div class="prevention-item"><strong>Test:</strong> Write tests that specifically try to bypass the security measure. If there's a sanitizer, test it with known bypass strings for that sanitizer.</div><div class="prevention-item"><strong>Prevention at scale:</strong> Use well-tested library functions instead of custom sanitizers. If you write a security check, write a test for every known bypass technique. Peer review all security-critical code.</div>`,
  },

  {
    id: "d11_05",
    day: 11,
    order: 5,
    title: "CSRF Protection Middleware",
    language: "javascript",
    difficulty: 4,
    category: "deceptive",
    code: `const express = require('express');
const crypto = require('crypto');

function csrfProtection(req, res, next) {
  // Skip CSRF for safe methods
  if (['GET', 'HEAD', 'OPTIONS'].includes(req.method)) {
    return next();
  }

  // Skip CSRF for API requests (they use Bearer tokens)
  if (req.headers['content-type'] === 'application/json') {
    return next();
  }

  const token = req.body._csrf || req.headers['x-csrf-token'];
  const sessionToken = req.session.csrfToken;

  if (!token || !sessionToken || token !== sessionToken) {
    return res.status(403).json({ error: 'CSRF validation failed' });
  }

  next();
}

function generateCsrfToken(req) {
  const token = crypto.randomBytes(32).toString('hex');
  req.session.csrfToken = token;
  return token;
}

module.exports = { csrfProtection, generateCsrfToken };`,
    vulnerableLine: 11,
    options: [
      { text: "CSRF Bypass via Content-Type Header", correct: true },
      { text: "Broken Authentication", correct: false },
      { text: "Information Disclosure", correct: false },
      { text: "No vulnerability present", correct: false }
    ],
    explanation: "The CSRF check is skipped when Content-Type is 'application/json'. The assumption is that JSON requests come from JavaScript code with Bearer tokens. But an attacker's HTML form can submit with Content-Type: application/json using the fetch API (with no-cors mode) or by using enctype on a form. If the app accepts JSON for state-changing operations AND uses cookie-based auth (not just Bearer tokens), the CSRF protection is completely bypassed.",
    inputTrace: "req.headers['content-type'] → if 'application/json' → skip CSRF entirely — attacker sets Content-Type header to bypass all CSRF validation",
    trap: "The middleware looks well-implemented: it correctly skips safe HTTP methods, generates strong random tokens, and validates tokens from both body and header. The JSON exemption even has a comment explaining the rationale. But the assumption that 'JSON = API = Bearer token' is wrong if any routes also accept cookie auth.",
    fix: `function csrfProtection(req, res, next) {
  if (['GET', 'HEAD', 'OPTIONS'].includes(req.method)) {
    return next();
  }

  // Don't skip based on Content-Type — it's attacker-controlled
  // Only skip for requests that use Bearer token authentication
  const authHeader = req.headers['authorization'];
  if (authHeader && authHeader.startsWith('Bearer ')) {
    return next();
  }

  const token = req.body._csrf || req.headers['x-csrf-token'];
  const sessionToken = req.session.csrfToken;

  if (!token || !sessionToken ||
      !crypto.timingSafeEqual(Buffer.from(token), Buffer.from(sessionToken))) {
    return res.status(403).json({ error: 'CSRF validation failed' });
  }

  next();
}`,
    filename: "csrf_middleware",
    impact: `<div class="impact-highlight"><strong>Exploitability:</strong> High. The apparent security measure gives false confidence, so the vulnerability persists longer in production. <strong>Business impact:</strong> Same as the underlying vulnerability type, but worse because the deceptive pattern delays discovery and may survive security audits.</div>`,
    prevention: `<div class="prevention-item"><strong>Test:</strong> Write tests that specifically try to bypass the security measure. If there's a sanitizer, test it with known bypass strings for that sanitizer.</div><div class="prevention-item"><strong>Prevention at scale:</strong> Use well-tested library functions instead of custom sanitizers. If you write a security check, write a test for every known bypass technique. Peer review all security-critical code.</div>`,
  },

  {
    id: "d11_06",
    day: 11,
    order: 6,
    title: "Safe Eval Configuration",
    language: "ruby",
    difficulty: 4,
    category: "deceptive",
    code: `class FormulaEvaluator
  ALLOWED_METHODS = %w[+ - * / round ceil floor abs to_f to_i].freeze
  ALLOWED_PATTERN = /\\A[\\d\\s\\.+\\-*\\/()]+\\z/

  def self.evaluate(expression)
    # Only allow numeric characters and basic math operators
    unless expression.match?(ALLOWED_PATTERN)
      raise ArgumentError, "Invalid expression: only numbers and math operators allowed"
    end

    # Additional safety: reject anything that looks like a method call
    if expression.include?("send") || expression.include?("eval") ||
       expression.include?("system") || expression.include?("exec")
      raise ArgumentError, "Dangerous method detected"
    end

    # Safe to evaluate — only contains numbers and operators
    result = eval(expression)
    result.is_a?(Numeric) ? result : raise(ArgumentError, "Non-numeric result")
  rescue SyntaxError
    raise ArgumentError, "Invalid expression syntax"
  end
end`,
    vulnerableLine: 19,
    options: [
      { text: "Code Injection via eval()", correct: true },
      { text: "Regular Expression Denial of Service", correct: false },
      { text: "Broken Access Control", correct: false },
      { text: "No vulnerability present", correct: false }
    ],
    explanation: "Despite two layers of validation, eval() on user input is still dangerous. The regex allows parentheses, which in Ruby can call methods: e.g., the expression '1+1' passes, but carefully crafted expressions using only allowed characters can still cause issues. More critically, the denylist approach (blocking 'send', 'eval', etc.) is incomplete — Ruby has many ways to execute code that don't use those exact strings.",
    inputTrace: "expression → regex check → denylist check → eval(expression) — user input is passed to Ruby's eval() after incomplete validation; eval can execute arbitrary Ruby code",
    trap: "The developer built THREE layers of protection: a whitelist regex for allowed characters, a denylist for dangerous method names, and a type check on the result. The class is even named 'FormulaEvaluator' (not 'CodeRunner'). But eval() with user input is fundamentally unsafe in any language. No amount of regex or denylist makes it secure. Use a proper math parser instead.",
    fix: `# Use a safe math expression parser instead of eval
require 'dentaku' # gem install dentaku

class FormulaEvaluator
  CALCULATOR = Dentaku::Calculator.new

  def self.evaluate(expression)
    result = CALCULATOR.evaluate!(expression)
    raise ArgumentError, "Non-numeric result" unless result.is_a?(Numeric)
    result
  rescue Dentaku::ParseError, Dentaku::UnboundVariableError
    raise ArgumentError, "Invalid expression"
  end
end`,
    filename: "formula_evaluator",
    impact: `<div class="impact-highlight"><strong>Exploitability:</strong> High. The apparent security measure gives false confidence, so the vulnerability persists longer in production. <strong>Business impact:</strong> Same as the underlying vulnerability type, but worse because the deceptive pattern delays discovery and may survive security audits.</div>`,
    prevention: `<div class="prevention-item"><strong>Test:</strong> Write tests that specifically try to bypass the security measure. If there's a sanitizer, test it with known bypass strings for that sanitizer.</div><div class="prevention-item"><strong>Prevention at scale:</strong> Use well-tested library functions instead of custom sanitizers. If you write a security check, write a test for every known bypass technique. Peer review all security-critical code.</div>`,
  },

  {
    id: "d11_07",
    day: 11,
    order: 7,
    title: "Encrypted Token Verification",
    language: "python",
    difficulty: 4,
    category: "deceptive",
    code: `import hashlib
import hmac
import base64
from flask import Flask, request, jsonify

app = Flask(__name__)
API_SECRET = "super-secret-api-key-2024"

def verify_webhook_signature(payload, signature):
    """Verify that the webhook payload matches the signature."""
    expected = hmac.new(
        API_SECRET.encode(),
        payload.encode(),
        hashlib.sha256
    ).hexdigest()

    if expected == signature:
        return True
    return False

@app.route("/webhooks/payment", methods=["POST"])
def payment_webhook():
    payload = request.get_data(as_text=True)
    signature = request.headers.get("X-Signature")

    if not signature or not verify_webhook_signature(payload, signature):
        return jsonify({"error": "Invalid signature"}), 401

    data = request.get_json(force=True)
    process_payment_event(data)
    return jsonify({"status": "ok"})`,
    vulnerableLine: 18,
    options: [
      { text: "Timing Attack on String Comparison", correct: true },
      { text: "Hardcoded Secret", correct: false },
      { text: "Broken Authentication", correct: false },
      { text: "No vulnerability present", correct: false }
    ],
    explanation: "The HMAC is correctly computed with hmac.new(), but the comparison uses == (Python's standard string equality), which short-circuits on the first differing byte. An attacker can determine the correct signature one character at a time by measuring response times. The hmac module provides hmac.compare_digest() specifically for this purpose.",
    inputTrace: "request headers X-Signature → compared with == to expected HMAC → timing difference leaks information about the expected value byte-by-byte",
    trap: "The developer used HMAC-SHA256 (the right algorithm), correctly computed the expected signature from the payload, and checked it before processing. This looks like textbook webhook verification. But the == comparison is a timing side-channel. Python's hmac.compare_digest() exists precisely for this case. The function is even named 'verify' — it looks like it was written by someone who knows security.",
    fix: `def verify_webhook_signature(payload, signature):
    expected = hmac.new(
        API_SECRET.encode(),
        payload.encode(),
        hashlib.sha256
    ).hexdigest()

    # Use constant-time comparison to prevent timing attacks
    return hmac.compare_digest(expected, signature)`,
    filename: "webhook_verify",
    impact: `<div class="impact-highlight"><strong>Exploitability:</strong> High. The apparent security measure gives false confidence, so the vulnerability persists longer in production. <strong>Business impact:</strong> Same as the underlying vulnerability type, but worse because the deceptive pattern delays discovery and may survive security audits.</div>`,
    prevention: `<div class="prevention-item"><strong>Test:</strong> Write tests that specifically try to bypass the security measure. If there's a sanitizer, test it with known bypass strings for that sanitizer.</div><div class="prevention-item"><strong>Prevention at scale:</strong> Use well-tested library functions instead of custom sanitizers. If you write a security check, write a test for every known bypass technique. Peer review all security-critical code.</div>`,
  },

  // ============================================================
];
