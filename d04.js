const CHALLENGES_D04 = [
  // Day 4: Auth & Session Security
  // ============================================================

  {
    id: "d04_01",
    day: 4,
    order: 1,
    title: "Password Reset Flow",
    language: "python",
    difficulty: 2,
    category: "broken-auth",
    code: `from flask import Flask, request, jsonify
from models import db, User, PasswordReset
from datetime import datetime, timedelta
import hashlib

app = Flask(__name__)

@app.route('/api/auth/reset-password', methods=['POST'])
def reset_password():
    """Reset password using a token sent via email."""
    token = request.json.get('token')
    new_password = request.json.get('password')

    # Look up the reset request
    token_hash = hashlib.md5(token.encode()).hexdigest()
    reset_req = PasswordReset.query.filter_by(token_hash=token_hash).first()

    if not reset_req:
        return jsonify({"error": "Invalid token"}), 400

    # Check expiration
    if reset_req.created_at < datetime.utcnow() - timedelta(hours=24):
        return jsonify({"error": "Token expired"}), 400

    user = User.query.get(reset_req.user_id)
    user.password = hashlib.sha256(new_password.encode()).hexdigest()
    db.session.delete(reset_req)
    db.session.commit()

    return jsonify({"status": "password updated"})`,
    vulnerableLine: 26,
    options: [
      { text: "Weak Password Hashing (no salt, fast hash)", correct: true },
      { text: "Broken Token Validation", correct: false },
      { text: "Missing Rate Limiting", correct: false },
      { text: "SQL Injection", correct: false }
    ],
    explanation: "The password is hashed with SHA-256 without a salt. SHA-256 is a fast hash not designed for passwords — it's vulnerable to rainbow tables and brute-force attacks. Additionally, MD5 is used for the token hash (line 15). Passwords should use bcrypt, scrypt, or Argon2 with proper salting.",
    inputTrace: "request.json['password'] → hashlib.sha256().hexdigest() → user.password — password is stored with an unsalted fast hash",
    trap: "SHA-256 sounds like strong cryptography, and the code looks correct — it hashes the password before storing. But SHA-256 is NOT a password hashing function. It's too fast (billions per second on a GPU) and has no salt, making rainbow table attacks trivial.",
    fix: `from werkzeug.security import generate_password_hash
import secrets

@app.route('/api/auth/reset-password', methods=['POST'])
def reset_password():
    token = request.json.get('token')
    new_password = request.json.get('password')

    # Use constant-time comparison for token lookup
    token_hash = hashlib.sha256(token.encode()).hexdigest()
    reset_req = PasswordReset.query.filter_by(token_hash=token_hash).first()

    if not reset_req:
        return jsonify({"error": "Invalid token"}), 400

    if reset_req.created_at < datetime.utcnow() - timedelta(hours=1):
        return jsonify({"error": "Token expired"}), 400

    user = User.query.get(reset_req.user_id)
    user.password = generate_password_hash(new_password)  # bcrypt with salt
    db.session.delete(reset_req)
    db.session.commit()

    return jsonify({"status": "password updated"})`,
    filename: "auth_reset",
    impact: `<div class="impact-highlight"><strong>Exploitability:</strong> Varies. Weak password storage is exploited post-breach; broken token validation is exploitable directly. <strong>Business impact:</strong> Mass account takeover if password hashes are weak. Credential stuffing amplified. Regulatory breach notification requirements triggered.</div>`,
    prevention: `<div class="prevention-item"><strong>Test:</strong> Verify password hashing uses bcrypt/argon2 (not MD5/SHA). Test that expired/invalid tokens are rejected. Test brute-force lockout.</div><div class="prevention-item"><strong>Prevention at scale:</strong> Centralize authentication in a shared library. Require MFA for sensitive operations. Automated credential scanning in CI (detect plaintext passwords).</div>`,
  },

  {
    id: "d04_02",
    day: 4,
    order: 2,
    title: "JWT Authentication Middleware",
    language: "javascript",
    difficulty: 2,
    category: "broken-auth",
    code: `const jwt = require('jsonwebtoken');
const JWT_SECRET = process.env.JWT_SECRET;

function authenticateToken(req, res, next) {
  const authHeader = req.headers['authorization'];
  const token = authHeader && authHeader.split(' ')[1];

  if (!token) {
    return res.status(401).json({ error: 'Token required' });
  }

  const decoded = jwt.decode(token);

  if (!decoded) {
    return res.status(401).json({ error: 'Invalid token' });
  }

  if (decoded.exp < Date.now() / 1000) {
    return res.status(401).json({ error: 'Token expired' });
  }

  req.user = decoded;
  next();
}

module.exports = authenticateToken;`,
    vulnerableLine: 12,
    options: [
      { text: "JWT signature not verified (decode vs verify)", correct: true },
      { text: "Missing token refresh logic", correct: false },
      { text: "Information Disclosure", correct: false },
      { text: "No vulnerability present", correct: false }
    ],
    explanation: "jwt.decode() only decodes the JWT payload WITHOUT verifying the signature. An attacker can forge any JWT (changing user ID, role, etc.) and it will be accepted. The code should use jwt.verify(token, JWT_SECRET) which both decodes AND validates the cryptographic signature.",
    inputTrace: "req.headers.authorization → jwt.decode(token) → req.user = decoded — token payload is trusted without signature verification",
    trap: "The code looks complete — it extracts the token, decodes it, checks expiration, and sets req.user. Everything seems right. But jwt.decode() is NOT jwt.verify(). The JWT_SECRET is imported but never used — a silent clue that something is wrong.",
    fix: `function authenticateToken(req, res, next) {
  const authHeader = req.headers['authorization'];
  const token = authHeader && authHeader.split(' ')[1];

  if (!token) {
    return res.status(401).json({ error: 'Token required' });
  }

  try {
    // verify() checks the signature AND decodes
    const decoded = jwt.verify(token, JWT_SECRET);
    req.user = decoded;
    next();
  } catch (err) {
    if (err.name === 'TokenExpiredError') {
      return res.status(401).json({ error: 'Token expired' });
    }
    return res.status(401).json({ error: 'Invalid token' });
  }
}`,
    filename: "auth_middleware",
    impact: `<div class="impact-highlight"><strong>Exploitability:</strong> Varies. Weak password storage is exploited post-breach; broken token validation is exploitable directly. <strong>Business impact:</strong> Mass account takeover if password hashes are weak. Credential stuffing amplified. Regulatory breach notification requirements triggered.</div>`,
    prevention: `<div class="prevention-item"><strong>Test:</strong> Verify password hashing uses bcrypt/argon2 (not MD5/SHA). Test that expired/invalid tokens are rejected. Test brute-force lockout.</div><div class="prevention-item"><strong>Prevention at scale:</strong> Centralize authentication in a shared library. Require MFA for sensitive operations. Automated credential scanning in CI (detect plaintext passwords).</div>`,
  },

  {
    id: "d04_03",
    day: 4,
    order: 3,
    title: "Session Management",
    language: "ruby",
    difficulty: 2,
    category: "session",
    code: `class SessionsController < ApplicationController
  def create
    user = User.find_by(email: params[:email])

    if user&.authenticate(params[:password])
      session[:user_id] = user.id
      session[:role] = user.role
      session[:logged_in_at] = Time.now.to_i

      redirect_to dashboard_path, notice: "Welcome back!"
    else
      flash.now[:alert] = "Invalid email or password"
      render :new
    end
  end

  def destroy
    reset_session
    redirect_to root_path, notice: "Logged out"
  end
end`,
    vulnerableLine: 7,
    options: [
      { text: "Session Fixation (no session ID regeneration)", correct: true },
      { text: "Broken Authentication", correct: false },
      { text: "Missing CSRF Protection", correct: false },
      { text: "No vulnerability present", correct: false }
    ],
    explanation: "After successful authentication, the session ID is not regenerated. The existing session cookie persists. If an attacker set the session ID before the user logged in (via session fixation), they can hijack the authenticated session. Rails should call reset_session before setting new session data.",
    inputTrace: "Existing session cookie → authenticate → same session ID now has user_id/role — pre-login session ID becomes authenticated",
    trap: "The code looks like a standard Rails login: find user, authenticate, set session, redirect. The logout correctly calls reset_session. But on LOGIN, there's no reset_session before setting credentials — the same session ID transitions from anonymous to authenticated.",
    fix: `def create
  user = User.find_by(email: params[:email])

  if user&.authenticate(params[:password])
    # Regenerate session ID to prevent session fixation
    reset_session

    session[:user_id] = user.id
    session[:role] = user.role
    session[:logged_in_at] = Time.now.to_i

    redirect_to dashboard_path, notice: "Welcome back!"
  else
    flash.now[:alert] = "Invalid email or password"
    render :new
  end
end`,
    filename: "sessions_controller",
    impact: `<div class="impact-highlight"><strong>Exploitability:</strong> Medium-High. Session fixation and token leakage require specific attack vectors but are well-documented. <strong>Business impact:</strong> Account takeover without knowing the password. Particularly dangerous for privileged accounts (admin, finance).</div>`,
    prevention: `<div class="prevention-item"><strong>Test:</strong> Verify session IDs regenerate after login. Test that logout invalidates the token server-side. Check cookie flags (HttpOnly, Secure, SameSite).</div><div class="prevention-item"><strong>Prevention at scale:</strong> Use framework session management (don't build your own). Security headers middleware. Automated checks for cookie attributes in CI.</div>`,
  },

  {
    id: "d04_04",
    day: 4,
    order: 4,
    title: "API Key Validation",
    language: "python",
    difficulty: 3,
    category: "timing-attack",
    code: `from flask import Flask, request, jsonify, abort

app = Flask(__name__)

VALID_API_KEYS = {
    "service-a": "stripe_secret_a1b2c3d4e5f6g7h8i9j0",
    "service-b": "stripe_secret_z9y8x7w6v5u4t3s2r1q0",
}

@app.before_request
def verify_api_key():
    """Verify the API key for all requests."""
    api_key = request.headers.get('X-API-Key')
    service = request.headers.get('X-Service-Name')

    if not api_key or not service:
        abort(401)

    expected_key = VALID_API_KEYS.get(service)
    if not expected_key:
        abort(401)

    if api_key != expected_key:
        abort(401)`,
    vulnerableLine: 24,
    options: [
      { text: "Timing Attack on string comparison", correct: true },
      { text: "Hardcoded API Keys", correct: false },
      { text: "Missing Rate Limiting", correct: false },
      { text: "No vulnerability present", correct: false }
    ],
    explanation: "Python's != operator compares strings character by character and returns as soon as a mismatch is found. An attacker can measure response times to determine how many leading characters of their guess match the real key, progressively discovering it one character at a time. Cryptographic secrets must use constant-time comparison.",
    inputTrace: "request.headers['X-API-Key'] → != comparison → abort(401) — the comparison leaks timing information about the key",
    trap: "The code looks clean and simple — it checks the key and rejects invalid ones. String equality checks feel basic and safe. But for cryptographic secrets, the standard == / != is NOT safe because it short-circuits, leaking information about how much of the guess was correct.",
    fix: `import hmac

@app.before_request
def verify_api_key():
    api_key = request.headers.get('X-API-Key')
    service = request.headers.get('X-Service-Name')

    if not api_key or not service:
        abort(401)

    expected_key = VALID_API_KEYS.get(service)
    if not expected_key:
        abort(401)

    # Constant-time comparison prevents timing attacks
    if not hmac.compare_digest(api_key, expected_key):
        abort(401)`,
    filename: "api_auth",
    impact: `<div class="impact-highlight"><strong>Exploitability:</strong> Medium. Requires statistical analysis of response times, but tools exist (e.g., timing_attack gem). <strong>Business impact:</strong> Token/password extraction character by character. API key compromise. Bypasses rate limiting since each request looks legitimate.</div>`,
    prevention: `<div class="prevention-item"><strong>Test:</strong> Measure response time variance between correct prefix + wrong suffix vs. entirely wrong value. Use constant-time comparison.</div><div class="prevention-item"><strong>Prevention at scale:</strong> Lint for == or === on secrets/tokens. Require hmac.compare_digest (Python), secure_compare (Ruby), timingSafeEqual (Node.js) for all secret comparisons.</div>`,
  },

  {
    id: "d04_05",
    day: 4,
    order: 5,
    title: "Remember Me Cookie",
    language: "javascript",
    difficulty: 3,
    category: "session",
    code: `const express = require('express');
const router = express.Router();
const { User } = require('../models');

router.post('/login', async (req, res) => {
  const { email, password, remember_me } = req.body;

  const user = await User.findByEmail(email);
  if (!user || !await user.checkPassword(password)) {
    return res.status(401).json({ error: 'Invalid credentials' });
  }

  // Set session
  req.session.userId = user.id;

  if (remember_me) {
    // Create a persistent cookie so user stays logged in
    const token = Buffer.from(
      JSON.stringify({ userId: user.id, email: user.email })
    ).toString('base64');

    res.cookie('remember_token', token, {
      maxAge: 30 * 24 * 60 * 60 * 1000, // 30 days
      httpOnly: true,
      path: '/'
    });
  }

  res.json({ status: 'logged in' });
});

module.exports = router;`,
    vulnerableLine: 18,
    options: [
      { text: "Insecure Remember-Me Token (predictable, no signature)", correct: true },
      { text: "Missing HTTPS (Secure flag)", correct: false },
      { text: "Session Fixation", correct: false },
      { text: "No vulnerability present", correct: false }
    ],
    explanation: "The remember-me token is just a base64 encoding of the user ID and email. Base64 is encoding, NOT encryption — anyone can decode it and forge a token for any user. The token should be a cryptographically random value stored in the database, or a signed/encrypted token.",
    inputTrace: "user.id + user.email → JSON.stringify → base64 → cookie — the 'token' is trivially forgeable from public information",
    trap: "The token looks like an opaque string in the cookie, and httpOnly is set (which is good). But base64 is not cryptography — it's just encoding. Knowing a user's ID and email (often public) lets you create a valid remember-me token for their account.",
    fix: `const crypto = require('crypto');
const { RememberToken } = require('../models');

if (remember_me) {
  // Generate a cryptographically random token
  const token = crypto.randomBytes(32).toString('hex');
  const tokenHash = crypto.createHash('sha256').update(token).digest('hex');

  // Store the hash in the database (not the token itself)
  await RememberToken.create({
    userId: user.id,
    tokenHash: tokenHash,
    expiresAt: new Date(Date.now() + 30 * 24 * 60 * 60 * 1000)
  });

  res.cookie('remember_token', token, {
    maxAge: 30 * 24 * 60 * 60 * 1000,
    httpOnly: true,
    secure: true,  // require HTTPS
    sameSite: 'lax',
    path: '/'
  });
}`,
    filename: "login_routes",
    impact: `<div class="impact-highlight"><strong>Exploitability:</strong> Medium-High. Session fixation and token leakage require specific attack vectors but are well-documented. <strong>Business impact:</strong> Account takeover without knowing the password. Particularly dangerous for privileged accounts (admin, finance).</div>`,
    prevention: `<div class="prevention-item"><strong>Test:</strong> Verify session IDs regenerate after login. Test that logout invalidates the token server-side. Check cookie flags (HttpOnly, Secure, SameSite).</div><div class="prevention-item"><strong>Prevention at scale:</strong> Use framework session management (don't build your own). Security headers middleware. Automated checks for cookie attributes in CI.</div>`,
  },

  {
    id: "d04_06",
    day: 4,
    order: 6,
    title: "Login Rate Limiter",
    language: "ruby",
    difficulty: 3,
    category: "broken-auth",
    code: `class AuthController < ApplicationController
  def login
    email = params[:email]
    password = params[:password]

    # Rate limiting: max 5 attempts per email
    attempts_key = "login_attempts:#{email}"
    attempts = Rails.cache.read(attempts_key) || 0

    if attempts >= 5
      render json: { error: "Too many attempts. Try again later." }, status: 429
      return
    end

    user = User.find_by(email: email)

    if user && user.authenticate(password)
      Rails.cache.delete(attempts_key)
      session[:user_id] = user.id
      render json: { status: "logged in" }
    else
      Rails.cache.write(attempts_key, attempts + 1, expires_in: 15.minutes)
      render json: { error: "Invalid credentials" }, status: 401
    end
  end
end`,
    vulnerableLine: 7,
    options: [
      { text: "Rate limit bypass via email variation", correct: true },
      { text: "Missing CSRF Protection", correct: false },
      { text: "Timing Attack", correct: false },
      { text: "No vulnerability present", correct: false }
    ],
    explanation: "The rate limit key is based on the email parameter as-is. An attacker can bypass the rate limit by varying the email format: 'admin@co.com', 'Admin@co.com', 'admin@CO.com', 'admin+tag@co.com' — each produces a different cache key but may authenticate to the same account. The rate limiter should normalize the email or rate-limit by IP.",
    inputTrace: "params[:email] → cache key \"login_attempts:#{email}\" → rate limit check — the raw email string IS the rate limit identifier",
    trap: "The rate limiting logic looks correct: count attempts per email, block after 5. But the key uses the email verbatim. Email addresses are case-insensitive (per RFC 5321), so the same account can be targeted with many different cache keys.",
    fix: `def login
  email = params[:email].to_s.strip.downcase
  password = params[:password]

  # Rate limit by normalized email AND by IP
  email_key = "login_attempts:email:#{email}"
  ip_key = "login_attempts:ip:#{request.remote_ip}"

  email_attempts = Rails.cache.read(email_key) || 0
  ip_attempts = Rails.cache.read(ip_key) || 0

  if email_attempts >= 5 || ip_attempts >= 20
    render json: { error: "Too many attempts" }, status: 429
    return
  end

  user = User.find_by(email: email)

  if user && user.authenticate(password)
    Rails.cache.delete(email_key)
    session[:user_id] = user.id
    render json: { status: "logged in" }
  else
    Rails.cache.write(email_key, email_attempts + 1, expires_in: 15.minutes)
    Rails.cache.write(ip_key, ip_attempts + 1, expires_in: 15.minutes)
    render json: { error: "Invalid credentials" }, status: 401
  end
end`,
    filename: "auth_controller",
    impact: `<div class="impact-highlight"><strong>Exploitability:</strong> Varies. Weak password storage is exploited post-breach; broken token validation is exploitable directly. <strong>Business impact:</strong> Mass account takeover if password hashes are weak. Credential stuffing amplified. Regulatory breach notification requirements triggered.</div>`,
    prevention: `<div class="prevention-item"><strong>Test:</strong> Verify password hashing uses bcrypt/argon2 (not MD5/SHA). Test that expired/invalid tokens are rejected. Test brute-force lockout.</div><div class="prevention-item"><strong>Prevention at scale:</strong> Centralize authentication in a shared library. Require MFA for sensitive operations. Automated credential scanning in CI (detect plaintext passwords).</div>`,
  },

  {
    id: "d04_07",
    day: 4,
    order: 7,
    title: "OAuth Callback Handler",
    language: "python",
    difficulty: 3,
    category: "broken-auth",
    code: `from flask import Flask, request, redirect, session
import requests

app = Flask(__name__)

OAUTH_CLIENT_ID = "app_123"
OAUTH_CLIENT_SECRET = "secret_456"
OAUTH_TOKEN_URL = "https://auth.provider.com/oauth/token"

@app.route('/auth/callback')
def oauth_callback():
    """Handle the OAuth2 callback after user authorization."""
    code = request.args.get('code')
    state = request.args.get('state')

    # Exchange code for token
    resp = requests.post(OAUTH_TOKEN_URL, data={
        'grant_type': 'authorization_code',
        'code': code,
        'client_id': OAUTH_CLIENT_ID,
        'client_secret': OAUTH_CLIENT_SECRET,
        'redirect_uri': request.url_root + 'auth/callback'
    })

    token_data = resp.json()
    user_info = fetch_user_info(token_data['access_token'])

    session['user_id'] = user_info['id']
    session['user_email'] = user_info['email']

    return redirect(request.args.get('next', '/dashboard'))`,
    vulnerableLine: 14,
    options: [
      { text: "Missing CSRF protection (OAuth state not validated)", correct: true },
      { text: "Open Redirect via 'next' parameter", correct: false },
      { text: "Hardcoded OAuth Secret", correct: false },
      { text: "No vulnerability present", correct: false }
    ],
    explanation: "The OAuth 'state' parameter is received but NEVER validated against the value stored in the session. The state parameter prevents CSRF attacks on the OAuth flow — without verification, an attacker can initiate an OAuth flow with their own account and trick a victim into completing it, linking the attacker's identity to the victim's session. Note: the 'next' redirect is also concerning but the CSRF via missing state validation is the primary vulnerability.",
    inputTrace: "request.args['state'] → (unused) — the state parameter is extracted but never compared to session['oauth_state']",
    trap: "The state parameter is extracted from the request (line 14), which makes it look like it's being handled. But it's never compared to anything — it's read and discarded. The variable exists, giving the illusion of validation without actual checking.",
    fix: `@app.route('/auth/callback')
def oauth_callback():
    code = request.args.get('code')
    state = request.args.get('state')

    # Validate state to prevent CSRF
    if not state or state != session.pop('oauth_state', None):
        abort(403, 'Invalid state parameter')

    resp = requests.post(OAUTH_TOKEN_URL, data={
        'grant_type': 'authorization_code',
        'code': code,
        'client_id': OAUTH_CLIENT_ID,
        'client_secret': OAUTH_CLIENT_SECRET,
        'redirect_uri': request.url_root + 'auth/callback'
    })

    token_data = resp.json()
    user_info = fetch_user_info(token_data['access_token'])

    session['user_id'] = user_info['id']
    session['user_email'] = user_info['email']

    # Validate redirect target
    next_url = request.args.get('next', '/dashboard')
    if not next_url.startswith('/'):
        next_url = '/dashboard'
    return redirect(next_url)`,
    filename: "oauth_callback",
    impact: `<div class="impact-highlight"><strong>Exploitability:</strong> Varies. Weak password storage is exploited post-breach; broken token validation is exploitable directly. <strong>Business impact:</strong> Mass account takeover if password hashes are weak. Credential stuffing amplified. Regulatory breach notification requirements triggered.</div>`,
    prevention: `<div class="prevention-item"><strong>Test:</strong> Verify password hashing uses bcrypt/argon2 (not MD5/SHA). Test that expired/invalid tokens are rejected. Test brute-force lockout.</div><div class="prevention-item"><strong>Prevention at scale:</strong> Centralize authentication in a shared library. Require MFA for sensitive operations. Automated credential scanning in CI (detect plaintext passwords).</div>`,
  },

  // ============================================================
];
