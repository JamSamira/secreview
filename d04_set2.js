const CHALLENGES_D04_SET2 = [
  {
    id: "d04_08",
    day: 4,
    order: 8,
    title: "Password Reset via Email",
    language: "python",
    difficulty: 1,
    category: "authentication",
    code: `from flask import Flask, request, jsonify
import hashlib
import time

app = Flask(__name__)

@app.route('/api/forgot-password', methods=['POST'])
def forgot_password():
    email = request.json.get('email')
    user = User.query.filter_by(email=email).first()

    if not user:
        return jsonify({"message": "If the email exists, a reset link was sent"}), 200

    # Generate reset token
    token = hashlib.md5(
        f"{user.email}{int(time.time())}".encode()
    ).hexdigest()

    user.reset_token = token
    user.reset_expires = time.time() + 3600
    db.session.commit()

    send_email(user.email, f"Reset link: https://app.com/reset?token={token}")
    return jsonify({"message": "If the email exists, a reset link was sent"}), 200`,
    vulnerableLine: 16,
    options: [
      { text: "Predictable reset token generated from email and timestamp via MD5", correct: true },
      { text: "User enumeration via different response for missing emails", correct: false },
      { text: "Missing rate limiting on password reset", correct: false },
      { text: "Token sent over HTTP instead of HTTPS", correct: false }
    ],
    explanation: "The reset token is an MD5 hash of the user's email concatenated with the current Unix timestamp (seconds). An attacker who knows the email and approximate time of the request can brute-force the token by trying MD5(email + timestamp) for a window of seconds around the request time. MD5 is fast enough to try thousands of timestamps instantly.",
    inputTrace: "user.email + time.time() -> MD5 hash -> reset token -> emailed link — attacker knows the email and can guess the timestamp",
    trap: "The developer did several things right: consistent response messages (no user enumeration), token expiry, and email-only delivery. These good practices mask the fundamental flaw — the token's input space is tiny (email is known, timestamp is guessable to within seconds).",
    fix: `import secrets

@app.route('/api/forgot-password', methods=['POST'])
def forgot_password():
    email = request.json.get('email')
    user = User.query.filter_by(email=email).first()

    if not user:
        return jsonify({"message": "If the email exists, a reset link was sent"}), 200

    # Cryptographically secure random token
    token = secrets.token_urlsafe(32)

    user.reset_token = hashlib.sha256(token.encode()).hexdigest()
    user.reset_expires = time.time() + 3600
    db.session.commit()

    send_email(user.email, f"Reset link: https://app.com/reset?token={token}")
    return jsonify({"message": "If the email exists, a reset link was sent"}), 200`,
    filename: "forgot_password",
    impact: `<div class="impact-highlight"><strong>Exploitability:</strong> High — attacker needs only the victim's email and approximate request time. MD5 computes billions of hashes per second. <strong>Business impact:</strong> Account takeover of any user by predicting their password reset token.</div>`,
    prevention: `<div class="prevention-item"><strong>Test:</strong> Request two resets one second apart and check if tokens are sequential/predictable. Verify the token has sufficient entropy (at least 128 bits).</div><div class="prevention-item"><strong>Prevention at scale:</strong> Use secrets.token_urlsafe() or os.urandom() for token generation. Store only the hash of the token in the DB. SAST rules should flag MD5 or SHA1 with time-based inputs for security tokens.</div>`,
  },

  {
    id: "d04_09",
    day: 4,
    order: 9,
    title: "JWT Token Verification",
    language: "javascript",
    difficulty: 2,
    category: "authentication",
    code: `const express = require('express');
const jwt = require('jsonwebtoken');
const router = express.Router();

const JWT_SECRET = process.env.JWT_SECRET;

function authenticateToken(req, res, next) {
  const authHeader = req.headers['authorization'];
  const token = authHeader && authHeader.split(' ')[1];

  if (!token) return res.sendStatus(401);

  const decoded = jwt.decode(token);

  if (!decoded) return res.sendStatus(401);
  if (decoded.exp < Date.now() / 1000) return res.sendStatus(401);

  req.user = decoded;
  next();
}

router.get('/api/me', authenticateToken, (req, res) => {
  res.json({ user: req.user });
});

module.exports = router;`,
    vulnerableLine: 13,
    options: [
      { text: "JWT signature not verified — jwt.decode() used instead of jwt.verify()", correct: true },
      { text: "JWT secret exposed in environment variable", correct: false },
      { text: "Missing token refresh mechanism", correct: false },
      { text: "Authorization header parsing vulnerability", correct: false }
    ],
    explanation: "jwt.decode() only decodes the JWT payload without verifying the signature. An attacker can forge any JWT (changing user ID, role, etc.) and it will be accepted as valid. jwt.verify() must be used to validate the cryptographic signature against the secret. The manual expiry check is correct but meaningless if the token itself is forged.",
    inputTrace: "Authorization header -> split -> jwt.decode() (no signature check) -> req.user = decoded (forged claims accepted)",
    trap: "The code looks thorough: it checks for the token's presence, parses the Authorization header correctly, checks expiry, and uses an environment variable for the secret. The function name is even authenticateToken. But jwt.decode vs jwt.verify is a single-word difference that removes all authentication.",
    fix: `function authenticateToken(req, res, next) {
  const authHeader = req.headers['authorization'];
  const token = authHeader && authHeader.split(' ')[1];

  if (!token) return res.sendStatus(401);

  try {
    const decoded = jwt.verify(token, JWT_SECRET);
    req.user = decoded;
    next();
  } catch (err) {
    return res.sendStatus(401);
  }
}`,
    filename: "jwt_auth",
    impact: `<div class="impact-highlight"><strong>Exploitability:</strong> Trivial — forge a JWT at jwt.io with any claims (admin role, any user ID). No secret needed. <strong>Business impact:</strong> Complete authentication bypass. Any user can impersonate any other user, including admins.</div>`,
    prevention: `<div class="prevention-item"><strong>Test:</strong> Craft a JWT with an invalid signature and verify it's rejected. Change the payload of a valid JWT and verify re-signing with a wrong secret fails.</div><div class="prevention-item"><strong>Prevention at scale:</strong> Always use jwt.verify() with the secret/public key. SAST rules should flag jwt.decode() used in authentication flows. Consider using a JWT middleware library that handles verification by default.</div>`,
  },

  {
    id: "d04_10",
    day: 4,
    order: 10,
    title: "Session Cookie Configuration",
    language: "ruby",
    difficulty: 1,
    category: "session-management",
    code: `class ApplicationController < ActionController::Base
  before_action :authenticate_user!

  private

  def authenticate_user!
    unless session[:user_id]
      redirect_to login_path
      return
    end
    @current_user = User.find_by(id: session[:user_id])
  end
end

# config/initializers/session_store.rb
Rails.application.config.session_store :cookie_store,
  key: '_myapp_session',
  expire_after: nil,
  secure: false,
  httponly: false,
  same_site: :none`,
    vulnerableLine: 20,
    options: [
      { text: "Insecure session config — httponly:false allows JS access, secure:false allows HTTP, same_site:none enables CSRF", correct: true },
      { text: "Session fixation — no session regeneration after login", correct: false },
      { text: "Missing CSRF token verification", correct: false },
      { text: "No vulnerability — Rails sessions are encrypted by default", correct: false }
    ],
    explanation: "Three compounding misconfigurations: httponly:false lets JavaScript read the session cookie (XSS -> session theft), secure:false sends the cookie over HTTP (network sniffing), and same_site:none with no secure flag allows cross-site request inclusion. Additionally, expire_after:nil means sessions never expire, extending the attack window indefinitely.",
    inputTrace: "Session cookie -> httponly:false (accessible to document.cookie) + secure:false (sent over HTTP) + same_site:none (sent in cross-site requests)",
    trap: "Rails encrypts session cookies by default, which provides confidentiality. But encryption doesn't prevent theft — a stolen encrypted cookie is still a valid session token. The cookie attributes control when and how the browser sends the cookie, which encryption doesn't address.",
    fix: `Rails.application.config.session_store :cookie_store,
  key: '_myapp_session',
  expire_after: 24.hours,
  secure: Rails.env.production?,
  httponly: true,
  same_site: :lax`,
    filename: "session_store",
    impact: `<div class="impact-highlight"><strong>Exploitability:</strong> Any XSS vulnerability now escalates to session hijacking via document.cookie. Network attackers on shared WiFi can sniff session cookies. <strong>Business impact:</strong> Mass session theft, permanent sessions never expire, CSRF attacks bypass same-site protection.</div>`,
    prevention: `<div class="prevention-item"><strong>Test:</strong> Check document.cookie in the browser console — session cookies should not appear. Verify cookies have Secure and HttpOnly flags in the Set-Cookie header.</div><div class="prevention-item"><strong>Prevention at scale:</strong> Enforce secure cookie defaults in a shared base configuration. Scan Set-Cookie headers in integration tests. Use security headers scanning tools in CI.</div>`,
  },

  {
    id: "d04_11",
    day: 4,
    order: 11,
    title: "Two-Factor Verification",
    language: "python",
    difficulty: 2,
    category: "authentication",
    code: `from flask import Flask, request, jsonify, session
import pyotp

app = Flask(__name__)

@app.route('/api/login', methods=['POST'])
def login():
    email = request.json.get('email')
    password = request.json.get('password')

    user = authenticate(email, password)
    if not user:
        return jsonify({"error": "Invalid credentials"}), 401

    if user.totp_enabled:
        session['pending_2fa_user'] = user.id
        return jsonify({"requires_2fa": True}), 200

    session['user_id'] = user.id
    return jsonify({"user": user.to_dict()}), 200

@app.route('/api/verify-2fa', methods=['POST'])
def verify_2fa():
    user_id = session.get('pending_2fa_user')
    code = request.json.get('code')

    user = User.query.get(user_id)
    totp = pyotp.TOTP(user.totp_secret)

    if totp.verify(code):
        session['user_id'] = user.id
        return jsonify({"user": user.to_dict()}), 200

    return jsonify({"error": "Invalid code"}), 401`,
    vulnerableLine: 31,
    options: [
      { text: "2FA bypass — no rate limiting or lockout on TOTP code attempts", correct: true },
      { text: "Session fixation in the login flow", correct: false },
      { text: "TOTP secret exposure in the response", correct: false },
      { text: "No vulnerability — TOTP is properly verified", correct: false }
    ],
    explanation: "TOTP codes are 6 digits (000000-999999). Without rate limiting or lockout, an attacker who has stolen the password can brute-force all million codes in the 30-second TOTP window. At 100 requests/second, that's about 3 hours — but each code is valid for 30 seconds, so only ~1 million attempts are needed total. The pending_2fa_user session also never expires.",
    inputTrace: "Stolen password -> session['pending_2fa_user'] set (no expiry) -> unlimited POST /verify-2fa attempts -> 6-digit brute force",
    trap: "The 2FA implementation looks correct — TOTP library is used properly, the flow separates password and 2FA verification, session state tracks the pending user. But without rate limiting, the 6-digit code space is brute-forceable. The session persistence means the attacker has unlimited time.",
    fix: `@app.route('/api/verify-2fa', methods=['POST'])
def verify_2fa():
    user_id = session.get('pending_2fa_user')
    if not user_id:
        return jsonify({"error": "No pending 2FA"}), 400

    # Check if 2FA session has expired (5 minutes)
    pending_at = session.get('pending_2fa_at', 0)
    if time.time() - pending_at > 300:
        session.pop('pending_2fa_user', None)
        return jsonify({"error": "2FA session expired"}), 401

    # Rate limit: max 5 attempts
    attempts = session.get('2fa_attempts', 0)
    if attempts >= 5:
        session.pop('pending_2fa_user', None)
        return jsonify({"error": "Too many attempts, login again"}), 429

    session['2fa_attempts'] = attempts + 1
    code = request.json.get('code')
    user = User.query.get(user_id)
    totp = pyotp.TOTP(user.totp_secret)

    if totp.verify(code, valid_window=1):
        session.pop('pending_2fa_user', None)
        session.pop('2fa_attempts', None)
        session['user_id'] = user.id
        return jsonify({"user": user.to_dict()}), 200

    return jsonify({"error": "Invalid code"}), 401`,
    filename: "two_factor_auth",
    impact: `<div class="impact-highlight"><strong>Exploitability:</strong> Medium — requires stolen password first, then automated brute-force of 6-digit TOTP codes. <strong>Business impact:</strong> Complete 2FA bypass, negating the entire second factor. Targeted attacks against high-value accounts with known credentials.</div>`,
    prevention: `<div class="prevention-item"><strong>Test:</strong> Send 10+ incorrect 2FA codes rapidly and verify the account locks out or rate-limits after 3-5 attempts.</div><div class="prevention-item"><strong>Prevention at scale:</strong> Limit 2FA attempts (3-5 max), expire the pending session after 5 minutes, add exponential backoff. Consider WebAuthn/FIDO2 which is not brute-forceable.</div>`,
  },

  {
    id: "d04_12",
    day: 4,
    order: 12,
    title: "OAuth Callback Handler",
    language: "javascript",
    difficulty: 2,
    category: "authentication",
    code: `const express = require('express');
const axios = require('axios');
const router = express.Router();

router.get('/auth/callback', async (req, res) => {
  const { code, state } = req.query;

  // Exchange code for token
  const tokenRes = await axios.post('https://oauth.provider.com/token', {
    client_id: process.env.OAUTH_CLIENT_ID,
    client_secret: process.env.OAUTH_CLIENT_SECRET,
    code,
    redirect_uri: req.query.redirect_uri || 'https://myapp.com/auth/callback',
    grant_type: 'authorization_code'
  });

  const { access_token } = tokenRes.data;

  // Get user profile
  const profileRes = await axios.get('https://oauth.provider.com/userinfo', {
    headers: { Authorization: \`Bearer \${access_token}\` }
  });

  const profile = profileRes.data;
  let user = await User.findByEmail(profile.email);
  if (!user) {
    user = await User.create({ email: profile.email, name: profile.name });
  }

  req.session.userId = user.id;
  res.redirect(req.query.next || '/dashboard');
});

module.exports = router;`,
    vulnerableLine: 13,
    options: [
      { text: "OAuth misconfiguration — redirect_uri from user input enables authorization code theft", correct: true },
      { text: "Open Redirect via the next parameter", correct: false },
      { text: "CSRF — missing state parameter validation", correct: false },
      { text: "Insecure token storage in session", correct: false }
    ],
    explanation: "The redirect_uri is taken from the query string (req.query.redirect_uri) instead of being hardcoded. An attacker can set redirect_uri to their own server, and when the OAuth provider redirects back with the authorization code, the code goes to the attacker. The attacker then exchanges the stolen code for an access token. This is the classic OAuth redirect_uri manipulation attack.",
    inputTrace: "req.query.redirect_uri -> token exchange POST body -> OAuth provider sends code to attacker's redirect_uri",
    trap: "The state parameter is received but never validated (also a bug — CSRF). But the redirect_uri from user input is the more critical flaw. Many developers think the OAuth provider validates the redirect_uri, but if the provider's config allows wildcards or the check is loose, user-supplied values pass through.",
    fix: `const REDIRECT_URI = 'https://myapp.com/auth/callback';

router.get('/auth/callback', async (req, res) => {
  const { code, state } = req.query;

  // Validate state to prevent CSRF
  if (state !== req.session.oauthState) {
    return res.status(403).send('Invalid state parameter');
  }

  const tokenRes = await axios.post('https://oauth.provider.com/token', {
    client_id: process.env.OAUTH_CLIENT_ID,
    client_secret: process.env.OAUTH_CLIENT_SECRET,
    code,
    redirect_uri: REDIRECT_URI,  // Always hardcoded
    grant_type: 'authorization_code'
  });

  const { access_token } = tokenRes.data;
  const profileRes = await axios.get('https://oauth.provider.com/userinfo', {
    headers: { Authorization: \`Bearer \${access_token}\` }
  });

  const profile = profileRes.data;
  let user = await User.findByEmail(profile.email);
  if (!user) {
    user = await User.create({ email: profile.email, name: profile.name });
  }

  req.session.userId = user.id;

  // Validate redirect target
  const next = req.query.next || '/dashboard';
  if (!next.startsWith('/')) return res.redirect('/dashboard');
  res.redirect(next);
});`,
    filename: "oauth_callback",
    impact: `<div class="impact-highlight"><strong>Exploitability:</strong> Medium — attacker crafts an authorization URL with their redirect_uri, tricks the user into clicking it. <strong>Business impact:</strong> Account takeover via stolen OAuth authorization codes. Attacker gains full access to the victim's account.</div>`,
    prevention: `<div class="prevention-item"><strong>Test:</strong> Send a callback request with redirect_uri pointing to an external domain and verify the token exchange uses the hardcoded URI.</div><div class="prevention-item"><strong>Prevention at scale:</strong> Always hardcode redirect_uri in the token exchange. Validate the state parameter against the session. Register exact redirect URIs with the OAuth provider (no wildcards).</div>`,
  },

  {
    id: "d04_13",
    day: 4,
    order: 13,
    title: "Remember Me Cookie",
    language: "ruby",
    difficulty: 1,
    category: "session-management",
    code: `class SessionsController < ApplicationController
  def create
    user = User.authenticate(params[:email], params[:password])

    if user
      session[:user_id] = user.id

      if params[:remember_me] == '1'
        cookies[:remember_token] = {
          value: user.id.to_s,
          expires: 30.days.from_now
        }
      end

      redirect_to dashboard_path
    else
      flash[:error] = "Invalid credentials"
      redirect_to login_path
    end
  end

  def destroy
    session.delete(:user_id)
    cookies.delete(:remember_token)
    redirect_to login_path
  end
end`,
    vulnerableLine: 10,
    options: [
      { text: "Insecure remember-me — cookie contains the user ID directly, allowing impersonation", correct: true },
      { text: "Missing CSRF protection on the login form", correct: false },
      { text: "Password timing attack via User.authenticate", correct: false },
      { text: "Session not regenerated after login", correct: false }
    ],
    explanation: "The remember_token cookie is set to the user's database ID. An attacker can simply set remember_token=1 to impersonate the admin (user ID 1) or iterate through IDs to impersonate any user. There's no cryptographic signature, no randomness, and no server-side validation beyond the ID lookup.",
    inputTrace: "user.id.to_s -> cookies[:remember_token] = '42' — attacker sets remember_token=1 to become admin",
    trap: "The session-based login (session[:user_id]) is fine — Rails sessions are signed/encrypted. But the remember-me cookie is a plain cookie with just the user ID. It's easy to focus on the session handling and miss that the remember-me path is completely unauthenticated.",
    fix: `class SessionsController < ApplicationController
  def create
    user = User.authenticate(params[:email], params[:password])

    if user
      reset_session  # Prevent session fixation
      session[:user_id] = user.id

      if params[:remember_me] == '1'
        token = SecureRandom.urlsafe_base64(32)
        user.update!(remember_digest: BCrypt::Password.create(token))
        cookies.signed[:remember_token] = {
          value: { id: user.id, token: token },
          expires: 30.days.from_now,
          httponly: true,
          secure: Rails.env.production?
        }
      end

      redirect_to dashboard_path
    else
      flash[:error] = "Invalid credentials"
      redirect_to login_path
    end
  end
end`,
    filename: "sessions_controller",
    impact: `<div class="impact-highlight"><strong>Exploitability:</strong> Trivial — set a cookie value to any integer to impersonate that user. No tools or skills needed. <strong>Business impact:</strong> Mass account takeover. Attacker can impersonate any user by guessing sequential database IDs.</div>`,
    prevention: `<div class="prevention-item"><strong>Test:</strong> Manually set the remember_token cookie to "1" and verify you don't become the admin user.</div><div class="prevention-item"><strong>Prevention at scale:</strong> Never use predictable identifiers in cookies. Use signed/encrypted cookies (cookies.signed or cookies.encrypted in Rails) with a random token. Store a hash of the token server-side.</div>`,
  },

  {
    id: "d04_14",
    day: 4,
    order: 14,
    title: "API Key Authentication",
    language: "python",
    difficulty: 2,
    category: "authentication",
    code: `from flask import Flask, request, jsonify, g
import logging

app = Flask(__name__)
logger = logging.getLogger(__name__)

def require_api_key(f):
    def decorated(*args, **kwargs):
        api_key = request.headers.get('X-API-Key')

        if not api_key:
            return jsonify({"error": "API key required"}), 401

        user = User.query.filter_by(api_key=api_key).first()

        if not user:
            logger.warning(f"Failed auth attempt with key: {api_key}")
            return jsonify({"error": "Invalid API key"}), 401

        if not user.is_active:
            return jsonify({"error": "Account disabled"}), 403

        g.current_user = user
        return f(*args, **kwargs)
    return decorated

@app.route('/api/data')
@require_api_key
def get_data():
    return jsonify({"data": "sensitive information"})`,
    vulnerableLine: 17,
    options: [
      { text: "API key logged in plaintext on failed authentication — secrets in logs", correct: true },
      { text: "API key compared without constant-time comparison (timing attack)", correct: false },
      { text: "Missing rate limiting on authentication", correct: false },
      { text: "API key transmitted in header instead of OAuth token", correct: false }
    ],
    explanation: "On failed authentication, the actual API key is logged in plaintext: logger.warning(f'Failed auth attempt with key: {api_key}'). Log files are often stored with less protection than databases, shared across services, sent to centralized logging platforms (Splunk, ELK, Datadog), and retained for months. Anyone with log access can harvest API keys.",
    inputTrace: "X-API-Key header -> api_key variable -> f-string in logger.warning() -> log file/aggregator — secret in persistent logs",
    trap: "Logging failed auth attempts is a security best practice for detecting brute-force attacks. The trap is that the developer logged the actual key value instead of a masked version. Good intent (audit logging) with dangerous execution (secret in logs).",
    fix: `def require_api_key(f):
    def decorated(*args, **kwargs):
        api_key = request.headers.get('X-API-Key')

        if not api_key:
            return jsonify({"error": "API key required"}), 401

        user = User.query.filter_by(api_key=api_key).first()

        if not user:
            # Log only a prefix for debugging, never the full key
            masked = api_key[:4] + '...' if len(api_key) > 4 else '***'
            logger.warning(f"Failed auth attempt with key prefix: {masked} from {request.remote_addr}")
            return jsonify({"error": "Invalid API key"}), 401

        if not user.is_active:
            return jsonify({"error": "Account disabled"}), 403

        g.current_user = user
        return f(*args, **kwargs)
    return decorated`,
    filename: "api_key_auth",
    impact: `<div class="impact-highlight"><strong>Exploitability:</strong> Low direct — requires access to log files or log aggregation platform. But log access is often broader than DB access. <strong>Business impact:</strong> Mass API key exposure. Every failed attempt (including typos by legitimate users) leaks a valid key into logs that may be accessible to operations staff, log aggregators, or backup systems.</div>`,
    prevention: `<div class="prevention-item"><strong>Test:</strong> Trigger a failed auth attempt and search the logs for the full API key. It should not appear.</div><div class="prevention-item"><strong>Prevention at scale:</strong> Never log secrets (API keys, passwords, tokens). Log only masked prefixes or hashes. Use structured logging with a secret-scrubbing middleware. SAST rules should flag logging statements that reference auth headers.</div>`,
  },
];
