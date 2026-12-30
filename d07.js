const CHALLENGES_D07 = [
  // Day 7: Crypto & Secrets
  // ============================================================

  {
    id: "d07_01",
    day: 7,
    order: 1,
    title: "Password Hashing Service",
    language: "python",
    difficulty: 2,
    category: "weak-crypto",
    code: `import hashlib
from models import db, User

class AuthService:
    @staticmethod
    def register(email, password):
        """Register a new user with hashed password."""
        salt = email  # Use email as salt for uniqueness
        password_hash = hashlib.sha256(
            (salt + password).encode()
        ).hexdigest()

        user = User(email=email, password_hash=password_hash)
        db.session.add(user)
        db.session.commit()
        return user

    @staticmethod
    def verify(email, password):
        user = User.query.filter_by(email=email).first()
        if not user:
            return None

        salt = email
        password_hash = hashlib.sha256(
            (salt + password).encode()
        ).hexdigest()

        if password_hash == user.password_hash:
            return user
        return None`,
    vulnerableLine: 9,
    options: [
      { text: "Weak Password Hashing (fast hash, predictable salt)", correct: true },
      { text: "Timing Attack on comparison", correct: false },
      { text: "SQL Injection", correct: false },
      { text: "No vulnerability present", correct: false }
    ],
    explanation: "Three problems: (1) SHA-256 is a fast hash, not designed for passwords — GPUs can compute billions per second. (2) The email is used as the salt, which is predictable and known to attackers, reducing the salt's effectiveness. (3) The same email+password always produces the same hash (no random salt). Use bcrypt/scrypt/Argon2 with random salts.",
    inputTrace: "password → sha256(email + password) → password_hash — fast hash with a predictable salt (the user's own email)",
    trap: "There IS a salt (the email), and the code DOES hash the password. It even has separate register/verify methods. This looks like someone who tried to implement security. But using a fast hash with a predictable salt is barely better than no hashing at all.",
    fix: `from werkzeug.security import generate_password_hash, check_password_hash

class AuthService:
    @staticmethod
    def register(email, password):
        # bcrypt with random salt (default method)
        password_hash = generate_password_hash(password)
        user = User(email=email, password_hash=password_hash)
        db.session.add(user)
        db.session.commit()
        return user

    @staticmethod
    def verify(email, password):
        user = User.query.filter_by(email=email).first()
        if not user:
            return None
        if check_password_hash(user.password_hash, password):
            return user
        return None`,
    filename: "auth_service",
    impact: `<div class="impact-highlight"><strong>Exploitability:</strong> Medium. Requires intercepted ciphertext or hashes, but weak algorithms (MD5, SHA1, DES) have known attacks and rainbow tables. <strong>Business impact:</strong> Password database compromise, forged signatures, decrypted sensitive data. Compliance failures (PCI-DSS requires strong crypto).</div>`,
    prevention: `<div class="prevention-item"><strong>Test:</strong> Assert hashing uses bcrypt/argon2/scrypt (not MD5/SHA1/SHA256 for passwords). Assert encryption uses AES-256-GCM or ChaCha20. Check key lengths.</div><div class="prevention-item"><strong>Prevention at scale:</strong> Centralized crypto library that only exposes safe primitives. Ban weak algorithms via linter rules. Rotate keys on a schedule.</div>`,
  },

  {
    id: "d07_02",
    day: 7,
    order: 2,
    title: "API Token Generator",
    language: "javascript",
    difficulty: 3,
    category: "weak-random",
    code: `const express = require('express');
const router = express.Router();
const { User, ApiToken } = require('../models');
const { authenticate } = require('../middleware/auth');

router.post('/api/tokens', authenticate, async (req, res) => {
  const { name } = req.body;

  // Generate a unique API token
  const token = 'tok_' + generateToken(32);

  const apiToken = await ApiToken.create({
    userId: req.user.id,
    name: name,
    token: token,
    createdAt: new Date()
  });

  // Show the token only on creation
  res.json({ id: apiToken.id, name: name, token: token });
});

function generateToken(length) {
  const chars = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789';
  let result = '';
  for (let i = 0; i < length; i++) {
    result += chars.charAt(Math.floor(Math.random() * chars.length));
  }
  return result;
}

module.exports = router;`,
    vulnerableLine: 27,
    options: [
      { text: "Weak Random Number Generator (Math.random)", correct: true },
      { text: "Token stored in plaintext", correct: false },
      { text: "Missing rate limiting", correct: false },
      { text: "No vulnerability present", correct: false }
    ],
    explanation: "Math.random() is NOT cryptographically secure — it uses a PRNG that can be predicted if the attacker can observe some outputs. API tokens must be generated with crypto.randomBytes() or crypto.getRandomValues(). An attacker who obtains a few tokens could predict future ones.",
    inputTrace: "Math.random() → chars selection → token string — the token's randomness comes from a predictable PRNG",
    trap: "The token looks random — 32 characters from a 62-character alphabet. The code is clean, the token format is professional ('tok_' prefix). But Math.random() is designed for games and UI, not security. The output is deterministic given the seed state.",
    fix: `const crypto = require('crypto');

function generateToken(length) {
  return crypto.randomBytes(length).toString('hex');
}`,
    filename: "token_routes",
    impact: `<div class="impact-highlight"><strong>Exploitability:</strong> Medium-High. Predictable tokens can be brute-forced or computed from known state. <strong>Business impact:</strong> Password reset token prediction (account takeover), CSRF token prediction (action forgery), session ID prediction. Math.random() in Node.js is seeded from a predictable state.</div>`,
    prevention: `<div class="prevention-item"><strong>Test:</strong> Verify security-sensitive random values use secrets module (Python), SecureRandom (Ruby), or crypto.randomBytes (Node.js). Check PRNG seeding.</div><div class="prevention-item"><strong>Prevention at scale:</strong> Lint for Math.random(), random.random(), rand() in security contexts. Provide a secure-random wrapper library. Automated check that tokens have sufficient entropy.</div>`,
  },

  {
    id: "d07_03",
    day: 7,
    order: 3,
    title: "Configuration Encryption",
    language: "ruby",
    difficulty: 3,
    category: "weak-crypto",
    code: `require 'openssl'
require 'base64'

class ConfigEncryptor
  ALGORITHM = 'aes-128-ecb'

  def initialize(key)
    @key = Digest::MD5.digest(key)
  end

  def encrypt(plaintext)
    cipher = OpenSSL::Cipher.new(ALGORITHM)
    cipher.encrypt
    cipher.key = @key
    encrypted = cipher.update(plaintext) + cipher.final
    Base64.strict_encode64(encrypted)
  end

  def decrypt(ciphertext)
    cipher = OpenSSL::Cipher.new(ALGORITHM)
    cipher.decrypt
    cipher.key = @key
    cipher.update(Base64.strict_decode64(ciphertext)) + cipher.final
  end
end

# Usage:
# encryptor = ConfigEncryptor.new(ENV['ENCRYPTION_KEY'])
# encrypted = encryptor.encrypt(database_password)`,
    vulnerableLine: 5,
    options: [
      { text: "Weak Encryption (ECB mode, no IV)", correct: true },
      { text: "Hardcoded Encryption Key", correct: false },
      { text: "Base64 is not encryption", correct: false },
      { text: "No vulnerability present", correct: false }
    ],
    explanation: "AES-ECB (Electronic Codebook) mode encrypts each 16-byte block independently with the same key. Identical plaintext blocks produce identical ciphertext blocks, leaking patterns. Additionally, there's no IV (Initialization Vector), no authentication (no HMAC/GCM), and MD5 is used to derive the key. Use AES-256-GCM which provides encryption + authentication + requires an IV.",
    inputTrace: "plaintext → AES-128-ECB (no IV, no auth) → ciphertext — identical inputs always produce identical outputs, leaking patterns",
    trap: "The code uses OpenSSL and AES, which sounds strong. The class is well-structured with encrypt/decrypt methods. But ECB mode is fundamentally broken for most uses — it's the 'none' of AES modes. The famous ECB penguin image demonstrates why: patterns in plaintext survive encryption.",
    fix: `class ConfigEncryptor
  ALGORITHM = 'aes-256-gcm'

  def initialize(key)
    @key = Digest::SHA256.digest(key)  # 256-bit key
  end

  def encrypt(plaintext)
    cipher = OpenSSL::Cipher.new(ALGORITHM)
    cipher.encrypt
    cipher.key = @key
    iv = cipher.random_iv  # unique per encryption
    cipher.auth_data = ""

    encrypted = cipher.update(plaintext) + cipher.final
    tag = cipher.auth_tag

    # Store IV + tag + ciphertext
    Base64.strict_encode64(iv + tag + encrypted)
  end
end`,
    filename: "config_encryptor",
    impact: `<div class="impact-highlight"><strong>Exploitability:</strong> Medium. Requires intercepted ciphertext or hashes, but weak algorithms (MD5, SHA1, DES) have known attacks and rainbow tables. <strong>Business impact:</strong> Password database compromise, forged signatures, decrypted sensitive data. Compliance failures (PCI-DSS requires strong crypto).</div>`,
    prevention: `<div class="prevention-item"><strong>Test:</strong> Assert hashing uses bcrypt/argon2/scrypt (not MD5/SHA1/SHA256 for passwords). Assert encryption uses AES-256-GCM or ChaCha20. Check key lengths.</div><div class="prevention-item"><strong>Prevention at scale:</strong> Centralized crypto library that only exposes safe primitives. Ban weak algorithms via linter rules. Rotate keys on a schedule.</div>`,
  },

  {
    id: "d07_04",
    day: 7,
    order: 4,
    title: "Invitation Token System",
    language: "python",
    difficulty: 3,
    category: "weak-random",
    code: `import random
import string
import time
from flask import Flask, request, jsonify
from models import db, Invitation

app = Flask(__name__)

@app.route('/api/invitations', methods=['POST'])
def create_invitation():
    """Create an invitation link for a new team member."""
    email = request.json.get('email')
    team_id = request.json.get('team_id')

    # Generate a unique token
    random.seed(int(time.time()))
    token = ''.join(random.choices(
        string.ascii_letters + string.digits, k=48
    ))

    invitation = Invitation(
        email=email,
        team_id=team_id,
        token=token,
        expires_at=time.time() + 86400  # 24 hours
    )
    db.session.add(invitation)
    db.session.commit()

    return jsonify({"invite_url": f"/join?token={token}"})`,
    vulnerableLine: 17,
    options: [
      { text: "Predictable Token (seeded with current timestamp)", correct: true },
      { text: "Missing Authentication", correct: false },
      { text: "Information Disclosure", correct: false },
      { text: "No vulnerability present", correct: false }
    ],
    explanation: "The random number generator is explicitly seeded with the current Unix timestamp (integer seconds). An attacker who knows approximately when an invitation was created can reproduce the seed, regenerate the same random sequence, and forge the invitation token. Using random.seed() with a predictable value defeats all randomness.",
    inputTrace: "time.time() → random.seed() → random.choices() → token — the token is fully determined by the creation timestamp",
    trap: "48 characters from a 62-character alphabet looks like plenty of entropy. The token looks random. But random.seed(int(time.time())) means there are only ~86400 possible tokens per day (one per second). An attacker can try all seeds from a time window and generate every possible token.",
    fix: `import secrets

@app.route('/api/invitations', methods=['POST'])
def create_invitation():
    email = request.json.get('email')
    team_id = request.json.get('team_id')

    # Use cryptographically secure random
    token = secrets.token_urlsafe(48)

    invitation = Invitation(
        email=email, team_id=team_id, token=token,
        expires_at=time.time() + 86400
    )
    db.session.add(invitation)
    db.session.commit()

    return jsonify({"invite_url": f"/join?token={token}"})`,
    filename: "invitations",
    impact: `<div class="impact-highlight"><strong>Exploitability:</strong> Medium-High. Predictable tokens can be brute-forced or computed from known state. <strong>Business impact:</strong> Password reset token prediction (account takeover), CSRF token prediction (action forgery), session ID prediction.</div>`,
    prevention: `<div class="prevention-item"><strong>Test:</strong> Verify security-sensitive random values use secrets module (Python), SecureRandom (Ruby), or crypto.randomBytes (Node.js). Check PRNG seeding.</div><div class="prevention-item"><strong>Prevention at scale:</strong> Lint for Math.random(), random.random(), rand() in security contexts. Provide a secure-random wrapper library.</div>`,
  },

  {
    id: "d07_05",
    day: 7,
    order: 5,
    title: "Secrets in Application Config",
    language: "javascript",
    difficulty: 2,
    category: "hardcoded-secret",
    code: `const express = require('express');
const jwt = require('jsonwebtoken');
const stripe = require('stripe');
const app = express();

// Application configuration
const config = {
  port: process.env.PORT || 3000,
  database: process.env.DATABASE_URL || 'postgres://localhost/myapp',
  jwtSecret: process.env.JWT_SECRET || 'super-secret-jwt-key-2024',
  stripeKey: process.env.STRIPE_KEY || 'stripe_secret_51ABC123DEF456',
  sessionSecret: process.env.SESSION_SECRET || 'keyboard-cat',
  debug: process.env.NODE_ENV !== 'production'
};

const stripeClient = stripe(config.stripeKey);

app.post('/api/auth/login', async (req, res) => {
  const user = await authenticate(req.body);
  if (!user) return res.status(401).json({ error: 'Invalid' });

  const token = jwt.sign({ id: user.id }, config.jwtSecret, {
    expiresIn: '24h'
  });
  res.json({ token });
});

module.exports = { app, config };`,
    vulnerableLine: 10,
    options: [
      { text: "Hardcoded Secrets in fallback values", correct: true },
      { text: "JWT Algorithm not specified", correct: false },
      { text: "Missing HTTPS", correct: false },
      { text: "No vulnerability present", correct: false }
    ],
    explanation: "The fallback values after || contain what appear to be real (or realistic) secrets: a JWT signing key, a Stripe live API key (sk_live_...), and a weak session secret. If environment variables aren't set (common in development, CI, or misconfigured deployments), these hardcoded values are used.",
    inputTrace: "Missing env var → || fallback → hardcoded secret used in production — if env vars aren't set, the code silently falls back to committed secrets",
    trap: "The pattern 'process.env.X || default' is standard and expected for port numbers and feature flags. It looks like a normal config file. But for secrets, the fallback should FAIL (throw an error), not silently use a hardcoded value.",
    fix: `function requireEnv(name) {
  const value = process.env[name];
  if (!value) {
    throw new Error(\`Missing required environment variable: \${name}\`);
  }
  return value;
}

const config = {
  port: process.env.PORT || 3000,
  database: requireEnv('DATABASE_URL'),
  jwtSecret: requireEnv('JWT_SECRET'),
  stripeKey: requireEnv('STRIPE_KEY'),
  sessionSecret: requireEnv('SESSION_SECRET'),
  debug: process.env.NODE_ENV !== 'production'
};`,
    filename: "config",
    impact: `<div class="impact-highlight"><strong>Exploitability:</strong> Critical once source code is accessible (git history, decompiled app, error pages). <strong>Business impact:</strong> Direct access to APIs, databases, cloud resources. Hardcoded AWS keys have led to six-figure cloud bills.</div>`,
    prevention: `<div class="prevention-item"><strong>Test:</strong> Scan source code and git history for high-entropy strings, known key patterns (AWS, Stripe, GitHub). Use truffleHog or gitleaks.</div><div class="prevention-item"><strong>Prevention at scale:</strong> Pre-commit hooks (detect-secrets, gitleaks). Secrets in vault/env-only. CI check that fails if secrets are found in code.</div>`,
  },

  {
    id: "d07_06",
    day: 7,
    order: 6,
    title: "Coupon Code Validation",
    language: "ruby",
    difficulty: 3,
    category: "timing-attack",
    code: `class CouponsController < ApplicationController
  before_action :authenticate_user!

  VALID_COUPONS = {
    "SAVE20" => { discount: 20, min_order: 50 },
    "VIP50" => { discount: 50, min_order: 100 },
    "PARTNER75" => { discount: 75, min_order: 200 },
  }

  def validate
    code = params[:code].to_s.upcase.strip
    coupon = VALID_COUPONS[code]

    if coupon.nil?
      render json: { valid: false, error: "Invalid coupon code" }, status: 422
    elsif params[:order_total].to_f < coupon[:min_order]
      render json: { valid: false, error: "Minimum order not met" }, status: 422
    else
      render json: {
        valid: true,
        discount: coupon[:discount],
        code: code
      }
    end
  end
end`,
    vulnerableLine: 12,
    options: [
      { text: "Coupon Enumeration via hash lookup timing", correct: true },
      { text: "Missing Rate Limiting", correct: false },
      { text: "Information Disclosure", correct: false },
      { text: "No vulnerability present", correct: false }
    ],
    explanation: "The two different error responses ('Invalid coupon' vs 'Minimum order not met') allow an attacker to determine if a code exists before knowing the minimum order amount. For high-value coupons, this lets attackers enumerate valid codes systematically.",
    inputTrace: "params[:code] → VALID_COUPONS[code] → different error messages — response content reveals whether the code exists",
    trap: "The code looks clean and the hash lookup feels safe. The real issue is that the two different error messages let an attacker distinguish between non-existent and valid-but-not-applicable coupons.",
    fix: `def validate
  code = params[:code].to_s.upcase.strip
  coupon = VALID_COUPONS[code]
  order_total = params[:order_total].to_f

  # Same error for invalid code AND unmet minimum
  if coupon.nil? || order_total < coupon[:min_order]
    render json: { valid: false, error: "Coupon cannot be applied" }, status: 422
  else
    render json: { valid: true, discount: coupon[:discount], code: code }
  end
end`,
    filename: "coupons_controller",
    impact: `<div class="impact-highlight"><strong>Exploitability:</strong> Medium. Requires statistical analysis of response times, but tools exist. <strong>Business impact:</strong> Token/password extraction character by character. API key compromise.</div>`,
    prevention: `<div class="prevention-item"><strong>Test:</strong> Measure response time variance between correct prefix + wrong suffix vs. entirely wrong value. Use constant-time comparison.</div><div class="prevention-item"><strong>Prevention at scale:</strong> Lint for == or === on secrets/tokens. Require hmac.compare_digest (Python), secure_compare (Ruby), timingSafeEqual (Node.js).</div>`,
  },

  {
    id: "d07_07",
    day: 7,
    order: 7,
    title: "Data Export Encryption",
    language: "python",
    difficulty: 3,
    category: "weak-crypto",
    code: `import base64
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.backends import default_backend
import os

class DataExporter:
    def __init__(self, key_string):
        # Derive a 16-byte key from the string
        self.key = key_string.encode()[:16].ljust(16, b'\\0')
        self.iv = b'0123456789abcdef'  # Fixed IV for consistent encryption

    def encrypt_export(self, data):
        """Encrypt sensitive data for export."""
        cipher = Cipher(
            algorithms.AES(self.key),
            modes.CBC(self.iv),
            backend=default_backend()
        )
        encryptor = cipher.encryptor()

        # PKCS7 padding
        pad_len = 16 - (len(data) % 16)
        padded = data + chr(pad_len) * pad_len

        ct = encryptor.update(padded.encode()) + encryptor.finalize()
        return base64.b64encode(ct).decode()`,
    vulnerableLine: 10,
    options: [
      { text: "Fixed IV makes encryption deterministic (same input = same output)", correct: true },
      { text: "Base64 is not encryption", correct: false },
      { text: "Missing key rotation", correct: false },
      { text: "No vulnerability present", correct: false }
    ],
    explanation: "The IV (Initialization Vector) is hardcoded as a fixed string. In CBC mode, a fixed IV means identical plaintexts produce identical ciphertexts, enabling pattern analysis. The IV should be randomly generated for each encryption and prepended to the ciphertext.",
    inputTrace: "Fixed IV b'0123456789abcdef' → AES-CBC → deterministic ciphertext — same plaintext always produces the same ciphertext, revealing patterns",
    trap: "The code uses the cryptography library (a good choice), AES encryption, CBC mode, and proper PKCS7 padding. It looks like someone who knows cryptography wrote it. But the fixed IV is a critical flaw.",
    fix: `class DataExporter:
    def __init__(self, key_bytes):
        assert len(key_bytes) == 32, "Key must be 32 bytes"
        self.key = key_bytes

    def encrypt_export(self, data):
        # Random IV for every encryption
        iv = os.urandom(16)
        cipher = Cipher(algorithms.AES(self.key), modes.CBC(iv), backend=default_backend())
        encryptor = cipher.encryptor()

        pad_len = 16 - (len(data) % 16)
        padded = data + chr(pad_len) * pad_len
        ct = encryptor.update(padded.encode()) + encryptor.finalize()

        # Prepend IV to ciphertext (IV is not secret)
        return base64.b64encode(iv + ct).decode()`,
    filename: "data_exporter",
    impact: `<div class="impact-highlight"><strong>Exploitability:</strong> Medium. Requires intercepted ciphertext or hashes, but weak algorithms have known attacks and rainbow tables. <strong>Business impact:</strong> Password database compromise, forged signatures, decrypted sensitive data.</div>`,
    prevention: `<div class="prevention-item"><strong>Test:</strong> Assert hashing uses bcrypt/argon2/scrypt. Assert encryption uses AES-256-GCM or ChaCha20. Check key lengths.</div><div class="prevention-item"><strong>Prevention at scale:</strong> Centralized crypto library that only exposes safe primitives. Ban weak algorithms via linter rules.</div>`,
  },

  // ============================================================
];
