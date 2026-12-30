const CHALLENGES_D09_SET2 = [
  {
    id: "d09_08",
    day: 9,
    order: 8,
    title: "Password Reset Token Generator",
    language: "python",
    difficulty: 1,
    category: "insecure-random",
    code: `import random
import string
import time
from flask import Flask, request, jsonify
from models import db, User, PasswordReset

app = Flask(__name__)

@app.route('/api/auth/forgot-password', methods=['POST'])
def forgot_password():
    email = request.json.get('email')
    user = User.query.filter_by(email=email).first()

    if not user:
        return jsonify({"message": "If the email exists, a reset link was sent"})

    token = ''.join(random.choices(string.ascii_letters + string.digits, k=32))

    reset = PasswordReset(user_id=user.id, token=token, expires_at=time.time() + 3600)
    db.session.add(reset)
    db.session.commit()

    send_reset_email(email, token)
    return jsonify({"message": "If the email exists, a reset link was sent"})`,
    vulnerableLine: 17,
    options: [
      { text: "Predictable reset tokens — random module uses a Mersenne Twister PRNG, not cryptographic randomness", correct: true },
      { text: "User enumeration via timing difference", correct: false },
      { text: "Token stored in plaintext in the database", correct: false },
      { text: "No vulnerability — 32-character alphanumeric tokens are strong enough", correct: false }
    ],
    explanation: "Python's random module uses the Mersenne Twister PRNG, which is deterministic and predictable. After observing ~624 outputs, an attacker can reconstruct the internal state and predict all future tokens. For security tokens, secrets.token_urlsafe() or os.urandom() must be used.",
    inputTrace: "random.choices() → Mersenne Twister PRNG → predictable token sequence — an attacker who observes tokens can predict future ones",
    trap: "32 alphanumeric characters looks like plenty of entropy. The response message is constant (no user enumeration). But the randomness source is the problem: random.choices uses math-grade randomness, not crypto-grade. Same seed = same tokens.",
    fix: `import secrets
import time
from flask import Flask, request, jsonify
from models import db, User, PasswordReset

app = Flask(__name__)

@app.route('/api/auth/forgot-password', methods=['POST'])
def forgot_password():
    email = request.json.get('email')
    user = User.query.filter_by(email=email).first()

    if not user:
        return jsonify({"message": "If the email exists, a reset link was sent"})

    token = secrets.token_urlsafe(32)

    reset = PasswordReset(user_id=user.id, token=token, expires_at=time.time() + 3600)
    db.session.add(reset)
    db.session.commit()

    send_reset_email(email, token)
    return jsonify({"message": "If the email exists, a reset link was sent"})`,
    filename: "password_reset",
    impact: `<div class="impact-highlight"><strong>Exploitability:</strong> Medium — requires observing several tokens to reconstruct the PRNG state, but tools exist (randcrack). <strong>Business impact:</strong> Account takeover for any user. Password reset tokens can be predicted, allowing an attacker to reset and access any account.</div>`,
    prevention: `<div class="prevention-item"><strong>Test:</strong> Verify the token generation uses secrets or os.urandom, not the random module.</div><div class="prevention-item"><strong>Prevention at scale:</strong> Use secrets.token_urlsafe() for all security tokens. SAST rules should flag random.choices/random.randint in security-sensitive contexts. Add a linter rule banning random for token generation.</div>`,
  },

  {
    id: "d09_09",
    day: 9,
    order: 9,
    title: "API Response Encryption",
    language: "javascript",
    difficulty: 1,
    category: "hardcoded-key",
    code: `const crypto = require('crypto');
const express = require('express');
const router = express.Router();

const ENCRYPTION_KEY = 'a1b2c3d4e5f6a7b8c9d0e1f2a3b4c5d6';
const IV = Buffer.from('1234567890abcdef');

function encryptResponse(data) {
  const cipher = crypto.createCipheriv(
    'aes-256-cbc',
    Buffer.from(ENCRYPTION_KEY),
    IV
  );
  let encrypted = cipher.update(JSON.stringify(data), 'utf8', 'hex');
  encrypted += cipher.final('hex');
  return encrypted;
}

router.get('/api/sensitive/data', auth, (req, res) => {
  const data = getSensitiveData(req.user.id);
  const encrypted = encryptResponse(data);
  res.json({ payload: encrypted });
});

module.exports = router;`,
    vulnerableLine: 5,
    options: [
      { text: "Hardcoded encryption key and static IV make the encryption trivially breakable", correct: true },
      { text: "AES-256-CBC is deprecated and should use AES-GCM", correct: false },
      { text: "Missing HMAC on the encrypted payload", correct: false },
      { text: "No vulnerability — AES-256 encryption is strong", correct: false }
    ],
    explanation: "The encryption key is hardcoded in source code — anyone with access to the codebase (every developer, CI system, source control history) can decrypt all data. The static IV means identical plaintexts produce identical ciphertexts, enabling pattern analysis. These two flaws together reduce the encryption to theater.",
    inputTrace: "ENCRYPTION_KEY in source code → same key for all encryptions; IV constant → same plaintext = same ciphertext",
    trap: "AES-256-CBC with a 32-byte key looks like proper encryption. The code uses Node's crypto module correctly in terms of API calls. But the key management is fundamentally broken — the key is a string literal committed to source control.",
    fix: `const crypto = require('crypto');
const express = require('express');
const router = express.Router();

function encryptResponse(data) {
  const key = Buffer.from(process.env.ENCRYPTION_KEY, 'hex');
  const iv = crypto.randomBytes(16);

  const cipher = crypto.createCipheriv('aes-256-gcm', key, iv);
  let encrypted = cipher.update(JSON.stringify(data), 'utf8', 'hex');
  encrypted += cipher.final('hex');
  const tag = cipher.getAuthTag().toString('hex');

  // Prepend IV and auth tag so they're available for decryption
  return iv.toString('hex') + ':' + tag + ':' + encrypted;
}

router.get('/api/sensitive/data', auth, (req, res) => {
  const data = getSensitiveData(req.user.id);
  const encrypted = encryptResponse(data);
  res.json({ payload: encrypted });
});`,
    filename: "response_encryption",
    impact: `<div class="impact-highlight"><strong>Exploitability:</strong> Trivial — the key is in the source code. Any developer, any compromised CI pipeline, any leaked repo exposes it. <strong>Business impact:</strong> All encrypted data can be decrypted by anyone with source access. This includes every past response since the key never rotates.</div>`,
    prevention: `<div class="prevention-item"><strong>Test:</strong> Verify the encryption key is loaded from environment/secrets manager, not hardcoded. Verify the IV is random per encryption.</div><div class="prevention-item"><strong>Prevention at scale:</strong> Store keys in a secrets manager (AWS KMS, HashiCorp Vault). Generate a random IV per encryption. Use AES-GCM for authenticated encryption. SAST should flag constant strings used as crypto keys. Secret scanning should catch key-shaped literals.</div>`,
  },

  {
    id: "d09_10",
    day: 9,
    order: 10,
    title: "Credit Card Tokenizer",
    language: "ruby",
    difficulty: 2,
    category: "ecb-mode",
    code: `require 'openssl'
require 'base64'

class CardTokenizer
  KEY = ENV.fetch('TOKENIZER_KEY')

  def self.tokenize(card_number)
    # Pad to 16-byte block boundary
    padded = card_number.ljust(16, '\\0')

    cipher = OpenSSL::Cipher::AES256.new(:ECB)
    cipher.encrypt
    cipher.key = KEY

    encrypted = cipher.update(padded) + cipher.final
    Base64.strict_encode64(encrypted)
  end

  def self.detokenize(token)
    cipher = OpenSSL::Cipher::AES256.new(:ECB)
    cipher.decrypt
    cipher.key = KEY

    decrypted = cipher.update(Base64.strict_decode64(token)) + cipher.final
    decrypted.delete('\\0')
  end
end`,
    vulnerableLine: 11,
    options: [
      { text: "ECB mode encrypts identical blocks to identical ciphertext, leaking card number patterns", correct: true },
      { text: "Null-byte padding is non-standard and causes decryption errors", correct: false },
      { text: "Base64 encoding weakens the encryption", correct: false },
      { text: "No vulnerability — AES-256 provides strong encryption", correct: false }
    ],
    explanation: "ECB (Electronic Codebook) mode encrypts each 16-byte block independently with the same key. Identical card number prefixes produce identical ciphertext blocks, letting an attacker group cards by BIN (bank identification number), detect duplicates, and build a codebook of token-to-card mappings over time.",
    inputTrace: "card_number → padded to 16 bytes → AES-256-ECB → identical cards = identical tokens; cards sharing a prefix share ciphertext prefix",
    trap: "AES-256 sounds strong, and the key comes from an environment variable (not hardcoded). The tokenize/detokenize pair works correctly. But ECB mode is the critical flaw — it is the one mode that must never be used for structured data.",
    fix: `require 'openssl'
require 'base64'

class CardTokenizer
  KEY = ENV.fetch('TOKENIZER_KEY')

  def self.tokenize(card_number)
    cipher = OpenSSL::Cipher::AES256.new(:GCM)
    cipher.encrypt
    cipher.key = KEY
    iv = cipher.random_iv
    cipher.auth_data = ''

    encrypted = cipher.update(card_number) + cipher.final
    tag = cipher.auth_tag

    Base64.strict_encode64(iv + tag + encrypted)
  end

  def self.detokenize(token)
    raw = Base64.strict_decode64(token)
    iv = raw[0, 12]
    tag = raw[12, 16]
    encrypted = raw[28..]

    cipher = OpenSSL::Cipher::AES256.new(:GCM)
    cipher.decrypt
    cipher.key = KEY
    cipher.iv = iv
    cipher.auth_tag = tag
    cipher.auth_data = ''

    cipher.update(encrypted) + cipher.final
  end
end`,
    filename: "card_tokenizer",
    impact: `<div class="impact-highlight"><strong>Exploitability:</strong> Medium — an attacker with access to tokens can deduce card patterns, detect duplicates, and build lookup tables. <strong>Business impact:</strong> PCI DSS violation. Card number patterns are leaked through ciphertext, enabling fraud. Identical cards always produce the same token, breaking the tokenization promise.</div>`,
    prevention: `<div class="prevention-item"><strong>Test:</strong> Tokenize the same card number twice and verify the tokens are different (they must be with random IVs).</div><div class="prevention-item"><strong>Prevention at scale:</strong> Never use ECB mode. Use GCM (authenticated encryption with random IV) or a dedicated tokenization service. SAST should flag ECB mode usage. PCI DSS audits should check cipher mode selection.</div>`,
  },

  {
    id: "d09_11",
    day: 9,
    order: 11,
    title: "Session Cookie Encryption",
    language: "python",
    difficulty: 2,
    category: "predictable-iv",
    code: `from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives import padding
import hashlib
import json
import base64
import os

SECRET_KEY = os.environ['SESSION_KEY'].encode()

def encrypt_session(session_data):
    """Encrypt session data for the cookie."""
    plaintext = json.dumps(session_data).encode()

    padder = padding.PKCS7(128).padder()
    padded = padder.update(plaintext) + padder.finalize()

    iv = hashlib.md5(plaintext).digest()

    cipher = Cipher(algorithms.AES(SECRET_KEY), modes.CBC(iv))
    encryptor = cipher.encryptor()
    ciphertext = encryptor.update(padded) + encryptor.finalize()

    return base64.b64encode(iv + ciphertext).decode()`,
    vulnerableLine: 17,
    options: [
      { text: "Deterministic IV derived from plaintext enables chosen-plaintext attacks and reveals duplicate sessions", correct: true },
      { text: "MD5 is a weak hash but doesn't affect encryption strength", correct: false },
      { text: "PKCS7 padding is vulnerable to padding oracle attacks", correct: false },
      { text: "No vulnerability — the IV is unique per different session data", correct: false }
    ],
    explanation: "The IV is derived from MD5 of the plaintext, making it deterministic: identical session data always produces identical ciphertext. This violates IND-CPA security — an attacker can detect when a user's session hasn't changed. Worse, in a chosen-plaintext scenario, the attacker can confirm guesses about session contents.",
    inputTrace: "session_data → json.dumps → md5(plaintext) = IV → AES-CBC(key, iv, padded) — same session = same IV = same ciphertext",
    trap: "The IV is different for different plaintexts, which seems like it should be enough. But security requires that the IV be unpredictable before encryption, not just unique. Deriving it from the plaintext breaks chosen-plaintext security and leaks equality.",
    fix: `from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives import padding
import json
import base64
import os

SECRET_KEY = os.environ['SESSION_KEY'].encode()

def encrypt_session(session_data):
    plaintext = json.dumps(session_data).encode()

    padder = padding.PKCS7(128).padder()
    padded = padder.update(plaintext) + padder.finalize()

    iv = os.urandom(16)  # Random IV for each encryption

    cipher = Cipher(algorithms.AES(SECRET_KEY), modes.CBC(iv))
    encryptor = cipher.encryptor()
    ciphertext = encryptor.update(padded) + encryptor.finalize()

    return base64.b64encode(iv + ciphertext).decode()`,
    filename: "session_crypto",
    impact: `<div class="impact-highlight"><strong>Exploitability:</strong> Medium — an attacker observing cookies can detect unchanged sessions and confirm session content guesses via chosen-plaintext. <strong>Business impact:</strong> Session content disclosure. Attacker can determine when a user's role or permissions change, and confirm specific session values.</div>`,
    prevention: `<div class="prevention-item"><strong>Test:</strong> Encrypt the same session data twice and verify the ciphertexts are different.</div><div class="prevention-item"><strong>Prevention at scale:</strong> Always use os.urandom() for IVs. Never derive IVs from plaintext, timestamps, or counters (unless using CTR mode correctly). Use authenticated encryption (GCM) which makes the IV role explicit. SAST should flag deterministic IV generation.</div>`,
  },

  {
    id: "d09_12",
    day: 9,
    order: 12,
    title: "API Key Verification",
    language: "javascript",
    difficulty: 1,
    category: "timing-attack",
    code: `const express = require('express');
const db = require('./db');
const router = express.Router();

function verifyApiKey(providedKey, storedHash) {
  const crypto = require('crypto');
  const providedHash = crypto.createHash('sha256')
    .update(providedKey)
    .digest('hex');

  return providedHash === storedHash;
}

router.use('/api/partner', async (req, res, next) => {
  const apiKey = req.headers['x-api-key'];
  if (!apiKey) return res.status(401).json({ error: 'API key required' });

  const partner = await db.query(
    'SELECT * FROM partners WHERE active = true'
  );

  for (const p of partner.rows) {
    if (verifyApiKey(apiKey, p.api_key_hash)) {
      req.partner = p;
      return next();
    }
  }

  res.status(403).json({ error: 'Invalid API key' });
});

module.exports = router;`,
    vulnerableLine: 11,
    options: [
      { text: "Timing attack on string comparison — === leaks key hash character by character", correct: true },
      { text: "No vulnerability — the key is hashed before comparison", correct: false },
      { text: "SQL Injection via the partner query", correct: false },
      { text: "Missing rate limiting on API key verification", correct: false }
    ],
    explanation: "JavaScript's === operator compares strings byte-by-byte and returns false on the first mismatch. By measuring response time differences, an attacker can determine how many leading characters of the hash match, reconstructing the hash one character at a time. With the hash known, they can brute-force the original key offline.",
    inputTrace: "req.headers['x-api-key'] → sha256 → providedHash === storedHash — comparison time leaks prefix match length",
    trap: "Hashing the key before comparison looks like proper practice. The comparison is between hashes, not raw keys. But the timing side-channel in === still leaks information about the hash value, which can then be reversed offline.",
    fix: `const crypto = require('crypto');

function verifyApiKey(providedKey, storedHash) {
  const providedHash = crypto.createHash('sha256')
    .update(providedKey)
    .digest('hex');

  return crypto.timingSafeEqual(
    Buffer.from(providedHash, 'hex'),
    Buffer.from(storedHash, 'hex')
  );
}`,
    filename: "api_key_verify",
    impact: `<div class="impact-highlight"><strong>Exploitability:</strong> Medium — requires statistical analysis of response times over many requests, but automated tools exist. <strong>Business impact:</strong> Partner API key compromise allows unauthorized access to partner-tier APIs, data exfiltration under a trusted identity.</div>`,
    prevention: `<div class="prevention-item"><strong>Test:</strong> Measure response times for keys with 0, 1, 2, ... correct hash prefix characters and verify they are indistinguishable.</div><div class="prevention-item"><strong>Prevention at scale:</strong> Use crypto.timingSafeEqual() for all secret comparisons. SAST rules should flag === or == on hashes, tokens, and keys. Consider using a constant-time comparison library.</div>`,
  },

  {
    id: "d09_13",
    day: 9,
    order: 13,
    title: "Password Storage Service",
    language: "python",
    difficulty: 2,
    category: "weak-hashing",
    code: `import hashlib
from flask import Flask, request, jsonify
from models import db, User

app = Flask(__name__)

@app.route('/api/auth/register', methods=['POST'])
def register():
    email = request.json.get('email')
    password = request.json.get('password')

    if User.query.filter_by(email=email).first():
        return jsonify({"error": "Email taken"}), 409

    salt = hashlib.sha256(email.encode()).hexdigest()[:16]
    password_hash = hashlib.sha256((salt + password).encode()).hexdigest()

    user = User(email=email, password_hash=password_hash, salt=salt)
    db.session.add(user)
    db.session.commit()

    return jsonify({"registered": True})`,
    vulnerableLine: 16,
    options: [
      { text: "Weak password hashing — SHA-256 is too fast and the salt is derived from the email, not random", correct: true },
      { text: "No vulnerability — SHA-256 with salt is industry standard", correct: false },
      { text: "Salt stored alongside hash in the database", correct: false },
      { text: "Missing password complexity validation", correct: false }
    ],
    explanation: "Two critical flaws: (1) SHA-256 is a fast hash — GPUs can compute billions per second, making brute-force trivial. Password hashing requires a deliberately slow function (bcrypt, scrypt, argon2). (2) The salt is derived from the email, so it is predictable and shared across services where the user registered with the same email.",
    inputTrace: "email → sha256(email)[:16] = predictable salt → sha256(salt + password) — deterministic salt + fast hash = easy to crack",
    trap: "The code uses salting, which shows security awareness. SHA-256 is a strong hash for data integrity. But password hashing has different requirements: the hash must be slow (key stretching) and the salt must be random, not derived from public data like an email.",
    fix: `import bcrypt
from flask import Flask, request, jsonify
from models import db, User

app = Flask(__name__)

@app.route('/api/auth/register', methods=['POST'])
def register():
    email = request.json.get('email')
    password = request.json.get('password')

    if User.query.filter_by(email=email).first():
        return jsonify({"error": "Email taken"}), 409

    password_hash = bcrypt.hashpw(
        password.encode(), bcrypt.gensalt(rounds=12)
    ).decode()

    user = User(email=email, password_hash=password_hash)
    db.session.add(user)
    db.session.commit()

    return jsonify({"registered": True})`,
    filename: "password_service",
    impact: `<div class="impact-highlight"><strong>Exploitability:</strong> High — a GPU rig cracks SHA-256 passwords at billions per second. Common passwords fall in seconds. <strong>Business impact:</strong> Mass credential compromise after a database breach. Predictable salts mean precomputed tables work across all users with the same email.</div>`,
    prevention: `<div class="prevention-item"><strong>Test:</strong> Verify the hash function is bcrypt/scrypt/argon2, not SHA-*/MD5. Verify salts are random (os.urandom), not derived from user data.</div><div class="prevention-item"><strong>Prevention at scale:</strong> Use bcrypt (cost 12+), scrypt, or argon2id for password hashing. Never use SHA-256/SHA-512 for passwords regardless of salting. SAST rules should flag hashlib usage near password variables.</div>`,
  },

  {
    id: "d09_14",
    day: 9,
    order: 14,
    title: "JWT Token Signing",
    language: "ruby",
    difficulty: 2,
    category: "weak-signing",
    code: `require 'jwt'
require 'base64'

class AuthService
  SIGNING_KEY = 'super-secret-jwt-key-2024'

  def self.generate_token(user)
    payload = {
      user_id: user.id,
      email: user.email,
      role: user.role,
      exp: (Time.now + 24.hours).to_i,
      iat: Time.now.to_i
    }

    JWT.encode(payload, SIGNING_KEY, 'HS256')
  end

  def self.verify_token(token)
    decoded = JWT.decode(token, SIGNING_KEY, true, { algorithm: 'HS256' })
    decoded.first
  rescue JWT::DecodeError, JWT::ExpiredSignature
    nil
  end
end`,
    vulnerableLine: 5,
    options: [
      { text: "Hardcoded weak signing key — brute-forceable HMAC secret enables token forgery", correct: true },
      { text: "No vulnerability — HS256 is a valid JWT algorithm", correct: false },
      { text: "JWT expiration of 24 hours is too long", correct: false },
      { text: "Role stored in JWT enables privilege escalation if the token is decoded", correct: false }
    ],
    explanation: "The HMAC signing key is a short, human-readable string hardcoded in source code. Tools like jwt-cracker and hashcat can brute-force HS256 secrets, especially short or dictionary-based ones. Once the key is known, an attacker can forge tokens with any user_id and role, including admin.",
    inputTrace: "SIGNING_KEY = 'super-secret-jwt-key-2024' → JWT.encode(payload, SIGNING_KEY, 'HS256') — anyone who cracks or reads the key can forge any token",
    trap: "The JWT implementation is otherwise sound: it sets expiration, uses HS256, and verifies properly. But the entire security of HMAC-signed JWTs rests on the key being secret and unguessable. A hardcoded dictionary-word key defeats both requirements.",
    fix: `require 'jwt'

class AuthService
  SIGNING_KEY = ENV.fetch('JWT_SIGNING_KEY')

  def self.generate_token(user)
    payload = {
      user_id: user.id,
      email: user.email,
      role: user.role,
      exp: (Time.now + 24.hours).to_i,
      iat: Time.now.to_i,
      jti: SecureRandom.uuid
    }

    JWT.encode(payload, SIGNING_KEY, 'HS256')
  end

  def self.verify_token(token)
    decoded = JWT.decode(token, SIGNING_KEY, true, algorithms: ['HS256'])
    decoded.first
  rescue JWT::DecodeError, JWT::ExpiredSignature
    nil
  end
end

# Generate a strong key: ruby -e "require 'securerandom'; puts SecureRandom.hex(64)"`,
    filename: "auth_service",
    impact: `<div class="impact-highlight"><strong>Exploitability:</strong> High — hashcat cracks short HS256 keys in minutes. The key is also in source control, accessible to all developers. <strong>Business impact:</strong> Complete authentication bypass. Attacker forges admin tokens, accesses any account, escalates privileges at will.</div>`,
    prevention: `<div class="prevention-item"><strong>Test:</strong> Attempt to brute-force the JWT secret with jwt-cracker and a sample token. Verify the key is loaded from an environment variable.</div><div class="prevention-item"><strong>Prevention at scale:</strong> Use a 256-bit+ random key from a secrets manager. Consider RS256 (asymmetric) for distributed verification. Rotate keys periodically. Secret scanning should catch JWT keys in source. SAST should flag string literals passed as HMAC keys.</div>`,
  },
];
