const CHALLENGES_D14_SET2 = [
  {
    id: "d14_08",
    day: 14,
    order: 8,
    title: "Password Reset Token Validation",
    language: "python",
    difficulty: 2,
    category: "timing-side-channel",
    code: `from fastapi import FastAPI, HTTPException
from datetime import datetime, timedelta
import hashlib

app = FastAPI()

@app.post("/api/auth/reset-password")
async def reset_password(email: str, token: str, new_password: str,
                          db = Depends(get_db)):
    user = await db.execute(
        select(User).where(User.email == email)
    )
    user = user.scalar_one_or_none()

    if not user or not user.reset_token:
        raise HTTPException(status_code=400, detail="Invalid reset request")

    if user.reset_token_expires < datetime.utcnow():
        raise HTTPException(status_code=400, detail="Token expired")

    token_hash = hashlib.sha256(token.encode()).hexdigest()

    if token_hash != user.reset_token:
        raise HTTPException(status_code=400, detail="Invalid token")

    user.password_hash = hash_password(new_password)
    user.reset_token = None
    user.reset_token_expires = None
    await db.commit()

    return {"message": "Password updated"}`,
    vulnerableLine: 23,
    options: [
      { text: "Timing side-channel: string comparison of token hashes leaks token value byte-by-byte", correct: true },
      { text: "SHA-256 is insufficient for token hashing — use bcrypt", correct: false },
      { text: "Token expiry check before validation allows timing attacks on the email field", correct: false },
      { text: "No vulnerability — the token is properly hashed with SHA-256", correct: false }
    ],
    explanation: "Python's != operator on strings performs byte-by-byte comparison and returns early on the first mismatch. By measuring response times, an attacker can determine how many leading bytes of the hash match, gradually reconstructing the token hash. With the hash known, they can brute-force the original token offline.",
    inputTrace: "token -> hashlib.sha256() -> token_hash != user.reset_token -> Python string != short-circuits on first byte difference -> response time varies with match length",
    trap: "The developer hashed the token (good), checked expiry (good), and uses proper error messages. Everything looks correct. The vulnerability is in the implicit behavior of Python's != operator — it's not using constant-time comparison, which leaks information through timing.",
    fix: `import hmac

@app.post("/api/auth/reset-password")
async def reset_password(email: str, token: str, new_password: str,
                          db = Depends(get_db)):
    user = await db.execute(select(User).where(User.email == email))
    user = user.scalar_one_or_none()

    if not user or not user.reset_token:
        raise HTTPException(status_code=400, detail="Invalid reset request")

    if user.reset_token_expires < datetime.utcnow():
        raise HTTPException(status_code=400, detail="Token expired")

    token_hash = hashlib.sha256(token.encode()).hexdigest()

    # Constant-time comparison prevents timing attacks
    if not hmac.compare_digest(token_hash, user.reset_token):
        raise HTTPException(status_code=400, detail="Invalid token")

    user.password_hash = hash_password(new_password)
    user.reset_token = None
    user.reset_token_expires = None
    await db.commit()

    return {"message": "Password updated"}`,
    filename: "password_reset",
    impact: `<div class="impact-highlight"><strong>Exploitability:</strong> Requires statistical analysis over many requests, but automated tools exist. Network jitter adds noise but doesn't prevent the attack on local networks or cloud co-tenancy. <strong>Business impact:</strong> Account takeover via password reset token forgery. High-value targets (admin accounts) are worth the effort.</div>`,
    prevention: `<div class="prevention-item"><strong>Test:</strong> Send tokens with incrementally correct prefix bytes and measure response times — they should be statistically indistinguishable.</div><div class="prevention-item"><strong>Prevention at scale:</strong> Use hmac.compare_digest() or secrets.compare_digest() for all token/hash comparisons. SAST rules should flag != and == on security-sensitive strings. Use short-lived tokens to reduce the attack window.</div>`,
  },

  {
    id: "d14_09",
    day: 14,
    order: 9,
    title: "File Type Validator",
    language: "javascript",
    difficulty: 2,
    category: "type-confusion",
    code: `const express = require('express');
const multer = require('multer');
const path = require('path');
const router = express.Router();

const ALLOWED_TYPES = ['image/jpeg', 'image/png', 'image/gif'];

const upload = multer({
  storage: multer.diskStorage({
    destination: 'uploads/',
    filename: (req, file, cb) => {
      const ext = path.extname(file.originalname);
      cb(null, \`\${Date.now()}\${ext}\`);
    },
  }),
  fileFilter: (req, file, cb) => {
    if (ALLOWED_TYPES.includes(file.mimetype)) {
      cb(null, true);
    } else {
      cb(new Error('Invalid file type'));
    }
  },
  limits: { fileSize: 5 * 1024 * 1024 },
});

router.post('/api/upload/avatar', auth, upload.single('avatar'), (req, res) => {
  res.json({ url: \`/uploads/\${req.file.filename}\` });
});

// Static file serving
router.use('/uploads', express.static('uploads'));`,
    vulnerableLine: 17,
    options: [
      { text: "Type confusion: MIME type from client is trusted while file extension controls execution — upload .php/.html with image/png MIME", correct: true },
      { text: "Path traversal in filename via originalname", correct: false },
      { text: "Missing file size validation enables denial of service", correct: false },
      { text: "No vulnerability — both MIME type and extension are checked", correct: false }
    ],
    explanation: "The fileFilter checks file.mimetype (sent by the client, trivially spoofed) but the actual filename preserves the original extension via path.extname(file.originalname). An attacker uploads 'avatar.html' with Content-Type: image/png — it passes the filter and is saved with .html extension. When served via express.static, the browser executes it as HTML/JavaScript.",
    inputTrace: "Client sends mimetype=image/png + originalname=payload.html -> fileFilter passes (mimetype) -> saved as 123456.html -> express.static serves with text/html Content-Type -> XSS",
    trap: "The file filter and size limit look like proper validation. But the MIME check and the filename use different sources: mimetype from the Content-Type header (attacker-controlled) and extension from the original filename. This type confusion between the two validation paths creates the bypass.",
    fix: `const ALLOWED_EXTENSIONS = new Set(['.jpg', '.jpeg', '.png', '.gif']);
const ALLOWED_TYPES = new Set(['image/jpeg', 'image/png', 'image/gif']);

const upload = multer({
  storage: multer.diskStorage({
    destination: 'uploads/',
    filename: (req, file, cb) => {
      // Generate safe extension from validated MIME type, not client filename
      const extMap = { 'image/jpeg': '.jpg', 'image/png': '.png', 'image/gif': '.gif' };
      const ext = extMap[file.mimetype] || '.bin';
      cb(null, \`\${crypto.randomUUID()}\${ext}\`);
    },
  }),
  fileFilter: (req, file, cb) => {
    const ext = path.extname(file.originalname).toLowerCase();
    if (ALLOWED_TYPES.has(file.mimetype) && ALLOWED_EXTENSIONS.has(ext)) {
      cb(null, true);
    } else {
      cb(new Error('Invalid file type'));
    }
  },
  limits: { fileSize: 5 * 1024 * 1024 },
});

// Validate actual file content (magic bytes) after upload
// Serve from a separate domain/CDN with Content-Disposition: attachment`,
    filename: "file_upload",
    impact: `<div class="impact-highlight"><strong>Exploitability:</strong> Upload an HTML file with image/png MIME — it passes validation and is served as executable HTML. <strong>Business impact:</strong> Stored XSS via uploaded files. Attacker's JavaScript runs in the application's origin, stealing sessions, making API calls as other users.</div>`,
    prevention: `<div class="prevention-item"><strong>Test:</strong> Upload a file with .html extension and image/png Content-Type. Verify it is rejected or served with Content-Disposition: attachment.</div><div class="prevention-item"><strong>Prevention at scale:</strong> Validate both MIME type AND extension. Derive the saved extension from the validated MIME type, not the client filename. Validate magic bytes of the actual file content. Serve uploads from a separate domain with restrictive Content-Security-Policy.</div>`,
  },

  {
    id: "d14_10",
    day: 14,
    order: 10,
    title: "JWT Role Escalation Chain",
    language: "ruby",
    difficulty: 2,
    category: "chained-exploit",
    code: `class SessionsController < ApplicationController
  skip_before_action :authenticate!, only: [:create]

  def create
    user = User.find_by(email: params[:email])
    return render json: { error: 'Invalid credentials' }, status: :unauthorized unless user&.authenticate(params[:password])

    payload = user.attributes.except('password_digest', 'created_at', 'updated_at')
    token = JWT.encode(payload, Rails.application.secret_key_base, 'HS256')

    render json: { token: token }
  end

  def refresh
    decoded = JWT.decode(request.headers['Authorization']&.sub('Bearer ', ''),
                         Rails.application.secret_key_base, true, algorithm: 'HS256')
    user_data = decoded.first

    # Refresh with current user data
    user = User.find(user_data['id'])
    payload = user_data.merge('exp' => 24.hours.from_now.to_i)
    new_token = JWT.encode(payload, Rails.application.secret_key_base, 'HS256')

    render json: { token: new_token }
  end
end`,
    vulnerableLine: 20,
    options: [
      { text: "Token refresh re-encodes old claims (including role) without fetching current DB state — privilege persists after revocation", correct: true },
      { text: "user.attributes includes sensitive fields in the JWT payload", correct: false },
      { text: "JWT algorithm confusion allows signature bypass", correct: false },
      { text: "Missing expiration on initial token allows indefinite use", correct: false }
    ],
    explanation: "The refresh endpoint fetches the user (line 19) but then merges the OLD token's claims (user_data) with just a new expiry. If an admin demotes a user to 'viewer' in the database, the refresh endpoint still encodes the old 'admin' role from user_data into the new token. The user.find is wasted — its result isn't used for the new payload.",
    inputTrace: "Old JWT with role=admin -> decode -> user_data with stale role -> user_data.merge(new exp) -> new JWT still has role=admin despite DB demotion",
    trap: "The endpoint looks secure: it verifies the JWT signature, looks up the user in the database, and issues a fresh token. The User.find(user_data['id']) makes it appear that current data is being used. But merge overlays the old token data on top, so stale claims survive. Also, the initial token has no expiry.",
    fix: `def refresh
  decoded = JWT.decode(request.headers['Authorization']&.sub('Bearer ', ''),
                       Rails.application.secret_key_base, true, algorithm: 'HS256')
  user_data = decoded.first

  # Always use CURRENT database state for the new token
  user = User.find(user_data['id'])
  payload = user.attributes.except('password_digest', 'created_at', 'updated_at')
  payload['exp'] = 24.hours.from_now.to_i

  new_token = JWT.encode(payload, Rails.application.secret_key_base, 'HS256')
  render json: { token: new_token }
end`,
    filename: "sessions_controller",
    impact: `<div class="impact-highlight"><strong>Exploitability:</strong> Get promoted to admin, capture the JWT, get demoted — keep refreshing the old token to maintain admin access indefinitely. <strong>Business impact:</strong> Permanent privilege escalation. Terminated employees or demoted users retain their old access level as long as they keep refreshing.</div>`,
    prevention: `<div class="prevention-item"><strong>Test:</strong> Create a user with admin role, issue a token, change the role in the DB, refresh the token, and verify the new token has the updated role.</div><div class="prevention-item"><strong>Prevention at scale:</strong> Always build JWT payloads from current database state at refresh time. Never merge old claims into new tokens. Add token versioning or a jti claim to enable server-side revocation. Set expiry on all tokens.</div>`,
  },

  {
    id: "d14_11",
    day: 14,
    order: 11,
    title: "Account Balance Transfer Logic",
    language: "python",
    difficulty: 2,
    category: "logic-bug",
    code: `from fastapi import FastAPI, HTTPException, Depends
from decimal import Decimal

app = FastAPI()

@app.post("/api/transfers")
async def create_transfer(from_account: str, to_account: str,
                           amount: float, db = Depends(get_db)):
    if amount <= 0:
        raise HTTPException(400, "Amount must be positive")

    sender = await get_account(db, from_account)
    receiver = await get_account(db, to_account)

    if not sender or not receiver:
        raise HTTPException(404, "Account not found")

    if sender.balance < amount:
        raise HTTPException(400, "Insufficient funds")

    sender.balance -= amount
    receiver.balance += amount

    await db.commit()
    return {"status": "completed", "new_balance": sender.balance}`,
    vulnerableLine: 8,
    options: [
      { text: "Float precision loss in financial math — amount=0.1+0.2 creates money from rounding errors at scale", correct: true },
      { text: "Missing transaction isolation allows double-spend via concurrent requests", correct: false },
      { text: "Self-transfer (from==to) creates money or loses money", correct: false },
      { text: "No vulnerability — the balance check prevents overdraft", correct: false }
    ],
    explanation: "The amount parameter is a float, and floating-point arithmetic in financial calculations causes rounding errors. For example, 0.1 + 0.2 = 0.30000000000000004 in IEEE 754. Over thousands of transfers, these micro-errors accumulate. An attacker can deliberately craft amounts that consistently round in their favor, extracting fractional cents that add up.",
    inputTrace: "amount: float -> IEEE 754 binary representation -> sender.balance -= amount (imprecise) -> receiver.balance += amount (imprecise) -> rounding errors accumulate in one direction",
    trap: "The code checks for positive amounts and sufficient funds — the business logic looks correct. The race condition (no DB-level locking) is also a real issue but more obvious. The float type seems natural for money but introduces systematic rounding errors that enable salami-slicing attacks.",
    fix: `from decimal import Decimal, ROUND_HALF_UP

@app.post("/api/transfers")
async def create_transfer(from_account: str, to_account: str,
                           amount: str, db = Depends(get_db)):
    try:
        transfer_amount = Decimal(amount).quantize(Decimal('0.01'), rounding=ROUND_HALF_UP)
    except Exception:
        raise HTTPException(400, "Invalid amount format")

    if transfer_amount <= 0:
        raise HTTPException(400, "Amount must be positive")

    if from_account == to_account:
        raise HTTPException(400, "Cannot transfer to same account")

    # Use SELECT FOR UPDATE to prevent race conditions
    sender = await get_account_for_update(db, from_account)
    receiver = await get_account_for_update(db, to_account)

    if sender.balance < transfer_amount:
        raise HTTPException(400, "Insufficient funds")

    sender.balance -= transfer_amount
    receiver.balance += transfer_amount

    await db.commit()
    return {"status": "completed", "new_balance": str(sender.balance)}`,
    filename: "transfer_api",
    impact: `<div class="impact-highlight"><strong>Exploitability:</strong> Automate thousands of transfers with carefully chosen float amounts that consistently round up for the receiver. <strong>Business impact:</strong> Salami-slicing attack — steal fractional cents per transaction. At volume, this extracts real money. Audit discrepancies when balances don't reconcile.</div>`,
    prevention: `<div class="prevention-item"><strong>Test:</strong> Transfer 0.1 + 0.2 and verify the receiver gets exactly 0.30, not 0.30000000000000004. Run 10,000 round-trip transfers and verify zero net change.</div><div class="prevention-item"><strong>Prevention at scale:</strong> Use Decimal (Python) or BigDecimal (Ruby/JS) for all financial math. Store monetary values as integers (cents). Accept amounts as strings, not floats. Quantize to two decimal places with explicit rounding.</div>`,
  },

  {
    id: "d14_12",
    day: 14,
    order: 12,
    title: "OAuth State Parameter Handling",
    language: "javascript",
    difficulty: 2,
    category: "csrf-oauth",
    code: `const express = require('express');
const crypto = require('crypto');
const axios = require('axios');
const router = express.Router();

router.get('/auth/github/start', (req, res) => {
  const state = crypto.randomBytes(16).toString('hex');
  req.session.oauth_state = state;

  const params = new URLSearchParams({
    client_id: process.env.GITHUB_CLIENT_ID,
    redirect_uri: process.env.GITHUB_CALLBACK_URL,
    scope: 'read:user user:email',
    state,
  });

  res.redirect(\`https://github.com/login/oauth/authorize?\${params}\`);
});

router.get('/auth/github/callback', async (req, res) => {
  const { code, state } = req.query;

  if (!state || !req.session.oauth_state) {
    return res.status(400).send('Invalid state');
  }

  // Exchange code for token
  const tokenRes = await axios.post('https://github.com/login/oauth/access_token', {
    client_id: process.env.GITHUB_CLIENT_ID,
    client_secret: process.env.GITHUB_CLIENT_SECRET,
    code,
    state,
  });

  const accessToken = new URLSearchParams(tokenRes.data).get('access_token');
  const userRes = await axios.get('https://api.github.com/user', {
    headers: { Authorization: \`Bearer \${accessToken}\` },
  });

  req.session.user = userRes.data;
  delete req.session.oauth_state;
  res.redirect('/dashboard');
});

module.exports = router;`,
    vulnerableLine: 24,
    options: [
      { text: "OAuth CSRF: state parameter is checked for existence but never compared to the session value", correct: true },
      { text: "Authorization code can be replayed because it's not bound to the session", correct: false },
      { text: "GitHub client_secret exposed in the callback request", correct: false },
      { text: "No vulnerability — state parameter is generated and verified", correct: false }
    ],
    explanation: "The callback checks that state and req.session.oauth_state both exist (!state || !req.session.oauth_state) but never compares them (state !== req.session.oauth_state). An attacker can initiate an OAuth flow, get their own state parameter, and use it in a CSRF attack to link the victim's account to the attacker's GitHub. Any non-empty state value passes the check.",
    inputTrace: "Attacker's state value in callback URL -> if (!state || !req.session.oauth_state) -> both truthy, passes -> code exchanged without verifying state matches session",
    trap: "The developer generated a cryptographically secure state parameter and stored it in the session — they clearly understood the OAuth CSRF threat. But the validation only checks for presence, not equality. The variable names (state, oauth_state) make it look like a proper comparison is happening.",
    fix: `router.get('/auth/github/callback', async (req, res) => {
  const { code, state } = req.query;

  // Compare state parameter with session value using constant-time comparison
  if (!state || !req.session.oauth_state ||
      !crypto.timingSafeEqual(Buffer.from(state), Buffer.from(req.session.oauth_state))) {
    delete req.session.oauth_state;
    return res.status(400).send('Invalid state parameter');
  }

  // Clear state immediately to prevent reuse
  delete req.session.oauth_state;

  const tokenRes = await axios.post('https://github.com/login/oauth/access_token', {
    client_id: process.env.GITHUB_CLIENT_ID,
    client_secret: process.env.GITHUB_CLIENT_SECRET,
    code,
  });

  // ... rest of token exchange
});`,
    filename: "oauth_callback",
    impact: `<div class="impact-highlight"><strong>Exploitability:</strong> Classic OAuth CSRF — attacker crafts a callback URL with their auth code and tricks a victim into visiting it. <strong>Business impact:</strong> Account linking attack: victim's local account gets linked to attacker's GitHub, giving attacker persistent access. Or attacker's account linked to victim's GitHub, exposing private repos.</div>`,
    prevention: `<div class="prevention-item"><strong>Test:</strong> Complete an OAuth flow with a modified state parameter (different from session). Verify the callback rejects it.</div><div class="prevention-item"><strong>Prevention at scale:</strong> Always compare the state parameter value, not just its presence. Use constant-time comparison. Clear the state from the session after use. Add PKCE for public clients. Code review checklist: "Does the OAuth callback compare state values?"</div>`,
  },

  {
    id: "d14_13",
    day: 14,
    order: 13,
    title: "Admin Impersonation Feature",
    language: "ruby",
    difficulty: 2,
    category: "privilege-escalation",
    code: `class ImpersonationsController < ApplicationController
  before_action :authenticate!
  before_action :require_admin!, only: [:create]

  def create
    target_user = User.find(params[:user_id])
    session[:impersonating] = true
    session[:original_user_id] = current_user.id
    session[:user_id] = target_user.id

    redirect_to root_path, notice: "Now impersonating #{target_user.name}"
  end

  def destroy
    if session[:impersonating]
      session[:user_id] = session[:original_user_id]
      session.delete(:impersonating)
      session.delete(:original_user_id)
      redirect_to root_path, notice: 'Stopped impersonating'
    else
      redirect_to root_path, alert: 'Not currently impersonating'
    end
  end
end

# ApplicationController
class ApplicationController < ActionController::Base
  def current_user
    @current_user ||= User.find_by(id: session[:user_id])
  end

  def require_admin!
    head :forbidden unless current_user&.admin?
  end
end`,
    vulnerableLine: 3,
    options: [
      { text: "Admin can impersonate another admin, gaining access to their resources — and impersonation state survives admin demotion", correct: true },
      { text: "Missing CSRF protection on impersonation endpoints", correct: false },
      { text: "Session fixation — the session ID doesn't change on impersonation", correct: false },
      { text: "No vulnerability — only admins can impersonate", correct: false }
    ],
    explanation: "Two chained issues: (1) An admin can impersonate another admin, gaining access to that admin's specific resources (API keys, integrations, approval queues). (2) Once impersonating, session[:user_id] is the target, so require_admin! checks the target's permissions. If the original admin is demoted while impersonating, they retain the target's admin access. The destroy action doesn't re-verify the original user's current role.",
    inputTrace: "Admin A impersonates Admin B -> session[:user_id]=B.id -> current_user is B -> Admin A's role is demoted -> session still active as B -> stop impersonating restores A who is no longer admin, but could have acted as B",
    trap: "The require_admin! check on create looks correct — only admins can start impersonation. But impersonating another admin is a privilege escalation (admin-to-different-admin). And the impersonation session has no timeout or re-verification, so it persists through permission changes.",
    fix: `class ImpersonationsController < ApplicationController
  before_action :authenticate!
  before_action :require_admin!, only: [:create]

  def create
    target_user = User.find(params[:user_id])

    # Prevent admin-to-admin impersonation
    if target_user.admin?
      return redirect_to root_path, alert: 'Cannot impersonate admin users'
    end

    session[:impersonating] = true
    session[:original_user_id] = current_user.id
    session[:impersonation_started_at] = Time.current.to_i
    session[:user_id] = target_user.id

    AuditLog.create!(actor_id: current_user.id, target_id: target_user.id, action: 'impersonation_start')
    redirect_to root_path, notice: "Now impersonating #{target_user.name}"
  end

  # Add timeout check in ApplicationController
  # before_action :check_impersonation_timeout
end`,
    filename: "impersonations_controller",
    impact: `<div class="impact-highlight"><strong>Exploitability:</strong> Any admin can silently assume another admin's identity, accessing their specific resources and acting on their behalf. <strong>Business impact:</strong> Breaks accountability and audit trails. Admin actions attributed to the wrong person. Enables insider attacks between admins with different resource scopes.</div>`,
    prevention: `<div class="prevention-item"><strong>Test:</strong> Attempt to impersonate an admin user and verify it's blocked. Start impersonating, then demote the original admin — verify the session terminates.</div><div class="prevention-item"><strong>Prevention at scale:</strong> Block admin-to-admin impersonation. Add impersonation timeouts. Re-verify the original user's permissions on every request during impersonation. Log all impersonation events to an immutable audit log. Require MFA to start impersonation.</div>`,
  },

  {
    id: "d14_14",
    day: 14,
    order: 14,
    title: "ZIP Archive Extraction",
    language: "python",
    difficulty: 2,
    category: "zip-slip",
    code: `import zipfile
import os
from fastapi import FastAPI, UploadFile, Depends
import shutil

app = FastAPI()

UPLOAD_DIR = '/app/uploads'

@app.post("/api/documents/upload-archive")
async def upload_archive(file: UploadFile, user = Depends(get_current_user)):
    user_dir = os.path.join(UPLOAD_DIR, str(user.id))
    os.makedirs(user_dir, exist_ok=True)

    archive_path = os.path.join(user_dir, file.filename)
    with open(archive_path, 'wb') as f:
        shutil.copyfileobj(file.file, f)

    extracted_files = []
    with zipfile.ZipFile(archive_path, 'r') as zf:
        for member in zf.namelist():
            zf.extract(member, user_dir)
            extracted_files.append(member)

    os.remove(archive_path)
    return {"extracted": extracted_files, "count": len(extracted_files)}`,
    vulnerableLine: 22,
    options: [
      { text: "Zip Slip: archive entries with ../../ paths write files outside the user directory to arbitrary locations", correct: true },
      { text: "Missing file type validation allows uploading malicious executables", correct: false },
      { text: "No file size limit enables zip bomb denial of service", correct: false },
      { text: "Race condition between extract and remove could lose files", correct: false }
    ],
    explanation: "zipfile.ZipFile.extract() preserves the archive member's path, including directory traversals. A crafted ZIP with entries like '../../etc/cron.d/backdoor' or '../../app/config/database.yml' writes files outside user_dir. This is CVE-2018-1000001 pattern (Zip Slip), affecting most languages' default ZIP extraction.",
    inputTrace: "Crafted ZIP with ../../path entries -> zf.extract(member, user_dir) -> os.path.join(user_dir, '../../etc/cron.d/x') -> resolves to /etc/cron.d/x -> arbitrary file write",
    trap: "The code looks clean: user-scoped directory, proper file handling, cleanup after extraction. The zipfile module is standard library and feels safe. But extract() with directory traversal in member names is a well-known vulnerability class (Zip Slip) that the standard library doesn't prevent by default.",
    fix: `with zipfile.ZipFile(archive_path, 'r') as zf:
    for member in zf.namelist():
        # Resolve the full extraction path
        target_path = os.path.realpath(os.path.join(user_dir, member))

        # Verify it stays within the user directory (Zip Slip prevention)
        if not target_path.startswith(os.path.realpath(user_dir) + os.sep):
            raise HTTPException(400, f"Illegal path in archive: {member}")

        # Check for excessively large files (zip bomb prevention)
        info = zf.getinfo(member)
        if info.file_size > 50 * 1024 * 1024:  # 50MB per file
            raise HTTPException(400, f"File too large: {member}")

        zf.extract(member, user_dir)
        extracted_files.append(member)`,
    filename: "archive_upload",
    impact: `<div class="impact-highlight"><strong>Exploitability:</strong> Craft a ZIP with path traversal entries — standard tools (zip, python zipfile) can create these. <strong>Business impact:</strong> Arbitrary file write on the server: overwrite config files, plant web shells, modify cron jobs, replace application code. Full RCE through file system manipulation.</div>`,
    prevention: `<div class="prevention-item"><strong>Test:</strong> Upload a ZIP containing an entry named "../../test.txt" and verify the server rejects it or extracts it safely within the user directory.</div><div class="prevention-item"><strong>Prevention at scale:</strong> Always validate that resolved extraction paths stay within the target directory (realpath + startswith check). Use extractall() only after validating all members. Add file size limits per member (zip bomb prevention). Consider using a sandboxed extraction service.</div>`,
  },
];
