const CHALLENGES_D01_SET2 = [
  {
    id: "d01_08",
    day: 1,
    order: 8,
    title: "Password Reset Token",
    language: "python",
    difficulty: 1,
    category: "input-tracing",
    code: `from flask import Flask, request, jsonify
from models import db, User, PasswordResetToken
import secrets

app = Flask(__name__)

@app.route('/api/reset-password', methods=['POST'])
def reset_password():
    """Reset password using a valid token."""
    email = request.json.get('email')
    new_password = request.json.get('new_password')
    token = request.json.get('token')

    user = User.query.filter_by(email=email).first()
    if user:
        user.password = hash_password(new_password)
        db.session.commit()
        return jsonify({"status": "password updated"})

    return jsonify({"error": "user not found"}), 404`,
    vulnerableLine: 16,
    options: [
      { text: "Missing token validation — password reset without verifying the token", correct: true },
      { text: "SQL Injection in the email filter", correct: false },
      { text: "Information disclosure via error message", correct: false },
      { text: "Weak password hashing", correct: false }
    ],
    explanation: "The token parameter is received but never checked. The code resets the password for any valid email without verifying the reset token. An attacker who knows any user's email can reset their password at will.",
    inputTrace: "request.json['token'] is read but NEVER used → user is found by email alone → password is reset without token verification",
    trap: "The token variable is declared and the function name says 'valid token', suggesting it's checked somewhere. But the code jumps straight from finding the user to updating the password — the token is dead code.",
    fix: `@app.route('/api/reset-password', methods=['POST'])
def reset_password():
    email = request.json.get('email')
    new_password = request.json.get('new_password')
    token = request.json.get('token')

    reset = PasswordResetToken.query.filter_by(
        email=email, token=token, used=False
    ).first()
    if not reset or reset.is_expired():
        return jsonify({"error": "invalid or expired token"}), 400

    user = User.query.filter_by(email=email).first()
    user.password = hash_password(new_password)
    reset.used = True
    db.session.commit()
    return jsonify({"status": "password updated"})`,
    filename: "reset_password_api",
    impact: `<div class="impact-highlight"><strong>Exploitability:</strong> Trivial — an attacker only needs to know a user's email address to take over their account. No token brute-forcing needed since it's never checked. <strong>Business impact:</strong> Full account takeover for any user, leading to data theft, impersonation, and regulatory violations.</div>`,
    prevention: `<div class="prevention-item"><strong>Test:</strong> Write a test that submits a password reset with an invalid token and asserts the password is NOT changed.</div><div class="prevention-item"><strong>Prevention at scale:</strong> Use SAST rules that flag unused variables from security-critical flows (tokens, nonces, signatures) — they usually indicate a missing check.</div>`,
  },

  {
    id: "d01_09",
    day: 1,
    order: 9,
    title: "Event Webhook Handler",
    language: "ruby",
    difficulty: 1,
    category: "input-tracing",
    code: `class WebhooksController < ApplicationController
  skip_before_action :authenticate_user!

  def stripe
    payload = request.body.read
    event = JSON.parse(payload)

    case event['type']
    when 'checkout.session.completed'
      session_id = event['data']['object']['id']
      order = Order.find_by(stripe_session_id: session_id)
      order.update!(status: 'paid', paid_at: Time.current)
    when 'charge.refunded'
      charge_id = event['data']['object']['id']
      order = Order.find_by(stripe_charge_id: charge_id)
      order.update!(status: 'refunded')
    end

    head :ok
  end
end`,
    vulnerableLine: 5,
    options: [
      { text: "Missing webhook signature verification — anyone can forge events", correct: true },
      { text: "SQL Injection in find_by", correct: false },
      { text: "Denial of Service via large payload", correct: false },
      { text: "Mass Assignment on Order model", correct: false }
    ],
    explanation: "The webhook endpoint skips authentication and parses the payload without verifying Stripe's webhook signature. An attacker can POST fake events to mark orders as paid without actual payment, or trigger fraudulent refunds.",
    inputTrace: "request.body.read → JSON.parse(payload) → event['data'] → order.update!(status: 'paid') — raw request body trusted without signature check",
    trap: "skip_before_action is expected for webhooks (they can't use session auth), so it looks normal. But legitimate webhook endpoints replace session auth with signature verification — this one replaces it with nothing.",
    fix: `def stripe
  payload = request.body.read
  sig_header = request.env['HTTP_STRIPE_SIGNATURE']
  endpoint_secret = Rails.application.credentials.stripe_webhook_secret

  begin
    event = Stripe::Webhook.construct_event(payload, sig_header, endpoint_secret)
  rescue Stripe::SignatureVerificationError
    head :bad_request and return
  end

  case event['type']
  when 'checkout.session.completed'
    session_id = event['data']['object']['id']
    order = Order.find_by(stripe_session_id: session_id)
    order.update!(status: 'paid', paid_at: Time.current)
  end

  head :ok
end`,
    filename: "webhooks_controller",
    impact: `<div class="impact-highlight"><strong>Exploitability:</strong> Trivial — the endpoint is public and accepts any JSON body. An attacker can mark orders as paid or trigger refunds by sending crafted events. <strong>Business impact:</strong> Direct financial loss through fraudulent payments and unauthorized refunds.</div>`,
    prevention: `<div class="prevention-item"><strong>Test:</strong> Send a webhook request without a valid signature header and assert it returns 400, not 200.</div><div class="prevention-item"><strong>Prevention at scale:</strong> Require signature verification on every webhook endpoint. SAST rules can flag webhook controllers that skip auth without calling a verify method.</div>`,
  },

  {
    id: "d01_10",
    day: 1,
    order: 10,
    title: "Image Resize Proxy",
    language: "javascript",
    difficulty: 2,
    category: "input-tracing",
    code: `const express = require('express');
const axios = require('axios');
const sharp = require('sharp');
const router = express.Router();

// Resize images for thumbnail display
router.get('/api/thumbnail', async (req, res) => {
  const { url, width, height } = req.query;

  try {
    const response = await axios.get(url, {
      responseType: 'arraybuffer',
      timeout: 5000
    });

    const resized = await sharp(response.data)
      .resize(parseInt(width) || 200, parseInt(height) || 200)
      .jpeg()
      .toBuffer();

    res.type('image/jpeg').send(resized);
  } catch (err) {
    res.status(400).json({ error: 'Failed to process image' });
  }
});`,
    vulnerableLine: 10,
    options: [
      { text: "Server-Side Request Forgery (SSRF)", correct: true },
      { text: "Command Injection via sharp", correct: false },
      { text: "Denial of Service via large images", correct: false },
      { text: "No vulnerability present", correct: false }
    ],
    explanation: "The url query parameter is passed directly to axios.get without any validation. An attacker can supply internal URLs like http://169.254.169.254/latest/meta-data/ to reach cloud metadata services, internal APIs, or localhost services.",
    inputTrace: "req.query.url → axios.get(url) — user-controlled URL is fetched server-side without allowlist or scheme validation",
    trap: "The endpoint looks like a simple image utility with a timeout. The timeout protects against slow responses but does nothing to prevent requests to internal infrastructure. The 'arraybuffer' response type makes it seem like only images are handled, but any HTTP response body is returned.",
    fix: `const { URL } = require('url');
const dns = require('dns').promises;
const ipaddr = require('ipaddr.js');

async function isSafeUrl(urlStr) {
  const parsed = new URL(urlStr);
  if (!['http:', 'https:'].includes(parsed.protocol)) return false;
  const addrs = await dns.resolve4(parsed.hostname);
  return addrs.every(a => !ipaddr.parse(a).range().match(/private|loopback|linkLocal/));
}

router.get('/api/thumbnail', async (req, res) => {
  const { url, width, height } = req.query;
  if (!url || !(await isSafeUrl(url))) {
    return res.status(400).json({ error: 'Invalid URL' });
  }
  // ... rest of resize logic
});`,
    filename: "thumbnail_proxy",
    impact: `<div class="impact-highlight"><strong>Exploitability:</strong> High — the attacker controls the URL the server fetches. On cloud infrastructure, this typically gives access to instance metadata (AWS keys, GCP tokens). <strong>Business impact:</strong> Credential theft from cloud metadata can lead to full infrastructure compromise.</div>`,
    prevention: `<div class="prevention-item"><strong>Test:</strong> Send requests with URLs pointing to 127.0.0.1, 169.254.169.254, and file:// schemes and assert they are all rejected.</div><div class="prevention-item"><strong>Prevention at scale:</strong> Use an SSRF-safe HTTP library or a proxy layer that blocks requests to private IP ranges. DNS resolution must happen before the request, not after (to prevent DNS rebinding).</div>`,
  },

  {
    id: "d01_11",
    day: 1,
    order: 11,
    title: "Admin Dashboard Query",
    language: "python",
    difficulty: 2,
    category: "input-tracing",
    code: `from flask import Flask, request, render_template
from models import db, AuditLog

app = Flask(__name__)

@app.route('/admin/logs')
@admin_required
def audit_logs():
    """View filtered audit logs."""
    page = request.args.get('page', 1, type=int)
    action = request.args.get('action', '')

    query = "SELECT * FROM audit_logs"
    if action:
        query += f" WHERE action = '{action}'"
    query += f" ORDER BY created_at DESC LIMIT 50 OFFSET {(page - 1) * 50}"

    logs = db.engine.execute(query)
    return render_template('admin/logs.html', logs=logs)`,
    vulnerableLine: 14,
    options: [
      { text: "SQL Injection via string formatting in query", correct: true },
      { text: "Cross-Site Scripting in the template", correct: false },
      { text: "Missing authentication on admin endpoint", correct: false },
      { text: "Insecure Direct Object Reference", correct: false }
    ],
    explanation: "The action parameter is inserted directly into a SQL query using an f-string. Even though the endpoint is admin-only, an authenticated admin (or someone who compromises admin credentials) can inject SQL to dump the entire database.",
    inputTrace: "request.args.get('action') → f\" WHERE action = '{action}'\" → db.engine.execute(query) — user input concatenated into raw SQL",
    trap: "The @admin_required decorator makes it seem safe — 'only admins can reach this'. But SQL injection doesn't require a specific privilege level to exploit. An admin compromised through credential stuffing gains full DB access through this endpoint.",
    fix: `@app.route('/admin/logs')
@admin_required
def audit_logs():
    page = request.args.get('page', 1, type=int)
    action = request.args.get('action', '')

    query = AuditLog.query.order_by(AuditLog.created_at.desc())
    if action:
        query = query.filter(AuditLog.action == action)

    logs = query.offset((page - 1) * 50).limit(50).all()
    return render_template('admin/logs.html', logs=logs)`,
    filename: "admin_logs",
    impact: `<div class="impact-highlight"><strong>Exploitability:</strong> High — classic SQL injection with string concatenation. Union-based or blind extraction can dump all tables. <strong>Business impact:</strong> Full database compromise: user credentials, financial records, PII. Even behind admin auth, a single compromised account enables the attack.</div>`,
    prevention: `<div class="prevention-item"><strong>Test:</strong> Send action=test' OR '1'='1 and verify the query uses parameterized statements (returns no results or errors, not all rows).</div><div class="prevention-item"><strong>Prevention at scale:</strong> Ban raw SQL string formatting. Use ORM queries exclusively. SAST rules flag f-strings and format() near execute().</div>`,
  },

  {
    id: "d01_12",
    day: 1,
    order: 12,
    title: "Export to CSV",
    language: "ruby",
    difficulty: 1,
    category: "input-tracing",
    code: `class ReportsController < ApplicationController
  before_action :authenticate_user!

  def export
    report_type = params[:type]
    date_range = params[:range] || '30d'

    filename = "report_#{report_type}_#{date_range}.csv"
    data = ReportService.generate(report_type, date_range, current_user)

    send_data data,
      filename: filename,
      type: 'text/csv',
      disposition: 'attachment'
  end
end`,
    vulnerableLine: 9,
    options: [
      { text: "Header injection via unsanitized filename in Content-Disposition", correct: true },
      { text: "Path Traversal in report generation", correct: false },
      { text: "CSV Injection in the data content", correct: false },
      { text: "No vulnerability present", correct: false }
    ],
    explanation: "The report_type and date_range parameters are interpolated directly into the Content-Disposition filename without sanitization. An attacker can inject newlines and additional HTTP headers (CRLF injection) through the type parameter, potentially setting cookies or redirecting responses.",
    inputTrace: "params[:type] → \"report_#{report_type}_...csv\" → send_data filename: → Content-Disposition header — user input ends up in HTTP response headers",
    trap: "The filename looks like it's just for the download prompt. But HTTP headers are line-delimited: injecting \\r\\n into the filename allows adding arbitrary response headers.",
    fix: `def export
  report_type = params[:type].to_s.gsub(/[^a-z0-9_-]/i, '')
  date_range = params[:range].to_s.gsub(/[^a-z0-9_-]/i, '')
  date_range = '30d' if date_range.empty?

  filename = "report_#{report_type}_#{date_range}.csv"
  data = ReportService.generate(report_type, date_range, current_user)

  send_data data,
    filename: filename,
    type: 'text/csv',
    disposition: 'attachment'
end`,
    filename: "reports_controller",
    impact: `<div class="impact-highlight"><strong>Exploitability:</strong> Moderate — CRLF injection through response headers can set attacker-controlled cookies, enable cache poisoning, or perform response splitting for XSS. <strong>Business impact:</strong> Session fixation via injected Set-Cookie headers or phishing through injected content.</div>`,
    prevention: `<div class="prevention-item"><strong>Test:</strong> Send type=test%0d%0aSet-Cookie:evil=1 and verify the response contains no injected headers.</div><div class="prevention-item"><strong>Prevention at scale:</strong> Sanitize any user input that flows into HTTP headers. Strip or reject CR/LF characters. Modern frameworks often do this automatically — verify your version does.</div>`,
  },

  {
    id: "d01_13",
    day: 1,
    order: 13,
    title: "Template Renderer",
    language: "javascript",
    difficulty: 2,
    category: "input-tracing",
    code: `const express = require('express');
const Handlebars = require('handlebars');
const router = express.Router();

router.post('/api/notifications/preview', (req, res) => {
  const { template, data } = req.body;

  try {
    const compiled = Handlebars.compile(template);
    const html = compiled(data);

    res.json({ preview: html });
  } catch (err) {
    res.status(400).json({ error: 'Invalid template syntax' });
  }
});

module.exports = router;`,
    vulnerableLine: 9,
    options: [
      { text: "Server-Side Template Injection (SSTI)", correct: true },
      { text: "Cross-Site Scripting (XSS)", correct: false },
      { text: "Prototype Pollution", correct: false },
      { text: "Denial of Service", correct: false }
    ],
    explanation: "The user supplies both the template string and the data. Handlebars.compile() on untrusted templates allows Server-Side Template Injection. While Handlebars is sandboxed by default, registered helpers or prototype access can be exploited to achieve code execution.",
    inputTrace: "req.body.template → Handlebars.compile(template) → compiled(data) → res.json — user controls the ENTIRE template, not just variables",
    trap: "It looks like a simple preview feature. Handlebars is considered 'safe' compared to engines like EJS or Pug. But compiling a user-supplied template string is fundamentally different from filling in variables in a fixed template.",
    fix: `// Use pre-registered templates only
const templates = {
  welcome: Handlebars.compile('<h1>Welcome, {{name}}!</h1>'),
  reminder: Handlebars.compile('<p>Hi {{name}}, your {{event}} is tomorrow.</p>'),
};

router.post('/api/notifications/preview', (req, res) => {
  const { templateId, data } = req.body;
  const compiled = templates[templateId];
  if (!compiled) return res.status(400).json({ error: 'Unknown template' });
  res.json({ preview: compiled(data) });
});`,
    filename: "notification_preview",
    impact: `<div class="impact-highlight"><strong>Exploitability:</strong> Moderate to High — depends on registered helpers and Handlebars version. Recent CVEs in Handlebars allow prototype access that leads to RCE. <strong>Business impact:</strong> Remote code execution on the server, leading to full compromise.</div>`,
    prevention: `<div class="prevention-item"><strong>Test:</strong> Submit a template containing {{constructor.constructor('return process')()}} and verify it's rejected or sandboxed.</div><div class="prevention-item"><strong>Prevention at scale:</strong> Never compile user-supplied template strings. Use a fixed set of server-side templates and let users only supply data variables.</div>`,
  },

  {
    id: "d01_14",
    day: 1,
    order: 14,
    title: "Log Viewer API",
    language: "python",
    difficulty: 2,
    category: "input-tracing",
    code: `from flask import Flask, request, jsonify
import subprocess

app = Flask(__name__)

@app.route('/api/logs')
@admin_required
def view_logs():
    """View application logs filtered by service name."""
    service = request.args.get('service', 'web')
    lines = request.args.get('lines', '100')

    cmd = f"journalctl -u {service} -n {lines} --no-pager"
    result = subprocess.run(cmd, shell=True, capture_output=True, text=True)

    return jsonify({
        "service": service,
        "output": result.stdout
    })`,
    vulnerableLine: 13,
    options: [
      { text: "Command Injection via shell=True with user input", correct: true },
      { text: "Information Disclosure of system logs", correct: false },
      { text: "Missing input validation on 'lines' parameter", correct: false },
      { text: "No vulnerability present — admin-only endpoint", correct: false }
    ],
    explanation: "The service parameter is interpolated into a shell command run with shell=True. An attacker with admin access can inject commands: service=web; cat /etc/shadow would execute both commands. The shell=True flag enables shell metacharacter interpretation.",
    inputTrace: "request.args.get('service') → f\"journalctl -u {service}\" → subprocess.run(cmd, shell=True) — user input runs in a shell",
    trap: "Admin-only endpoints still need input validation. The service parameter looks like it should be a simple string, but shell=True means semicolons, pipes, and backticks are all interpreted as shell syntax.",
    fix: `import shlex

@app.route('/api/logs')
@admin_required
def view_logs():
    service = request.args.get('service', 'web')
    lines = request.args.get('lines', '100')

    # Validate inputs
    if not service.isalnum() or not lines.isdigit():
        return jsonify({"error": "invalid parameters"}), 400

    result = subprocess.run(
        ['journalctl', '-u', service, '-n', lines, '--no-pager'],
        capture_output=True, text=True
    )
    return jsonify({"service": service, "output": result.stdout})`,
    filename: "log_viewer",
    impact: `<div class="impact-highlight"><strong>Exploitability:</strong> Trivial — inject ; or $() into the service parameter to run arbitrary commands as the web server user. <strong>Business impact:</strong> Full server compromise: read secrets, install backdoors, pivot to internal network.</div>`,
    prevention: `<div class="prevention-item"><strong>Test:</strong> Send service=web;id and verify the response does not contain uid= output from the id command.</div><div class="prevention-item"><strong>Prevention at scale:</strong> Never use shell=True with user input. Pass arguments as a list to subprocess.run(). Ban shell=True in SAST rules.</div>`,
  },
];
