const CHALLENGES_D09 = [
  // Day 9: File Operations & SSRF
  // ============================================================

  {
    id: "d09_01",
    day: 9,
    order: 1,
    title: "Document Export",
    language: "python",
    difficulty: 3,
    category: "path-traversal",
    code: `import os
from flask import Flask, request, send_file, abort

app = Flask(__name__)
EXPORT_DIR = "/var/app/exports"

@app.route("/api/documents/export/<filename>")
def export_document(filename):
    """Serve an exported document file."""
    if not filename:
        abort(400)

    # Security: only allow PDF and CSV exports
    allowed_extensions = [".pdf", ".csv", ".xlsx"]
    ext = os.path.splitext(filename)[1].lower()
    if ext not in allowed_extensions:
        abort(403, "File type not allowed")

    filepath = os.path.join(EXPORT_DIR, filename)

    if not os.path.exists(filepath):
        abort(404)

    return send_file(filepath, as_attachment=True)`,
    vulnerableLine: 20,
    options: [
      { text: "Path Traversal", correct: true },
      { text: "Information Disclosure", correct: false },
      { text: "Broken Access Control", correct: false },
      { text: "No vulnerability present", correct: false }
    ],
    explanation: "The filename comes directly from the URL path and is passed to os.path.join() without sanitization. An attacker can use ../../etc/passwd.pdf or ..%2F..%2Fetc%2Fpasswd to traverse out of EXPORT_DIR. The extension check can be bypassed with filenames like ../../etc/passwd%00.pdf (null byte) or ../../secret.csv.",
    inputTrace: "URL path <filename> → os.path.join(EXPORT_DIR, filename) → send_file(filepath) — user-controlled filename joined to base path without canonicalization or containment check",
    trap: "The developer added an extension whitelist, which feels like security hardening. But the check only validates the extension, not the path components. A file named '../../etc/passwd.csv' passes the extension check and traverses the filesystem.",
    fix: `@app.route("/api/documents/export/<filename>")
def export_document(filename):
    if not filename:
        abort(400)

    # Reject any path separators
    if os.sep in filename or '/' in filename or '..' in filename:
        abort(400, "Invalid filename")

    allowed_extensions = [".pdf", ".csv", ".xlsx"]
    ext = os.path.splitext(filename)[1].lower()
    if ext not in allowed_extensions:
        abort(403, "File type not allowed")

    filepath = os.path.join(EXPORT_DIR, filename)

    # Verify resolved path is within EXPORT_DIR
    real_path = os.path.realpath(filepath)
    if not real_path.startswith(os.path.realpath(EXPORT_DIR) + os.sep):
        abort(403)

    if not os.path.exists(real_path):
        abort(404)

    return send_file(real_path, as_attachment=True)`,
    filename: "document_export",
    impact: `<div class="impact-highlight"><strong>Exploitability:</strong> High. ../ sequences bypass naive checks. Null bytes and URL encoding provide bypass variants. <strong>Business impact:</strong> Read source code, configuration files with database credentials, /etc/shadow, cloud metadata. Write access enables web shell upload and full compromise.</div>`,
    prevention: `<div class="prevention-item"><strong>Test:</strong> Send ../../../etc/passwd, ..%2F..%2F, and ..\\..\\  as file path components. Verify they're rejected or resolved safely.</div><div class="prevention-item"><strong>Prevention at scale:</strong> Use realpath() and verify the resolved path starts with the allowed directory. Never join user input with file paths directly. Chroot/container isolation as defense in depth.</div>`,
  },

  {
    id: "d09_02",
    day: 9,
    order: 2,
    title: "Image Proxy",
    language: "javascript",
    difficulty: 3,
    category: "ssrf",
    code: `const express = require('express');
const axios = require('axios');
const router = express.Router();

router.get('/api/image-proxy', async (req, res) => {
  const { url } = req.query;

  if (!url) {
    return res.status(400).json({ error: 'URL required' });
  }

  // Only allow image content types
  try {
    const response = await axios.get(url, {
      responseType: 'arraybuffer',
      timeout: 5000,
      maxContentLength: 10 * 1024 * 1024
    });

    const contentType = response.headers['content-type'];
    if (!contentType || !contentType.startsWith('image/')) {
      return res.status(400).json({ error: 'Not an image' });
    }

    res.set('Content-Type', contentType);
    res.send(response.data);
  } catch (err) {
    res.status(502).json({ error: 'Failed to fetch image' });
  }
});

module.exports = router;`,
    vulnerableLine: 14,
    options: [
      { text: "Server-Side Request Forgery (SSRF)", correct: true },
      { text: "Cross-Site Scripting (XSS)", correct: false },
      { text: "Open Redirect", correct: false },
      { text: "Information Disclosure", correct: false }
    ],
    explanation: "The endpoint fetches any URL the user provides without validating the target. An attacker can pass internal URLs like http://169.254.169.254/latest/meta-data/ (AWS metadata), http://localhost:6379/ (internal Redis), or http://10.0.0.1/admin to access internal services from the server's network position.",
    inputTrace: "req.query.url → axios.get(url) — user-supplied URL fetched directly by the server without host/IP validation",
    trap: "The developer added several protections: timeout, max content length, and content-type validation. These protect against resource exhaustion and non-image content, but they do nothing to prevent SSRF. The content-type check happens AFTER the request is made — the internal service has already been contacted.",
    fix: `const { URL } = require('url');
const dns = require('dns').promises;

const BLOCKED_RANGES = [
  /^127\\./, /^10\\./, /^172\\.(1[6-9]|2\\d|3[01])\\./, /^192\\.168\\./,
  /^169\\.254\\./, /^0\\./, /^::1$/, /^fc00:/, /^fe80:/
];

async function isInternalUrl(urlStr) {
  const parsed = new URL(urlStr);
  if (!['http:', 'https:'].includes(parsed.protocol)) return true;
  const { address } = await dns.lookup(parsed.hostname);
  return BLOCKED_RANGES.some(r => r.test(address));
}

router.get('/api/image-proxy', async (req, res) => {
  const { url } = req.query;
  if (!url) return res.status(400).json({ error: 'URL required' });

  if (await isInternalUrl(url)) {
    return res.status(403).json({ error: 'Internal URLs not allowed' });
  }
  // ... rest of fetch logic
});`,
    filename: "image_proxy",
    impact: `<div class="impact-highlight"><strong>Exploitability:</strong> High. The Capital One breach (2019) was SSRF to cloud metadata. <strong>Business impact:</strong> Access cloud metadata (IAM credentials), internal services, databases behind the firewall. Can pivot to RCE via internal admin panels. Cloud environments are especially vulnerable.</div>`,
    prevention: `<div class="prevention-item"><strong>Test:</strong> Pass internal IPs (127.0.0.1, 169.254.169.254, 10.x.x.x), DNS rebinding payloads, and URL-encoded variants. Verify they're blocked.</div><div class="prevention-item"><strong>Prevention at scale:</strong> Allowlist of permitted domains/IPs. Resolve DNS before checking (prevent rebinding). Block RFC 1918 ranges. Use a proxy with egress filtering. IMDSv2 on cloud instances.</div>`,
  },

  {
    id: "d09_03",
    day: 9,
    order: 3,
    title: "Attachment Download",
    language: "ruby",
    difficulty: 3,
    category: "path-traversal",
    code: `class AttachmentsController < ApplicationController
  before_action :authenticate_user!

  ATTACHMENT_DIR = Rails.root.join("storage", "attachments")

  def show
    filename = params[:filename]
    return head :bad_request if filename.blank?

    # Remove any directory components for safety
    safe_name = File.basename(filename)
    filepath = File.join(ATTACHMENT_DIR.to_s, safe_name)

    unless File.exist?(filepath)
      return render json: { error: "Not found" }, status: :not_found
    end

    send_file filepath,
      disposition: params[:disposition] || "attachment"
  end
end`,
    vulnerableLine: 18,
    options: [
      { text: "HTTP Response Header Injection", correct: true },
      { text: "Path Traversal", correct: false },
      { text: "Broken Access Control", correct: false },
      { text: "No vulnerability present", correct: false }
    ],
    explanation: "While the path traversal is correctly mitigated with File.basename, the disposition parameter comes directly from user input. send_file passes this into the Content-Disposition header. An attacker can inject header values, potentially setting malicious Content-Type or injecting other headers via CRLF sequences in the disposition parameter.",
    inputTrace: "params[:disposition] → send_file(..., disposition: params[:disposition]) — user-controlled value injected directly into an HTTP response header",
    trap: "The developer correctly used File.basename to prevent path traversal — that part is solid. But they then introduced a different vulnerability by letting the user control the Content-Disposition header value. This is easy to miss because the path traversal fix draws all the reviewer's attention.",
    fix: `def show
    filename = params[:filename]
    return head :bad_request if filename.blank?

    safe_name = File.basename(filename)
    filepath = File.join(ATTACHMENT_DIR.to_s, safe_name)

    unless File.exist?(filepath)
      return render json: { error: "Not found" }, status: :not_found
    end

    disposition = params[:disposition] == "inline" ? "inline" : "attachment"
    send_file filepath, disposition: disposition
  end`,
    filename: "attachments_controller",
    impact: `<div class="impact-highlight"><strong>Exploitability:</strong> High. ../ sequences bypass naive checks. Null bytes and URL encoding provide bypass variants. <strong>Business impact:</strong> Read source code, configuration files with database credentials, /etc/shadow, cloud metadata. Write access enables web shell upload and full compromise.</div>`,
    prevention: `<div class="prevention-item"><strong>Test:</strong> Send ../../../etc/passwd, ..%2F..%2F, and ..\\..\\  as file path components. Verify they're rejected or resolved safely.</div><div class="prevention-item"><strong>Prevention at scale:</strong> Use realpath() and verify the resolved path starts with the allowed directory. Never join user input with file paths directly. Chroot/container isolation as defense in depth.</div>`,
  },

  {
    id: "d09_04",
    day: 9,
    order: 4,
    title: "Webhook URL Validator",
    language: "python",
    difficulty: 4,
    category: "ssrf",
    code: `import requests
from urllib.parse import urlparse
from flask import Flask, request, jsonify

app = Flask(__name__)

BLOCKED_HOSTS = ["localhost", "127.0.0.1", "0.0.0.0", "169.254.169.254"]

@app.route("/api/webhooks/test", methods=["POST"])
def test_webhook():
    """Test a webhook URL by sending a sample payload."""
    url = request.json.get("url")
    if not url:
        return jsonify({"error": "URL required"}), 400

    parsed = urlparse(url)

    if parsed.hostname in BLOCKED_HOSTS:
        return jsonify({"error": "Internal hosts not allowed"}), 403

    if parsed.scheme not in ("http", "https"):
        return jsonify({"error": "HTTP(S) only"}), 403

    try:
        resp = requests.post(url, json={"test": True}, timeout=5)
        return jsonify({"status": resp.status_code})
    except requests.RequestException:
        return jsonify({"error": "Failed to reach webhook"}), 502`,
    vulnerableLine: 19,
    options: [
      { text: "Server-Side Request Forgery (SSRF)", correct: true },
      { text: "Open Redirect", correct: false },
      { text: "Broken Authentication", correct: false },
      { text: "No vulnerability present", correct: false }
    ],
    explanation: "The blocklist is trivially bypassable. Attackers can use: 0x7f000001 (hex IP), 2130706433 (decimal IP), 017700000001 (octal), [::1] (IPv6 localhost), DNS rebinding (attacker domain resolving to 127.0.0.1), or cloud metadata via alternative IPs (169.254.169.254 as a decimal). A hostname check on the URL doesn't prevent DNS-based bypasses.",
    inputTrace: "request.json['url'] → urlparse() → hostname blocklist check → requests.post(url) — URL validated against an incomplete blocklist, then fetched by the server",
    trap: "The developer clearly thought about SSRF — they added a blocklist of internal hosts, scheme validation, and a timeout. This looks like a well-defended endpoint. But blocklists for SSRF are fundamentally flawed: there are too many representations of internal IPs, and DNS rebinding attacks bypass hostname checks entirely.",
    fix: `import ipaddress
import socket
from urllib.parse import urlparse

def is_safe_url(url):
    parsed = urlparse(url)
    if parsed.scheme not in ("http", "https"):
        return False

    try:
        # Resolve hostname to IP BEFORE making the request
        ip = socket.getaddrinfo(parsed.hostname, parsed.port or 443)[0][4][0]
        addr = ipaddress.ip_address(ip)

        # Block all private, loopback, link-local, and reserved ranges
        if addr.is_private or addr.is_loopback or addr.is_link_local or addr.is_reserved:
            return False
        return True
    except (socket.gaierror, ValueError):
        return False`,
    filename: "webhook_test",
    impact: `<div class="impact-highlight"><strong>Exploitability:</strong> High. The Capital One breach (2019) was SSRF to cloud metadata. <strong>Business impact:</strong> Access cloud metadata (IAM credentials), internal services, databases behind the firewall. Can pivot to RCE via internal admin panels. Cloud environments are especially vulnerable.</div>`,
    prevention: `<div class="prevention-item"><strong>Test:</strong> Pass internal IPs (127.0.0.1, 169.254.169.254, 10.x.x.x), DNS rebinding payloads, and URL-encoded variants. Verify they're blocked.</div><div class="prevention-item"><strong>Prevention at scale:</strong> Allowlist of permitted domains/IPs. Resolve DNS before checking (prevent rebinding). Block RFC 1918 ranges. Use a proxy with egress filtering. IMDSv2 on cloud instances.</div>`,
  },

  {
    id: "d09_05",
    day: 9,
    order: 5,
    title: "Avatar Upload",
    language: "javascript",
    difficulty: 3,
    category: "file-upload",
    code: `const express = require('express');
const multer = require('multer');
const path = require('path');
const fs = require('fs');
const router = express.Router();

const UPLOAD_DIR = path.join(__dirname, '..', 'public', 'avatars');

const storage = multer.diskStorage({
  destination: UPLOAD_DIR,
  filename: (req, file, cb) => {
    const ext = path.extname(file.originalname);
    cb(null, req.user.id + ext);
  }
});

const upload = multer({
  storage,
  limits: { fileSize: 2 * 1024 * 1024 },
  fileFilter: (req, file, cb) => {
    if (file.mimetype.startsWith('image/')) {
      cb(null, true);
    } else {
      cb(new Error('Only images allowed'));
    }
  }
});

router.post('/api/avatar', upload.single('avatar'), (req, res) => {
  res.json({ url: '/avatars/' + req.file.filename });
});

module.exports = router;`,
    vulnerableLine: 13,
    options: [
      { text: "Unsafe File Upload", correct: true },
      { text: "Path Traversal", correct: false },
      { text: "Cross-Site Scripting (XSS)", correct: false },
      { text: "No vulnerability present", correct: false }
    ],
    explanation: "The file extension comes from file.originalname, which is user-controlled. The mimetype check only validates the MIME type sent by the client, which is also user-controlled. An attacker can upload a file named 'evil.html' with mimetype 'image/png', and it will be saved to the public directory as '{userId}.html' — a stored XSS vector served directly by the web server.",
    inputTrace: "file.originalname → path.extname() → saved as userId + ext in public/avatars/ — user-controlled extension determines the file served by the web server, and mimetype is client-provided, not verified",
    trap: "The code has file size limits, a mimetype filter, and uses the user's ID as the filename (preventing name collisions). But file.mimetype is set by the client's request headers, not by inspecting the file content. And path.extname(file.originalname) lets the attacker control the file extension.",
    fix: `const ALLOWED_EXTENSIONS = ['.jpg', '.jpeg', '.png', '.gif', '.webp'];

const storage = multer.diskStorage({
  destination: UPLOAD_DIR,
  filename: (req, file, cb) => {
    // Force a safe extension regardless of original name
    cb(null, req.user.id + '.png');
  }
});

const upload = multer({
  storage,
  limits: { fileSize: 2 * 1024 * 1024 },
  fileFilter: (req, file, cb) => {
    const ext = path.extname(file.originalname).toLowerCase();
    if (ALLOWED_EXTENSIONS.includes(ext) && file.mimetype.startsWith('image/')) {
      cb(null, true);
    } else {
      cb(new Error('Only images allowed'));
    }
  }
});
// Also: validate file content with a library like 'file-type'`,
    filename: "avatar_upload",
    impact: `<div class="impact-highlight"><strong>Exploitability:</strong> High. Upload a web shell disguised as an image, then execute it. <strong>Business impact:</strong> Remote code execution, persistent backdoor. Even without RCE, stored XSS via SVG/HTML uploads. Large file uploads cause DoS.</div>`,
    prevention: `<div class="prevention-item"><strong>Test:</strong> Upload a .php/.py/.rb file renamed to .jpg. Upload a polyglot file (valid image + embedded script). Verify content-type checking and execution prevention.</div><div class="prevention-item"><strong>Prevention at scale:</strong> Store uploads outside the web root or in blob storage. Validate content-type by magic bytes, not extension. Set Content-Disposition: attachment. Scan with ClamAV.</div>`,
  },

  {
    id: "d09_06",
    day: 9,
    order: 6,
    title: "OAuth Callback",
    language: "ruby",
    difficulty: 3,
    category: "open-redirect",
    code: `class OauthController < ApplicationController
  def callback
    code = params[:code]
    state = params[:state]
    return_to = params[:return_to] || "/"

    unless valid_state_token?(state)
      return redirect_to login_path, alert: "Invalid state"
    end

    token = exchange_code_for_token(code)
    unless token
      return redirect_to login_path, alert: "Auth failed"
    end

    session[:access_token] = token
    session[:user] = fetch_user_info(token)

    # Redirect back to where the user came from
    redirect_to return_to
  end

  private

  def valid_state_token?(state)
    state.present? && state == session.delete(:oauth_state)
  end
end`,
    vulnerableLine: 19,
    options: [
      { text: "Open Redirect", correct: true },
      { text: "Broken Authentication", correct: false },
      { text: "Cross-Site Request Forgery", correct: false },
      { text: "No vulnerability present", correct: false }
    ],
    explanation: "The return_to parameter is user-controlled and used directly in redirect_to. An attacker can craft a login link with return_to=https://evil.com/phish and after the legitimate OAuth flow completes, the user is redirected to the attacker's site — which can mimic the login page to steal credentials.",
    inputTrace: "params[:return_to] → redirect_to return_to — user-controlled URL parameter used as redirect target after authentication",
    trap: "The OAuth flow is well-implemented: state parameter validation, proper code exchange, session management. This looks like a security-conscious developer's work. The open redirect hides inside the post-auth convenience feature, which feels harmless because the user just authenticated successfully.",
    fix: `def callback
    code = params[:code]
    state = params[:state]
    return_to = params[:return_to] || "/"

    # Only allow relative redirects to prevent open redirect
    unless return_to.start_with?("/") && !return_to.start_with?("//")
      return_to = "/"
    end

    # ... rest of auth flow
    redirect_to return_to
  end`,
    filename: "oauth_controller",
    impact: `<div class="impact-highlight"><strong>Exploitability:</strong> Medium. Requires social engineering (crafted link). <strong>Business impact:</strong> Phishing amplification — the URL starts with your trusted domain. OAuth token theft if redirect_uri is vulnerable. Can chain with SSRF.</div>`,
    prevention: `<div class="prevention-item"><strong>Test:</strong> Send redirect targets like //evil.com, /\\evil.com, and javascript: URLs. Verify only relative paths or allowlisted domains are accepted.</div><div class="prevention-item"><strong>Prevention at scale:</strong> Allowlist of permitted redirect domains. Use relative URLs only. Never pass user input directly to redirect functions. OAuth callback URL validation.</div>`,
  },

  {
    id: "d09_07",
    day: 9,
    order: 7,
    title: "PDF Generator",
    language: "python",
    difficulty: 4,
    category: "ssrf",
    code: `import subprocess
from flask import Flask, request, send_file, jsonify
import tempfile
import os

app = Flask(__name__)

@app.route("/api/pdf/generate", methods=["POST"])
def generate_pdf():
    """Generate a PDF from an HTML template URL."""
    template_url = request.json.get("template_url")
    if not template_url:
        return jsonify({"error": "template_url required"}), 400

    # Validate it looks like a URL
    if not template_url.startswith(("http://", "https://")):
        return jsonify({"error": "Must be HTTP(S) URL"}), 400

    output_path = tempfile.mktemp(suffix=".pdf")

    try:
        result = subprocess.run(
            ["wkhtmltopdf", "--disable-javascript", template_url, output_path],
            capture_output=True,
            timeout=30
        )
        if result.returncode != 0:
            return jsonify({"error": "PDF generation failed"}), 500

        return send_file(output_path, mimetype="application/pdf")
    finally:
        if os.path.exists(output_path):
            os.unlink(output_path)`,
    vulnerableLine: 23,
    options: [
      { text: "Server-Side Request Forgery (SSRF)", correct: true },
      { text: "Command Injection", correct: false },
      { text: "Path Traversal", correct: false },
      { text: "Unsafe File Upload", correct: false }
    ],
    explanation: "wkhtmltopdf fetches the URL from the server's network, enabling SSRF. Even with --disable-javascript, the tool will follow redirects, load images and stylesheets from arbitrary URLs, and can access internal services. Additionally, file:// URLs aren't blocked by the http/https check in older versions of wkhtmltopdf that follow redirects to file:// URIs.",
    inputTrace: "request.json['template_url'] → subprocess.run(['wkhtmltopdf', ..., template_url, ...]) — user-supplied URL fetched by wkhtmltopdf from the server's network context",
    trap: "The developer disabled JavaScript (a common hardening step) and validated the URL scheme. These look like security measures. But wkhtmltopdf itself is the SSRF vector — it fetches the URL, loads linked resources, and follows redirects, all from the server's network. The scheme check doesn't prevent redirects to internal resources.",
    fix: `# Use a URL allowlist or fetch the content first with SSRF protections
# Then pass the local HTML file to wkhtmltopdf

import ipaddress, socket
from urllib.parse import urlparse

def is_safe_url(url):
    parsed = urlparse(url)
    hostname = parsed.hostname
    ip = socket.getaddrinfo(hostname, None)[0][4][0]
    addr = ipaddress.ip_address(ip)
    return not (addr.is_private or addr.is_loopback or addr.is_link_local)

@app.route("/api/pdf/generate", methods=["POST"])
def generate_pdf():
    template_url = request.json.get("template_url")
    if not template_url or not is_safe_url(template_url):
        return jsonify({"error": "Invalid URL"}), 400

    # Fetch HTML content ourselves with SSRF protections
    resp = requests.get(template_url, timeout=5)
    html_path = tempfile.mktemp(suffix=".html")
    with open(html_path, "w") as f:
        f.write(resp.text)

    # Pass local file to wkhtmltopdf instead of a URL
    subprocess.run(["wkhtmltopdf", "--disable-javascript",
                    "--disable-local-file-access", html_path, output_path])`,
    filename: "pdf_generator",
    impact: `<div class="impact-highlight"><strong>Exploitability:</strong> High. The Capital One breach (2019) was SSRF to cloud metadata. <strong>Business impact:</strong> Access cloud metadata (IAM credentials), internal services, databases behind the firewall. Can pivot to RCE via internal admin panels. Cloud environments are especially vulnerable.</div>`,
    prevention: `<div class="prevention-item"><strong>Test:</strong> Pass internal IPs (127.0.0.1, 169.254.169.254, 10.x.x.x), DNS rebinding payloads, and URL-encoded variants. Verify they're blocked.</div><div class="prevention-item"><strong>Prevention at scale:</strong> Allowlist of permitted domains/IPs. Resolve DNS before checking (prevent rebinding). Block RFC 1918 ranges. Use a proxy with egress filtering. IMDSv2 on cloud instances.</div>`,
  },

  // ============================================================
];
