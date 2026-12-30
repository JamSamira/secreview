const CHALLENGES_D13 = [
  // Day 13: Real CVE Patterns
  // ============================================================

  {
    id: "d13_01",
    day: 13,
    order: 1,
    title: "LDAP Lookup Service",
    language: "python",
    difficulty: 4,
    category: "cve-pattern",
    code: `import logging
from flask import Flask, request, jsonify

app = Flask(__name__)
logger = logging.getLogger("audit")

@app.route("/api/users/lookup", methods=["POST"])
def lookup_user():
    """Look up a user by their username or email."""
    username = request.json.get("username", "")

    if not username:
        return jsonify({"error": "Username required"}), 400

    # Log the lookup attempt for audit
    logger.info(f"User lookup requested for: {username}")

    user = find_user_in_directory(username)
    if not user:
        logger.warning(f"User not found: {username}")
        return jsonify({"error": "User not found"}), 404

    return jsonify({
        "name": user.get("cn"),
        "email": user.get("mail"),
        "department": user.get("department")
    })`,
    vulnerableLine: 16,
    options: [
      { text: "Log Injection (Log4Shell pattern)", correct: true },
      { text: "LDAP Injection", correct: false },
      { text: "Information Disclosure", correct: false },
      { text: "No vulnerability present", correct: false }
    ],
    explanation: "User-controlled input is directly interpolated into log messages via f-strings. While Python's logging isn't vulnerable to Log4Shell (that was Java's log4j), log injection is still dangerous: an attacker can inject fake log entries, CRLF sequences to forge log lines, or terminal escape sequences. In Python specifically, if the logging configuration uses a handler that interprets format strings (like syslog with structured logging), injected content could manipulate log parsing and alerting systems.",
    inputTrace: "request.json['username'] → f-string → logger.info() — user input interpolated directly into log messages without sanitization",
    trap: "This pattern directly mirrors Log4Shell (CVE-2021-44228), where user-controlled input in log statements led to remote code execution. While Python's stdlib logging isn't vulnerable to the same JNDI injection, the pattern of logging unsanitized user input is still a vulnerability class (CWE-117): it enables log forging, SIEM confusion, and can interact with downstream log processors.",
    fix: `@app.route("/api/users/lookup", methods=["POST"])
def lookup_user():
    username = request.json.get("username", "")

    if not username:
        return jsonify({"error": "Username required"}), 400

    # Use parameterized logging, not f-strings
    logger.info("User lookup requested for: %s", username)

    user = find_user_in_directory(username)
    if not user:
        logger.warning("User not found: %s", username)
        return jsonify({"error": "User not found"}), 404

    return jsonify({...})`,
    filename: "ldap_lookup",
    impact: `<div class="impact-highlight"><strong>Exploitability:</strong> Critical. These patterns caused real-world breaches. Exploit code is publicly available. <strong>Business impact:</strong> Mass exploitation — when a CVE pattern exists in your code, automated scanners will find it. These are the vulnerabilities that make headlines.</div>`,
    prevention: `<div class="prevention-item"><strong>Test:</strong> Check for the specific CVE pattern with known PoC payloads (adapted to your framework). Subscribe to security advisories for your stack.</div><div class="prevention-item"><strong>Prevention at scale:</strong> Dependency scanning (Dependabot, Snyk). WAF rules for known CVE patterns. Incident response playbook for zero-days. Subscribe to vendor security bulletins for your tech stack.</div>`,
  },

  {
    id: "d13_02",
    day: 13,
    order: 2,
    title: "JWT Algorithm Confusion",
    language: "javascript",
    difficulty: 5,
    category: "cve-pattern",
    code: `const jwt = require('jsonwebtoken');
const fs = require('fs');
const express = require('express');
const router = express.Router();

// RSA public key for verifying tokens from our auth service
const PUBLIC_KEY = fs.readFileSync('./keys/auth-service.pub', 'utf8');

function verifyToken(req, res, next) {
  const token = req.headers.authorization?.replace('Bearer ', '');
  if (!token) {
    return res.status(401).json({ error: 'Token required' });
  }

  try {
    const decoded = jwt.verify(token, PUBLIC_KEY);
    req.user = decoded;
    next();
  } catch (err) {
    return res.status(401).json({ error: 'Invalid token' });
  }
}

router.get('/api/admin/settings', verifyToken, (req, res) => {
  if (req.user.role !== 'admin') {
    return res.status(403).json({ error: 'Admin only' });
  }
  res.json(getAdminSettings());
});

module.exports = router;`,
    vulnerableLine: 17,
    options: [
      { text: "JWT Algorithm Confusion Attack", correct: true },
      { text: "Broken Authentication", correct: false },
      { text: "Hardcoded Key Path", correct: false },
      { text: "No vulnerability present", correct: false }
    ],
    explanation: "jwt.verify() without specifying the allowed algorithms accepts whatever algorithm the token header declares. An attacker can: (1) take the public RSA key (often publicly available), (2) create a new token with algorithm 'HS256' (symmetric), (3) sign it using the public key as the HMAC secret. When jwt.verify is called, it sees 'HS256', uses the provided key (PUBLIC_KEY) as the HMAC secret, and the signature validates. This is CVE-2015-9235.",
    inputTrace: "JWT token header declares algorithm → jwt.verify(token, PUBLIC_KEY) uses that algorithm → attacker uses HS256 with the public key as HMAC secret → signature validates",
    trap: "The setup looks correct: asymmetric RSA keys, public key for verification only. The developer read the docs and used jwt.verify() properly. But without an algorithms whitelist, the library defaults to accepting whatever algorithm the TOKEN claims to use — including symmetric algorithms that treat the public key as a shared secret.",
    fix: `function verifyToken(req, res, next) {
  const token = req.headers.authorization?.replace('Bearer ', '');
  if (!token) {
    return res.status(401).json({ error: 'Token required' });
  }

  try {
    // Always specify allowed algorithms to prevent algorithm confusion
    const decoded = jwt.verify(token, PUBLIC_KEY, {
      algorithms: ['RS256']  // Only accept RSA signatures
    });
    req.user = decoded;
    next();
  } catch (err) {
    return res.status(401).json({ error: 'Invalid token' });
  }
}`,
    filename: "jwt_auth",
    impact: `<div class="impact-highlight"><strong>Exploitability:</strong> Critical. These patterns caused real-world breaches. Exploit code is publicly available. <strong>Business impact:</strong> Mass exploitation — when a CVE pattern exists in your code, automated scanners will find it. These are the vulnerabilities that make headlines.</div>`,
    prevention: `<div class="prevention-item"><strong>Test:</strong> Check for the specific CVE pattern with known PoC payloads (adapted to your framework). Subscribe to security advisories for your stack.</div><div class="prevention-item"><strong>Prevention at scale:</strong> Dependency scanning (Dependabot, Snyk). WAF rules for known CVE patterns. Incident response playbook for zero-days. Subscribe to vendor security bulletins for your tech stack.</div>`,
  },

  {
    id: "d13_03",
    day: 13,
    order: 3,
    title: "Object Merge Utility",
    language: "javascript",
    difficulty: 5,
    category: "cve-pattern",
    code: `const express = require('express');
const router = express.Router();

// CVE-2019-10744 (lodash) pattern
function defaultsDeep(target, ...sources) {
  for (const source of sources) {
    for (const key in source) {
      if (source.hasOwnProperty(key)) {
        if (typeof target[key] === 'object' && typeof source[key] === 'object') {
          defaultsDeep(target[key], source[key]);
        } else if (target[key] === undefined) {
          target[key] = source[key];
        }
      }
    }
  }
  return target;
}

router.post('/api/theme/customize', (req, res) => {
  const defaults = {
    colors: { primary: '#007bff', secondary: '#6c757d' },
    font: { family: 'Inter', size: '16px' },
    layout: { sidebar: true, compact: false }
  };

  const userPrefs = defaultsDeep(defaults, req.body);
  res.json({ theme: userPrefs });
});

module.exports = router;`,
    vulnerableLine: 7,
    options: [
      { text: "Prototype Pollution (CVE-2019-10744 pattern)", correct: true },
      { text: "Mass Assignment", correct: false },
      { text: "Cross-Site Scripting", correct: false },
      { text: "No vulnerability present", correct: false }
    ],
    explanation: "This is the exact pattern from CVE-2019-10744 (lodash.defaultsDeep). The 'for...in' loop iterates over ALL enumerable properties including __proto__. hasOwnProperty check on the source helps but doesn't block __proto__ since JSON.parse creates it as an own property. An attacker sending {\"__proto__\": {\"isAdmin\": true}} pollutes Object.prototype, affecting every object in the application.",
    inputTrace: "req.body → defaultsDeep(defaults, req.body) → 'for key in source' iterates __proto__ → target.__proto__ is Object.prototype → all objects gain polluted properties",
    trap: "hasOwnProperty looks like it should prevent prototype pollution since __proto__ isn't normally an 'own' property. But when JSON is parsed, {\"__proto__\": {\"x\": 1}} creates __proto__ as an own enumerable property of the resulting object. The for...in + hasOwnProperty pattern doesn't protect against this.",
    fix: `function defaultsDeep(target, ...sources) {
  for (const source of sources) {
    for (const key in source) {
      // Block prototype pollution vectors
      if (key === '__proto__' || key === 'constructor' || key === 'prototype') {
        continue;
      }
      if (source.hasOwnProperty(key)) {
        if (typeof target[key] === 'object' && typeof source[key] === 'object'
            && target[key] !== null && source[key] !== null) {
          defaultsDeep(target[key], source[key]);
        } else if (target[key] === undefined) {
          target[key] = source[key];
        }
      }
    }
  }
  return target;
}`,
    filename: "theme_customize",
    impact: `<div class="impact-highlight"><strong>Exploitability:</strong> Critical. These patterns caused real-world breaches. Exploit code is publicly available. <strong>Business impact:</strong> Mass exploitation — when a CVE pattern exists in your code, automated scanners will find it. These are the vulnerabilities that make headlines.</div>`,
    prevention: `<div class="prevention-item"><strong>Test:</strong> Check for the specific CVE pattern with known PoC payloads (adapted to your framework). Subscribe to security advisories for your stack.</div><div class="prevention-item"><strong>Prevention at scale:</strong> Dependency scanning (Dependabot, Snyk). WAF rules for known CVE patterns. Incident response playbook for zero-days. Subscribe to vendor security bulletins for your tech stack.</div>`,
  },

  {
    id: "d13_04",
    day: 13,
    order: 4,
    title: "XML-RPC Handler",
    language: "python",
    difficulty: 4,
    category: "cve-pattern",
    code: `from xml.etree.ElementTree import fromstring
from flask import Flask, request, jsonify

app = Flask(__name__)

@app.route("/api/xmlrpc", methods=["POST"])
def xmlrpc_handler():
    """Handle XML-RPC style requests for legacy integration."""
    content_type = request.content_type or ""
    if "xml" not in content_type.lower():
        return jsonify({"error": "Content-Type must be XML"}), 400

    try:
        body = request.get_data(as_text=True)
        root = fromstring(body)

        method = root.find("methodName").text
        params = []
        for param in root.findall(".//param/value"):
            params.append(param.text)

        result = dispatch_method(method, params)
        return jsonify({"result": result})

    except Exception as e:
        return jsonify({"error": str(e)}), 500`,
    vulnerableLine: 15,
    options: [
      { text: "XML External Entity (XXE) Injection", correct: true },
      { text: "Command Injection via method dispatch", correct: false },
      { text: "Server-Side Request Forgery", correct: false },
      { text: "No vulnerability present", correct: false }
    ],
    explanation: "xml.etree.ElementTree.fromstring() in Python's stdlib is vulnerable to XXE attacks (it doesn't disable external entity resolution by default in older Python versions, and billion-laughs DoS works in all versions). An attacker can send XML with <!ENTITY xxe SYSTEM 'file:///etc/passwd'> to read server files. This mirrors real CVEs in XML-RPC implementations.",
    inputTrace: "request.get_data() → fromstring(body) — raw XML from the request is parsed with Python's default XML parser, which may resolve external entities and is vulnerable to billion-laughs DoS",
    trap: "ElementTree looks safer than lxml because it's part of the stdlib and seems simpler. But it's still an XML parser that processes entities. The content-type check and structured error handling look like security-conscious code, but they don't address the XML parsing vulnerability.",
    fix: `import defusedxml.ElementTree as ET

@app.route("/api/xmlrpc", methods=["POST"])
def xmlrpc_handler():
    content_type = request.content_type or ""
    if "xml" not in content_type.lower():
        return jsonify({"error": "Content-Type must be XML"}), 400

    try:
        body = request.get_data(as_text=True)
        # defusedxml prevents XXE, billion-laughs, and other XML attacks
        root = ET.fromstring(body)
        # ... rest of logic`,
    filename: "xmlrpc_handler",
    impact: `<div class="impact-highlight"><strong>Exploitability:</strong> Critical. These patterns caused real-world breaches. Exploit code is publicly available. <strong>Business impact:</strong> Mass exploitation — when a CVE pattern exists in your code, automated scanners will find it. These are the vulnerabilities that make headlines.</div>`,
    prevention: `<div class="prevention-item"><strong>Test:</strong> Check for the specific CVE pattern with known PoC payloads (adapted to your framework). Subscribe to security advisories for your stack.</div><div class="prevention-item"><strong>Prevention at scale:</strong> Dependency scanning (Dependabot, Snyk). WAF rules for known CVE patterns. Incident response playbook for zero-days. Subscribe to vendor security bulletins for your tech stack.</div>`,
  },

  {
    id: "d13_05",
    day: 13,
    order: 5,
    title: "ERB Template Renderer",
    language: "ruby",
    difficulty: 5,
    category: "cve-pattern",
    code: `class NotificationsController < ApplicationController
  before_action :authenticate_user!

  def preview
    template_name = params[:template]
    variables = params[:variables]&.permit!&.to_h || {}

    # Load the template from our templates directory
    template_path = Rails.root.join("app", "views", "notifications", "#{template_name}.text.erb")

    unless File.exist?(template_path)
      return render json: { error: "Template not found" }, status: :not_found
    end

    template_content = File.read(template_path)
    renderer = ERB.new(template_content)

    # Provide variables to the template
    binding_obj = binding
    variables.each { |k, v| binding_obj.local_variable_set(k.to_sym, v) }

    result = renderer.result(binding_obj)
    render json: { preview: result }
  end
end`,
    vulnerableLine: 19,
    options: [
      { text: "Server-Side Template Injection via ERB", correct: true },
      { text: "Path Traversal", correct: false },
      { text: "Mass Assignment", correct: false },
      { text: "Information Disclosure", correct: false }
    ],
    explanation: "The user-supplied variables are set as local variables in the ERB binding, which means they can contain Ruby code that gets evaluated. If a template references these variables in ERB tags (<%= variable %>), and the attacker can control the variable values, they might not achieve direct RCE through variables alone. However, the .permit! on parameters is dangerous — it permits ALL keys without filtering. And more critically, if the template_name parameter traverses to a user-controlled file (despite the existence check), that file's ERB is evaluated with binding.",
    inputTrace: "params[:variables].permit!.to_h → binding.local_variable_set → ERB.new(template).result(binding) — user-controlled variables injected into an ERB template's binding context",
    trap: "The template is loaded from a fixed directory (not user-uploaded), which seems safe. The File.exist? check prevents loading nonexistent files. But permit! bypasses ALL strong parameters protection — the user can inject any key-value pair into the template's binding. Combined with ERB evaluation, this is a template injection vector.",
    fix: `def preview
    template_name = params[:template]

    # Whitelist allowed templates
    allowed = %w[welcome reset_password invoice]
    unless allowed.include?(template_name)
      return render json: { error: "Template not found" }, status: :not_found
    end

    # Only permit specific, known variables per template
    variables = params.require(:variables).permit(:user_name, :email, :amount)

    template_path = Rails.root.join("app", "views", "notifications", "#{template_name}.text.erb")
    template_content = File.read(template_path)

    # Use a sandboxed renderer or Liquid templates instead of ERB
    result = Liquid::Template.parse(template_content).render(variables.to_h)
    render json: { preview: result }
  end`,
    filename: "notifications_controller",
    impact: `<div class="impact-highlight"><strong>Exploitability:</strong> Critical. These patterns caused real-world breaches. Exploit code is publicly available. <strong>Business impact:</strong> Mass exploitation — when a CVE pattern exists in your code, automated scanners will find it. These are the vulnerabilities that make headlines.</div>`,
    prevention: `<div class="prevention-item"><strong>Test:</strong> Check for the specific CVE pattern with known PoC payloads (adapted to your framework). Subscribe to security advisories for your stack.</div><div class="prevention-item"><strong>Prevention at scale:</strong> Dependency scanning (Dependabot, Snyk). WAF rules for known CVE patterns. Incident response playbook for zero-days. Subscribe to vendor security bulletins for your tech stack.</div>`,
  },

  {
    id: "d13_06",
    day: 13,
    order: 6,
    title: "ZIP Extraction",
    language: "python",
    difficulty: 4,
    category: "cve-pattern",
    code: `import os
import zipfile
from flask import Flask, request, jsonify

app = Flask(__name__)
EXTRACT_DIR = "/var/app/uploads/extracted"

@app.route("/api/files/upload-zip", methods=["POST"])
def upload_zip():
    """Extract an uploaded ZIP file."""
    file = request.files.get("archive")
    if not file:
        return jsonify({"error": "No file provided"}), 400

    zip_path = os.path.join("/tmp", file.filename)
    file.save(zip_path)

    try:
        with zipfile.ZipFile(zip_path, 'r') as zf:
            # Check total uncompressed size (100MB limit)
            total_size = sum(info.file_size for info in zf.infolist())
            if total_size > 100 * 1024 * 1024:
                return jsonify({"error": "Archive too large"}), 400

            zf.extractall(EXTRACT_DIR)

        extracted = os.listdir(EXTRACT_DIR)
        return jsonify({"files": extracted, "count": len(extracted)})
    finally:
        os.unlink(zip_path)`,
    vulnerableLine: 25,
    options: [
      { text: "Zip Slip (Path Traversal via archive)", correct: true },
      { text: "Denial of Service (Zip Bomb)", correct: false },
      { text: "Unsafe File Upload", correct: false },
      { text: "No vulnerability present", correct: false }
    ],
    explanation: "zipfile.extractall() trusts the filenames stored inside the ZIP archive. A malicious ZIP can contain entries with paths like '../../etc/cron.d/evil' (Zip Slip, CVE-2018-1000001 and many language-specific variants). The developer added a zip bomb check (total size), but extractall() will still write files outside EXTRACT_DIR if the archive contains directory traversal filenames.",
    inputTrace: "uploaded ZIP → zipfile.ZipFile() → zf.extractall(EXTRACT_DIR) — filenames inside the ZIP are trusted, allowing writes to arbitrary paths via '../' in entry names",
    trap: "The developer checked for zip bombs (total uncompressed size limit), which shows security awareness. But extractall() with its default behavior trusts the filenames inside the archive. Python 3.12+ added a filter parameter to extractall, but older versions require manual path validation.",
    fix: `with zipfile.ZipFile(zip_path, 'r') as zf:
    total_size = sum(info.file_size for info in zf.infolist())
    if total_size > 100 * 1024 * 1024:
        return jsonify({"error": "Archive too large"}), 400

    # Validate each entry's path before extraction
    for info in zf.infolist():
        target_path = os.path.realpath(os.path.join(EXTRACT_DIR, info.filename))
        if not target_path.startswith(os.path.realpath(EXTRACT_DIR) + os.sep):
            return jsonify({"error": "Malicious archive detected"}), 400

    # Python 3.12+: use the 'data' filter
    zf.extractall(EXTRACT_DIR, filter='data')`,
    filename: "zip_upload",
    impact: `<div class="impact-highlight"><strong>Exploitability:</strong> Critical. These patterns caused real-world breaches. Exploit code is publicly available. <strong>Business impact:</strong> Mass exploitation — when a CVE pattern exists in your code, automated scanners will find it. These are the vulnerabilities that make headlines.</div>`,
    prevention: `<div class="prevention-item"><strong>Test:</strong> Check for the specific CVE pattern with known PoC payloads (adapted to your framework). Subscribe to security advisories for your stack.</div><div class="prevention-item"><strong>Prevention at scale:</strong> Dependency scanning (Dependabot, Snyk). WAF rules for known CVE patterns. Incident response playbook for zero-days. Subscribe to vendor security bulletins for your tech stack.</div>`,
  },

  {
    id: "d13_07",
    day: 13,
    order: 7,
    title: "URL Parser Differential",
    language: "ruby",
    difficulty: 5,
    category: "cve-pattern",
    code: `require 'uri'
require 'net/http'

class WebhookService
  ALLOWED_HOSTS = %w[api.stripe.com api.twilio.com hooks.slack.com].freeze

  def self.send_webhook(url, payload)
    parsed = URI.parse(url)

    unless ALLOWED_HOSTS.include?(parsed.host)
      raise SecurityError, "Host not in allowlist: #{parsed.host}"
    end

    unless %w[http https].include?(parsed.scheme)
      raise SecurityError, "Only HTTP(S) allowed"
    end

    uri = URI(url)
    http = Net::HTTP.new(uri.host, uri.port)
    http.use_ssl = (uri.scheme == 'https')
    http.open_timeout = 5
    http.read_timeout = 10

    request = Net::HTTP::Post.new(uri.path)
    request.body = payload.to_json
    request['Content-Type'] = 'application/json'

    http.request(request)
  end
end`,
    vulnerableLine: 9,
    options: [
      { text: "SSRF via URL Parser Differential", correct: true },
      { text: "Information Disclosure", correct: false },
      { text: "Broken Access Control", correct: false },
      { text: "No vulnerability present", correct: false }
    ],
    explanation: "The URL is parsed TWICE: once with URI.parse for validation and once with URI() for the actual request. Different URL parsers (or the same parser with different inputs) can interpret the same URL differently. For example, 'http://api.stripe.com@evil.com/path' — URI.parse may extract the host as 'api.stripe.com' while the HTTP library connects to 'evil.com' (treating the first part as userinfo). This is a URL parser differential / confusion attack.",
    inputTrace: "url → URI.parse(url).host for allowlist check → URI(url) for actual HTTP request — two separate parse operations on the same URL can produce different hosts",
    trap: "The developer implemented a strict host allowlist, which is the correct approach for SSRF prevention. But parsing the URL twice creates a discrepancy opportunity. The allowlist check passes on the first parse's interpretation, while the actual HTTP request uses the second parse's interpretation. This is a known attack class (URL parser confusion) that has affected many real-world SSRF protections.",
    fix: `def self.send_webhook(url, payload)
    # Parse ONCE and use the same parsed result for both validation and request
    uri = URI.parse(url)

    unless ALLOWED_HOSTS.include?(uri.host)
      raise SecurityError, "Host not in allowlist: #{uri.host}"
    end

    unless %w[http https].include?(uri.scheme)
      raise SecurityError, "Only HTTP(S) allowed"
    end

    # Reject URLs with userinfo (user:pass@host)
    if uri.userinfo
      raise SecurityError, "URLs with credentials not allowed"
    end

    http = Net::HTTP.new(uri.host, uri.port)
    http.use_ssl = (uri.scheme == 'https')
    # ... rest using the same uri object`,
    filename: "webhook_service",
    impact: `<div class="impact-highlight"><strong>Exploitability:</strong> Critical. These patterns caused real-world breaches. Exploit code is publicly available. <strong>Business impact:</strong> Mass exploitation — when a CVE pattern exists in your code, automated scanners will find it. These are the vulnerabilities that make headlines.</div>`,
    prevention: `<div class="prevention-item"><strong>Test:</strong> Check for the specific CVE pattern with known PoC payloads (adapted to your framework). Subscribe to security advisories for your stack.</div><div class="prevention-item"><strong>Prevention at scale:</strong> Dependency scanning (Dependabot, Snyk). WAF rules for known CVE patterns. Incident response playbook for zero-days. Subscribe to vendor security bulletins for your tech stack.</div>`,
  },

  // ============================================================
];
