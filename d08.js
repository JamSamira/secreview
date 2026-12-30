const CHALLENGES_D08 = [
  // Day 8: Deserialization & Prototype Pollution
  // ============================================================

  {
    id: "d08_01",
    day: 8,
    order: 1,
    title: "Config Import Endpoint",
    language: "python",
    difficulty: 3,
    category: "deserialization",
    code: `import yaml
from flask import Flask, request, jsonify

app = Flask(__name__)

@app.route("/api/config/import", methods=["POST"])
def import_config():
    """Import configuration from a YAML file upload."""
    config_file = request.files.get("config")
    if not config_file:
        return jsonify({"error": "No file provided"}), 400

    content = config_file.read().decode("utf-8")
    config = yaml.load(content, Loader=yaml.Loader)

    # Validate required keys
    required = ["database", "cache", "logging"]
    for key in required:
        if key not in config:
            return jsonify({"error": f"Missing key: {key}"}), 422

    save_config(config)
    return jsonify({"status": "imported"})`,
    vulnerableLine: 14,
    options: [
      { text: "Unsafe Deserialization", correct: true },
      { text: "Path Traversal", correct: false },
      { text: "XML External Entity (XXE)", correct: false },
      { text: "Broken Access Control", correct: false }
    ],
    explanation: "yaml.load() with yaml.Loader (or without specifying SafeLoader) can deserialize arbitrary Python objects. An attacker can craft a YAML file with !!python/object tags to execute arbitrary code on the server during parsing.",
    inputTrace: "request.files['config'] → .read().decode() → yaml.load(content, Loader=yaml.Loader) — file content deserialized with the full (unsafe) YAML Loader",
    trap: "The code looks like a simple config file importer with validation. The yaml.Loader argument even looks deliberate and correct. But yaml.Loader is the FULL loader that allows arbitrary object construction — yaml.SafeLoader is the safe alternative.",
    fix: `import yaml
from flask import Flask, request, jsonify

app = Flask(__name__)

@app.route("/api/config/import", methods=["POST"])
def import_config():
    """Import configuration from a YAML file upload."""
    config_file = request.files.get("config")
    if not config_file:
        return jsonify({"error": "No file provided"}), 400

    content = config_file.read().decode("utf-8")
    config = yaml.safe_load(content)

    required = ["database", "cache", "logging"]
    for key in required:
        if key not in config:
            return jsonify({"error": f"Missing key: {key}"}), 422

    save_config(config)
    return jsonify({"status": "imported"})`,
    filename: "config_import",
    impact: `<div class="impact-highlight"><strong>Exploitability:</strong> Critical. Deserialization of untrusted data almost always leads to RCE. Gadget chains are well-documented for Python pickle, Ruby Marshal, Java ObjectInputStream. <strong>Business impact:</strong> Full server compromise. The Equifax breach (2017) involved deserialization. Difficult to detect at the network level.</div>`,
    prevention: `<div class="prevention-item"><strong>Test:</strong> Send a crafted pickle/Marshal/YAML payload that calls os.system and verify it's rejected.</div><div class="prevention-item"><strong>Prevention at scale:</strong> Ban pickle.loads, Marshal.load, yaml.load (use safe_load). Semgrep rules for unsafe deserialization. Use JSON for data exchange. If you must deserialize, use an allowlist of classes.</div>`,
  },

  {
    id: "d08_02",
    day: 8,
    order: 2,
    title: "Session Restore",
    language: "ruby",
    difficulty: 3,
    category: "deserialization",
    code: `class SessionController < ApplicationController
  # Restore a user's saved session from a cookie
  def restore
    session_data = cookies[:saved_session]
    return head :not_found unless session_data

    begin
      decoded = Base64.decode64(session_data)
      restored = Marshal.load(decoded)

      session[:user_id] = restored[:user_id]
      session[:preferences] = restored[:preferences]
      redirect_to dashboard_path
    rescue ArgumentError, TypeError
      cookies.delete(:saved_session)
      redirect_to login_path
    end
  end
end`,
    vulnerableLine: 9,
    options: [
      { text: "Unsafe Deserialization", correct: true },
      { text: "Broken Authentication", correct: false },
      { text: "Insecure Cookie Storage", correct: false },
      { text: "Open Redirect", correct: false }
    ],
    explanation: "Marshal.load on user-controlled input can instantiate arbitrary Ruby objects and execute code. The Base64 encoding provides no security — an attacker crafts a malicious Ruby object, Base64-encodes it, and places it in the cookie.",
    inputTrace: "cookies[:saved_session] → Base64.decode64() → Marshal.load() — cookie value decoded and deserialized with Marshal, which can instantiate any Ruby class",
    trap: "The error handling and the Base64 decoding make it look like the developer thought about safety. But Marshal.load is Ruby's equivalent of Python's pickle — it can run arbitrary code during deserialization, and the rescue block only catches format errors, not exploitation.",
    fix: `class SessionController < ApplicationController
  def restore
    session_data = cookies.signed[:saved_session]
    return head :not_found unless session_data

    begin
      restored = JSON.parse(session_data, symbolize_names: true)

      session[:user_id] = restored[:user_id]
      session[:preferences] = restored[:preferences]
      redirect_to dashboard_path
    rescue JSON::ParserError
      cookies.delete(:saved_session)
      redirect_to login_path
    end
  end
end`,
    filename: "session_controller",
    impact: `<div class="impact-highlight"><strong>Exploitability:</strong> Critical. Deserialization of untrusted data almost always leads to RCE. Gadget chains are well-documented for Python pickle, Ruby Marshal, Java ObjectInputStream. <strong>Business impact:</strong> Full server compromise. The Equifax breach (2017) involved deserialization. Difficult to detect at the network level.</div>`,
    prevention: `<div class="prevention-item"><strong>Test:</strong> Send a crafted pickle/Marshal/YAML payload that calls os.system and verify it's rejected.</div><div class="prevention-item"><strong>Prevention at scale:</strong> Ban pickle.loads, Marshal.load, yaml.load (use safe_load). Semgrep rules for unsafe deserialization. Use JSON for data exchange. If you must deserialize, use an allowlist of classes.</div>`,
  },

  {
    id: "d08_03",
    day: 8,
    order: 3,
    title: "Deep Merge Settings",
    language: "javascript",
    difficulty: 3,
    category: "prototype-pollution",
    code: `const express = require('express');
const router = express.Router();

function deepMerge(target, source) {
  for (const key of Object.keys(source)) {
    if (source[key] && typeof source[key] === 'object' && !Array.isArray(source[key])) {
      if (!target[key]) target[key] = {};
      deepMerge(target[key], source[key]);
    } else {
      target[key] = source[key];
    }
  }
  return target;
}

router.put('/api/user/settings', async (req, res) => {
  const userId = req.user.id;
  const currentSettings = await Settings.findByUserId(userId);
  const updated = deepMerge(currentSettings, req.body);
  await Settings.save(userId, updated);
  res.json({ status: 'updated', settings: updated });
});

module.exports = router;`,
    vulnerableLine: 5,
    options: [
      { text: "Prototype Pollution", correct: true },
      { text: "Mass Assignment", correct: false },
      { text: "SQL Injection", correct: false },
      { text: "Insecure Direct Object Reference", correct: false }
    ],
    explanation: "The deepMerge function uses Object.keys(source) but doesn't filter out __proto__ or constructor.prototype. An attacker sending {\"__proto__\": {\"isAdmin\": true}} would pollute Object.prototype, affecting every object in the application.",
    inputTrace: "req.body → deepMerge(currentSettings, req.body) — user-supplied JSON recursively merged into an existing object without prototype key filtering",
    trap: "The function looks like a typical utility deep merge — the kind you see in every settings endpoint. Object.keys() seems safe because it only returns own enumerable properties, and it does. But __proto__ IS an own property when set via JSON.parse, and assigning to target['__proto__'] writes to the prototype chain.",
    fix: `function deepMerge(target, source) {
  for (const key of Object.keys(source)) {
    if (key === '__proto__' || key === 'constructor' || key === 'prototype') {
      continue;
    }
    if (source[key] && typeof source[key] === 'object' && !Array.isArray(source[key])) {
      if (!target[key]) target[key] = {};
      deepMerge(target[key], source[key]);
    } else {
      target[key] = source[key];
    }
  }
  return target;
}`,
    filename: "settings_router",
    impact: `<div class="impact-highlight"><strong>Exploitability:</strong> Medium-High. Polluting Object.prototype affects every object in the application. <strong>Business impact:</strong> Denial of service, authentication bypass (polluting isAdmin), or RCE if the polluted property reaches a dangerous sink (child_process, eval).</div>`,
    prevention: `<div class="prevention-item"><strong>Test:</strong> Send <code>{"__proto__": {"isAdmin": true}}</code> and verify Object.prototype is not affected.</div><div class="prevention-item"><strong>Prevention at scale:</strong> Use Object.create(null) for dictionaries. Freeze prototypes. Use Map instead of plain objects for user-controlled keys. Lint for recursive merge/extend without __proto__ filtering.</div>`,
  },

  {
    id: "d08_04",
    day: 8,
    order: 4,
    title: "SVG Upload Parser",
    language: "python",
    difficulty: 3,
    category: "xxe",
    code: `from lxml import etree
from flask import Flask, request, jsonify
import re

app = Flask(__name__)

@app.route("/api/icons/upload", methods=["POST"])
def upload_icon():
    """Parse an uploaded SVG to extract dimensions."""
    svg_file = request.files.get("icon")
    if not svg_file or not svg_file.filename.endswith(".svg"):
        return jsonify({"error": "SVG file required"}), 400

    content = svg_file.read()
    parser = etree.XMLParser()
    tree = etree.fromstring(content, parser)

    width = tree.get("width", "24")
    height = tree.get("height", "24")
    viewbox = tree.get("viewBox", f"0 0 {width} {height}")

    return jsonify({
        "width": width,
        "height": height,
        "viewBox": viewbox,
        "status": "uploaded"
    })`,
    vulnerableLine: 16,
    options: [
      { text: "XML External Entity (XXE)", correct: true },
      { text: "Unsafe File Upload", correct: false },
      { text: "Cross-Site Scripting (XSS)", correct: false },
      { text: "Server-Side Request Forgery", correct: false }
    ],
    explanation: "etree.XMLParser() with default settings allows external entity resolution. An attacker can embed a DTD declaration in the SVG that references local files (<!ENTITY xxe SYSTEM 'file:///etc/passwd'>) and exfiltrate their contents through the parsed attributes.",
    inputTrace: "request.files['icon'] → .read() → etree.fromstring(content, parser) — SVG content parsed as XML with default (entity-resolving) parser",
    trap: "The .svg extension check looks like input validation, and lxml's etree is a reputable XML library. But the default XMLParser() does not disable external entities. The file extension check only verifies the name, not the content.",
    fix: `from lxml import etree
from flask import Flask, request, jsonify

app = Flask(__name__)

@app.route("/api/icons/upload", methods=["POST"])
def upload_icon():
    svg_file = request.files.get("icon")
    if not svg_file or not svg_file.filename.endswith(".svg"):
        return jsonify({"error": "SVG file required"}), 400

    content = svg_file.read()
    parser = etree.XMLParser(resolve_entities=False, no_network=True)
    tree = etree.fromstring(content, parser)

    width = tree.get("width", "24")
    height = tree.get("height", "24")
    viewbox = tree.get("viewBox", f"0 0 {width} {height}")

    return jsonify({
        "width": width,
        "height": height,
        "viewBox": viewbox,
        "status": "uploaded"
    })`,
    filename: "icon_upload",
    impact: `<div class="impact-highlight"><strong>Exploitability:</strong> High. Well-documented payloads read local files, perform SSRF, or cause DoS (billion laughs). <strong>Business impact:</strong> Read /etc/passwd, AWS metadata (169.254.169.254), internal network scanning. Can escalate to RCE via expect:// or PHP filters.</div>`,
    prevention: `<div class="prevention-item"><strong>Test:</strong> Send XML with <!DOCTYPE> and an external entity referencing /etc/passwd. Verify the parser rejects it or doesn't resolve it.</div><div class="prevention-item"><strong>Prevention at scale:</strong> Disable DTD processing and external entities in every XML parser. Use JSON instead of XML where possible. Semgrep rules for unsafe XML parser configurations.</div>`,
  },

  {
    id: "d08_05",
    day: 8,
    order: 5,
    title: "Email Validation Regex",
    language: "javascript",
    difficulty: 3,
    category: "redos",
    code: `const express = require('express');
const router = express.Router();

const EMAIL_REGEX = /^([a-zA-Z0-9_\\-\\.]+)+@([a-zA-Z0-9_\\-\\.]+)\\.([a-zA-Z]{2,5})$/;

router.post('/api/newsletter/subscribe', (req, res) => {
  const { email } = req.body;

  if (!email || typeof email !== 'string') {
    return res.status(400).json({ error: 'Email required' });
  }

  if (email.length > 254) {
    return res.status(400).json({ error: 'Email too long' });
  }

  if (!EMAIL_REGEX.test(email)) {
    return res.status(422).json({ error: 'Invalid email format' });
  }

  subscribeToNewsletter(email);
  res.json({ status: 'subscribed' });
});

module.exports = router;`,
    vulnerableLine: 4,
    options: [
      { text: "Regular Expression Denial of Service (ReDoS)", correct: true },
      { text: "SQL Injection", correct: false },
      { text: "Cross-Site Scripting (XSS)", correct: false },
      { text: "No vulnerability present", correct: false }
    ],
    explanation: "The regex has nested quantifiers: ([a-zA-Z0-9_\\-\\.]+)+ — the inner + and outer + create catastrophic backtracking. An input like 'aaaaaaaaaaaaaaaaaaaaaaaaa!' causes the regex engine to explore an exponential number of paths, freezing the event loop.",
    inputTrace: "req.body.email → EMAIL_REGEX.test(email) — user-supplied string tested against a regex with nested quantifiers, causing CPU exhaustion on crafted input",
    trap: "The developer added sensible validation: type checking, length limiting to 254 characters, and a reasonable-looking email regex. But 254 characters is MORE than enough to trigger catastrophic backtracking with the nested quantifier pattern, and the length check doesn't protect against ReDoS.",
    fix: `const EMAIL_REGEX = /^[a-zA-Z0-9.!#$%&'*+/=?^_\`{|}~-]+@[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?(?:\\.[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?)*$/;

// Or better: use a well-tested library like validator.js
const validator = require('validator');
if (!validator.isEmail(email)) { ... }`,
    filename: "newsletter_router",
    impact: `<div class="impact-highlight"><strong>Exploitability:</strong> High. A single crafted string can lock up the event loop or thread for minutes. <strong>Business impact:</strong> Denial of service. In Node.js (single-threaded), one ReDoS request blocks all users. Cloudflare's 2019 outage was caused by a catastrophic regex backtrack.</div>`,
    prevention: `<div class="prevention-item"><strong>Test:</strong> Feed adversarial input (long strings of near-matches) to regexes and assert they complete within a time limit (1 second max).</div><div class="prevention-item"><strong>Prevention at scale:</strong> Use RE2 or regex engines that guarantee linear time. Lint for nested quantifiers (e.g., (a+)+). Time-limit regex execution. eslint-plugin-regexp catches some patterns.</div>`,
  },

  {
    id: "d08_06",
    day: 8,
    order: 6,
    title: "Cache Deserialization",
    language: "python",
    difficulty: 4,
    category: "deserialization",
    code: `import pickle
import hashlib
import redis
from flask import Flask, request, jsonify

app = Flask(__name__)
cache = redis.Redis(host="localhost", port=6379, db=0)

def get_report(report_id):
    """Fetch report from cache or regenerate."""
    cache_key = f"report:{report_id}"
    cached = cache.get(cache_key)

    if cached:
        return pickle.loads(cached)

    report = generate_report(report_id)
    cache.setex(cache_key, 3600, pickle.dumps(report))
    return report

@app.route("/api/reports/<report_id>")
def view_report(report_id):
    report = get_report(report_id)
    return jsonify(report)`,
    vulnerableLine: 15,
    options: [
      { text: "Unsafe Deserialization", correct: true },
      { text: "Insecure Direct Object Reference", correct: false },
      { text: "Information Disclosure", correct: false },
      { text: "No vulnerability present", correct: false }
    ],
    explanation: "pickle.loads() on data from Redis is dangerous if any path allows user-controlled data into the cache. While the cache key uses a report_id, if an attacker can write to Redis (via SSRF, shared Redis, or Redis without authentication — the default), they can inject a malicious pickle payload. Additionally, pickle should never be used as a serialization format for cache because any cache poisoning vector becomes RCE.",
    inputTrace: "redis.get(cache_key) → pickle.loads(cached) — data from Redis deserialized with pickle; if Redis is compromised or shared, this is arbitrary code execution",
    trap: "The code looks like a standard cache-aside pattern. Redis is 'internal infrastructure' so it feels safe. But pickle.loads() turns any cache write vector into remote code execution. If Redis has no auth (the default), anyone on the network can SET the cache key to a malicious pickle payload.",
    fix: `import json
import redis
from flask import Flask, request, jsonify

app = Flask(__name__)
cache = redis.Redis(host="localhost", port=6379, db=0, password=REDIS_PASSWORD)

def get_report(report_id):
    cache_key = f"report:{report_id}"
    cached = cache.get(cache_key)

    if cached:
        return json.loads(cached)

    report = generate_report(report_id)
    cache.setex(cache_key, 3600, json.dumps(report))
    return report`,
    filename: "report_cache",
    impact: `<div class="impact-highlight"><strong>Exploitability:</strong> Critical. Deserialization of untrusted data almost always leads to RCE. Gadget chains are well-documented for Python pickle, Ruby Marshal, Java ObjectInputStream. <strong>Business impact:</strong> Full server compromise. The Equifax breach (2017) involved deserialization. Difficult to detect at the network level.</div>`,
    prevention: `<div class="prevention-item"><strong>Test:</strong> Send a crafted pickle/Marshal/YAML payload that calls os.system and verify it's rejected.</div><div class="prevention-item"><strong>Prevention at scale:</strong> Ban pickle.loads, Marshal.load, yaml.load (use safe_load). Semgrep rules for unsafe deserialization. Use JSON for data exchange. If you must deserialize, use an allowlist of classes.</div>`,
  },

  {
    id: "d08_07",
    day: 8,
    order: 7,
    title: "Template Merge API",
    language: "ruby",
    difficulty: 3,
    category: "deserialization",
    code: `require 'json'

class TemplatesController < ApplicationController
  before_action :authenticate_user!

  # Merge a user-provided template with defaults
  def merge
    defaults = {
      "font_size" => 14,
      "theme" => "light",
      "language" => "en"
    }

    user_template = params[:template]
    return render json: { error: "No template" }, status: 400 unless user_template

    # Support both JSON string and hash params
    parsed = if user_template.is_a?(String)
      JSON.parse(user_template)
    else
      user_template.to_unsafe_h
    end

    merged = defaults.merge(parsed)
    current_user.update!(template_settings: merged)
    render json: { settings: merged }
  end
end`,
    vulnerableLine: 20,
    options: [
      { text: "Mass Assignment", correct: true },
      { text: "Unsafe Deserialization", correct: false },
      { text: "SQL Injection", correct: false },
      { text: "Prototype Pollution", correct: false }
    ],
    explanation: "to_unsafe_h converts ActionController::Parameters to a plain Hash, bypassing Rails' strong parameters protection. The user can send ANY key-value pair (e.g., admin: true, role: 'superadmin') and it will be merged into the template settings — and any keys that happen to match model attributes could be persisted.",
    inputTrace: "params[:template] → .to_unsafe_h → defaults.merge(parsed) → current_user.update!() — user input converted to unfiltered hash and merged directly into a model update",
    trap: "The code has authentication (before_action :authenticate_user!) and uses a defaults hash, which feels safe. The JSON.parse branch is fine. But the else branch calls to_unsafe_h, which is Rails' way of saying 'I know what I'm doing' — it strips all parameter filtering.",
    fix: `def merge
    defaults = {
      "font_size" => 14,
      "theme" => "light",
      "language" => "en"
    }

    user_template = params.require(:template).permit(:font_size, :theme, :language)
    merged = defaults.merge(user_template.to_h)
    current_user.update!(template_settings: merged)
    render json: { settings: merged }
  end`,
    filename: "templates_controller",
    impact: `<div class="impact-highlight"><strong>Exploitability:</strong> Critical. Deserialization of untrusted data almost always leads to RCE. Gadget chains are well-documented for Python pickle, Ruby Marshal, Java ObjectInputStream. <strong>Business impact:</strong> Full server compromise. The Equifax breach (2017) involved deserialization. Difficult to detect at the network level.</div>`,
    prevention: `<div class="prevention-item"><strong>Test:</strong> Send a crafted pickle/Marshal/YAML payload that calls os.system and verify it's rejected.</div><div class="prevention-item"><strong>Prevention at scale:</strong> Ban pickle.loads, Marshal.load, yaml.load (use safe_load). Semgrep rules for unsafe deserialization. Use JSON for data exchange. If you must deserialize, use an allowlist of classes.</div>`,
  },

  // ============================================================
];
