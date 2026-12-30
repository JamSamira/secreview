const CHALLENGES_D07_SET2 = [
  {
    id: "d07_08",
    day: 7,
    order: 8,
    title: "Cache Object Loader",
    language: "python",
    difficulty: 1,
    category: "deserialization",
    code: `import pickle
import base64
from flask import Flask, request, jsonify

app = Flask(__name__)

@app.route('/api/cache/restore', methods=['POST'])
def restore_cache():
    """Restore a previously exported cache object."""
    encoded_data = request.json.get('data')
    if not encoded_data:
        return jsonify({"error": "No data provided"}), 400

    raw = base64.b64decode(encoded_data)
    cache_obj = pickle.loads(raw)

    return jsonify({
        "restored": True,
        "keys": list(cache_obj.keys()),
        "size": len(cache_obj)
    })`,
    vulnerableLine: 15,
    options: [
      { text: "Arbitrary code execution via pickle deserialization of untrusted data", correct: true },
      { text: "Base64 decoding can cause buffer overflow", correct: false },
      { text: "Missing input size validation causes denial of service", correct: false },
      { text: "Information disclosure via exposed cache keys", correct: false }
    ],
    explanation: "pickle.loads() on untrusted data allows arbitrary code execution. An attacker can craft a pickle payload using __reduce__ to execute any Python code during deserialization — shell commands, reverse shells, file writes. Base64 encoding provides zero security.",
    inputTrace: "request.json['data'] → base64.b64decode → pickle.loads — user-controlled bytes reach the pickle deserializer directly",
    trap: "The base64 encoding makes the input look like it was processed or validated, but it is just an encoding, not a security measure. The real danger is pickle interpreting arbitrary bytecode.",
    fix: `import json
import base64
from flask import Flask, request, jsonify

app = Flask(__name__)

ALLOWED_TYPES = (str, int, float, bool, list, dict, type(None))

@app.route('/api/cache/restore', methods=['POST'])
def restore_cache():
    encoded_data = request.json.get('data')
    if not encoded_data:
        return jsonify({"error": "No data provided"}), 400

    raw = base64.b64decode(encoded_data)
    cache_obj = json.loads(raw)  # JSON instead of pickle

    return jsonify({
        "restored": True,
        "keys": list(cache_obj.keys()),
        "size": len(cache_obj)
    })`,
    filename: "cache_loader",
    impact: `<div class="impact-highlight"><strong>Exploitability:</strong> Trivial — standard pickle RCE payloads are widely available and can be base64-encoded for delivery. <strong>Business impact:</strong> Full server compromise — remote code execution as the web process user, lateral movement to internal services.</div>`,
    prevention: `<div class="prevention-item"><strong>Test:</strong> Send a pickle payload that runs os.system('id') and verify it doesn't execute.</div><div class="prevention-item"><strong>Prevention at scale:</strong> Never deserialize untrusted data with pickle. Use JSON or a schema-validated format. SAST rules should flag pickle.loads with any non-constant input.</div>`,
  },

  {
    id: "d07_09",
    day: 7,
    order: 9,
    title: "Deep Config Merge",
    language: "javascript",
    difficulty: 2,
    category: "prototype-pollution",
    code: `const express = require('express');
const router = express.Router();

function deepMerge(target, source) {
  for (const key in source) {
    if (typeof source[key] === 'object' && source[key] !== null) {
      if (!target[key]) target[key] = {};
      deepMerge(target[key], source[key]);
    } else {
      target[key] = source[key];
    }
  }
  return target;
}

router.put('/api/settings', auth, (req, res) => {
  const defaults = { theme: 'light', notifications: true };
  const userSettings = deepMerge(defaults, req.body);

  req.user.settings = userSettings;
  req.user.save();

  res.json({ settings: userSettings });
});

module.exports = router;`,
    vulnerableLine: 7,
    options: [
      { text: "Prototype Pollution via __proto__ key in recursive merge", correct: true },
      { text: "Mass Assignment — user can overwrite any settings field", correct: false },
      { text: "Missing input validation on settings values", correct: false },
      { text: "Denial of Service via deeply nested objects", correct: false }
    ],
    explanation: "The deepMerge function recurses into any key from user input, including __proto__. Sending {\"__proto__\": {\"isAdmin\": true}} pollutes Object.prototype, making every object in the process inherit isAdmin=true. This can bypass auth checks, escalate privileges, or cause RCE in template engines.",
    inputTrace: "req.body → deepMerge(defaults, req.body) → for..in iterates __proto__ → target['__proto__']['isAdmin'] = true → Object.prototype polluted",
    trap: "The deepMerge looks like a standard utility function. The vulnerability isn't in the merge logic itself but in the lack of key filtering. The for..in loop iterates all enumerable properties including __proto__.",
    fix: `function deepMerge(target, source) {
  for (const key of Object.keys(source)) {
    if (key === '__proto__' || key === 'constructor' || key === 'prototype') {
      continue;
    }
    if (typeof source[key] === 'object' && source[key] !== null
        && !Array.isArray(source[key])) {
      if (!target[key]) target[key] = {};
      deepMerge(target[key], source[key]);
    } else {
      target[key] = source[key];
    }
  }
  return target;
}

router.put('/api/settings', auth, (req, res) => {
  const allowedKeys = ['theme', 'notifications', 'language', 'timezone'];
  const filtered = {};
  for (const k of allowedKeys) {
    if (req.body[k] !== undefined) filtered[k] = req.body[k];
  }

  const defaults = { theme: 'light', notifications: true };
  const userSettings = deepMerge(defaults, filtered);
  req.user.settings = userSettings;
  req.user.save();
  res.json({ settings: userSettings });
});`,
    filename: "settings_merge",
    impact: `<div class="impact-highlight"><strong>Exploitability:</strong> High — a single POST with {"__proto__": {"isAdmin": true}} pollutes every object in the Node.js process. <strong>Business impact:</strong> Privilege escalation, authentication bypass, potential RCE if a template engine like Pug or Handlebars is in the dependency tree.</div>`,
    prevention: `<div class="prevention-item"><strong>Test:</strong> Send {"__proto__": {"polluted": true}} and check if ({}).polluted === true afterward.</div><div class="prevention-item"><strong>Prevention at scale:</strong> Use Object.keys() instead of for..in. Block __proto__, constructor, prototype keys. Prefer Map or Object.create(null) for untrusted data. Use lodash.merge with >=4.17.21 or a safe merge library.</div>`,
  },

  {
    id: "d07_10",
    day: 7,
    order: 10,
    title: "Config File Importer",
    language: "ruby",
    difficulty: 1,
    category: "deserialization",
    code: `class ConfigController < ApplicationController
  before_action :authenticate_admin!

  def import
    config_text = params[:config_yaml]

    if config_text.blank?
      return render json: { error: 'No config provided' }, status: :bad_request
    end

    parsed = YAML.load(config_text)

    if parsed.is_a?(Hash)
      SystemConfig.update_from_hash(parsed)
      render json: { status: 'imported', keys: parsed.keys }
    else
      render json: { error: 'Config must be a YAML mapping' }, status: :unprocessable_entity
    end
  end
end`,
    vulnerableLine: 10,
    options: [
      { text: "Arbitrary code execution via YAML.load on untrusted input", correct: true },
      { text: "Missing CSRF protection on the import endpoint", correct: false },
      { text: "Insecure Direct Object Reference on SystemConfig", correct: false },
      { text: "No vulnerability — admin-only endpoint", correct: false }
    ],
    explanation: "Ruby's YAML.load (Psych) can instantiate arbitrary Ruby objects when loading untrusted YAML. An attacker can craft YAML with !ruby/object or !ruby/hash tags to execute code — for example creating an ERB template that calls system(). This is equivalent to pickle deserialization in Python.",
    inputTrace: "params[:config_yaml] → YAML.load(config_text) — user-supplied YAML string reaches the unsafe deserializer",
    trap: "The admin-only restriction makes this look low-risk. But admin credentials can be compromised, and YAML.load is a code execution sink, not just a parser. The .is_a?(Hash) check runs after deserialization, so the payload executes before it.",
    fix: `class ConfigController < ApplicationController
  before_action :authenticate_admin!

  def import
    config_text = params[:config_yaml]

    if config_text.blank?
      return render json: { error: 'No config provided' }, status: :bad_request
    end

    parsed = YAML.safe_load(config_text, permitted_classes: [Date, Time])

    if parsed.is_a?(Hash)
      SystemConfig.update_from_hash(parsed)
      render json: { status: 'imported', keys: parsed.keys }
    else
      render json: { error: 'Config must be a YAML mapping' }, status: :unprocessable_entity
    end
  end
end`,
    filename: "config_controller",
    impact: `<div class="impact-highlight"><strong>Exploitability:</strong> High — YAML deserialization gadgets for Ruby are well-documented and work across versions. <strong>Business impact:</strong> Full server RCE. The admin context means the attacker can also modify all system configurations.</div>`,
    prevention: `<div class="prevention-item"><strong>Test:</strong> Send YAML containing !ruby/object:Gem::Installer and verify it raises an error instead of instantiating the object.</div><div class="prevention-item"><strong>Prevention at scale:</strong> Always use YAML.safe_load instead of YAML.load. Rubocop rule Security/YAMLLoad flags this. In Ruby 3.1+, Psych 4 makes safe_load the default, but explicit is better.</div>`,
  },

  {
    id: "d07_11",
    day: 7,
    order: 11,
    title: "ML Model Checkpoint Loader",
    language: "python",
    difficulty: 2,
    category: "deserialization",
    code: `import yaml
import os
from flask import Flask, request, jsonify

app = Flask(__name__)
MODEL_DIR = '/opt/models'

@app.route('/api/models/load', methods=['POST'])
def load_model_config():
    """Load model configuration from uploaded YAML."""
    config_text = request.form.get('config')

    config = yaml.load(config_text, Loader=yaml.Loader)

    model_path = os.path.join(MODEL_DIR, config['model_name'])
    if not os.path.exists(model_path):
        return jsonify({"error": "Model not found"}), 404

    return jsonify({
        "model": config['model_name'],
        "params": config.get('hyperparams', {}),
        "loaded": True
    })`,
    vulnerableLine: 13,
    options: [
      { text: "Arbitrary code execution via yaml.Loader allowing Python object construction", correct: true },
      { text: "Path Traversal via model_name reaching the filesystem", correct: false },
      { text: "Missing file type validation on the uploaded config", correct: false },
      { text: "Denial of Service via large YAML documents", correct: false }
    ],
    explanation: "yaml.load with yaml.Loader (or the default FullLoader in older PyYAML) allows Python object construction via YAML tags like !!python/object/apply:os.system. The attacker sends YAML that executes arbitrary Python code during parsing, before any validation on the config dict.",
    inputTrace: "request.form['config'] → yaml.load(config_text, Loader=yaml.Loader) — untrusted YAML string with unsafe Loader",
    trap: "The developer explicitly passed Loader=yaml.Loader, which looks deliberate and correct. But yaml.Loader is the full unsafe loader — yaml.SafeLoader is the safe one. The parameter name similarity is a classic trap.",
    fix: `import yaml
import os
from flask import Flask, request, jsonify

app = Flask(__name__)
MODEL_DIR = '/opt/models'

@app.route('/api/models/load', methods=['POST'])
def load_model_config():
    config_text = request.form.get('config')

    config = yaml.safe_load(config_text)

    if not isinstance(config, dict) or 'model_name' not in config:
        return jsonify({"error": "Invalid config format"}), 400

    model_name = config['model_name']
    if not isinstance(model_name, str) or '/' in model_name or '..' in model_name:
        return jsonify({"error": "Invalid model name"}), 400

    model_path = os.path.join(MODEL_DIR, model_name)
    if not os.path.exists(model_path):
        return jsonify({"error": "Model not found"}), 404

    return jsonify({
        "model": model_name,
        "params": config.get('hyperparams', {}),
        "loaded": True
    })`,
    filename: "model_loader",
    impact: `<div class="impact-highlight"><strong>Exploitability:</strong> Trivial — yaml.Loader executes Python constructors. !!python/object/apply:subprocess.check_output [['id']] runs arbitrary commands. <strong>Business impact:</strong> Full RCE on ML infrastructure, model theft, training data exfiltration, supply chain poisoning of models.</div>`,
    prevention: `<div class="prevention-item"><strong>Test:</strong> Send YAML with !!python/object/apply:os.system ['echo pwned'] and verify it raises an error.</div><div class="prevention-item"><strong>Prevention at scale:</strong> Always use yaml.safe_load() or yaml.load(data, Loader=yaml.SafeLoader). Ban yaml.Loader, yaml.UnsafeLoader, and yaml.FullLoader in SAST rules. The PyYAML deprecation warning on bare yaml.load() was insufficient — many codebases added Loader=yaml.Loader to silence it.</div>`,
  },

  {
    id: "d07_12",
    day: 7,
    order: 12,
    title: "Theme Customization Engine",
    language: "javascript",
    difficulty: 1,
    category: "prototype-pollution",
    code: `const express = require('express');
const router = express.Router();

router.post('/api/themes/customize', auth, (req, res) => {
  const theme = Object.create(null);
  const customizations = req.body;

  // Apply user customizations to theme
  for (const [path, value] of Object.entries(customizations)) {
    setNestedValue(theme, path, value);
  }

  res.json({ theme });
});

function setNestedValue(obj, path, value) {
  const keys = path.split('.');
  let current = obj;

  for (let i = 0; i < keys.length - 1; i++) {
    if (!current[keys[i]]) current[keys[i]] = {};
    current = current[keys[i]];
  }
  current[keys[keys.length - 1]] = value;
}

module.exports = router;`,
    vulnerableLine: 20,
    options: [
      { text: "Prototype Pollution via dot-path traversal to __proto__", correct: true },
      { text: "No vulnerability — Object.create(null) prevents prototype attacks", correct: false },
      { text: "Denial of Service via deeply nested paths", correct: false },
      { text: "Missing input validation on theme values", correct: false }
    ],
    explanation: "While the root theme object uses Object.create(null), the intermediate objects created on line 20 are regular objects with prototypes. A path like 'colors.__proto__.polluted' creates a regular {} at colors, then traverses to its __proto__ (which is Object.prototype), and sets the value there, polluting all objects.",
    inputTrace: "req.body entries → setNestedValue → path.split('.') includes '__proto__' → current = current['__proto__'] walks to Object.prototype → value written",
    trap: "Object.create(null) on the root looks like it prevents prototype pollution. But only the root is prototype-free — every intermediate object created with {} has a full prototype chain. The pollution happens one level deeper.",
    fix: `function setNestedValue(obj, path, value) {
  const BLOCKED = new Set(['__proto__', 'constructor', 'prototype']);
  const keys = path.split('.');

  if (keys.some(k => BLOCKED.has(k))) {
    throw new Error('Invalid path');
  }

  let current = obj;
  for (let i = 0; i < keys.length - 1; i++) {
    if (!current[keys[i]]) current[keys[i]] = Object.create(null);
    current = current[keys[i]];
  }
  current[keys[keys.length - 1]] = value;
}

router.post('/api/themes/customize', auth, (req, res) => {
  const allowedPrefixes = ['colors.', 'fonts.', 'spacing.', 'borders.'];
  const theme = Object.create(null);

  for (const [path, value] of Object.entries(req.body)) {
    if (!allowedPrefixes.some(p => path.startsWith(p))) continue;
    if (typeof value !== 'string' && typeof value !== 'number') continue;
    setNestedValue(theme, path, value);
  }
  res.json({ theme });
});`,
    filename: "theme_engine",
    impact: `<div class="impact-highlight"><strong>Exploitability:</strong> High — send {"constructor.prototype.isAdmin": true} or {"x.__proto__.role": "admin"} to pollute all objects. <strong>Business impact:</strong> Global prototype pollution leads to privilege escalation, authentication bypass, and potential RCE via template engines.</div>`,
    prevention: `<div class="prevention-item"><strong>Test:</strong> Send {"a.__proto__.polluted": "yes"} then check if ({}).polluted === "yes" on the server.</div><div class="prevention-item"><strong>Prevention at scale:</strong> Block __proto__, constructor, and prototype in all path-based setters. Use Object.create(null) for all intermediate objects, not just the root. Allowlist valid path prefixes.</div>`,
  },

  {
    id: "d07_13",
    day: 7,
    order: 13,
    title: "Session State Persistence",
    language: "ruby",
    difficulty: 2,
    category: "deserialization",
    code: `class SessionsController < ApplicationController
  skip_before_action :verify_authenticity_token

  def restore
    session_data = params[:session_token]

    begin
      decoded = Base64.decode64(session_data)
      session_obj = Marshal.load(decoded)

      if session_obj[:expires_at] > Time.now
        sign_in_user(session_obj[:user_id])
        render json: { status: 'restored', user_id: session_obj[:user_id] }
      else
        render json: { error: 'Session expired' }, status: :unauthorized
      end
    rescue => e
      render json: { error: 'Invalid session' }, status: :bad_request
    end
  end
end`,
    vulnerableLine: 8,
    options: [
      { text: "Remote code execution via Marshal.load on untrusted input", correct: true },
      { text: "Authentication bypass via forged session token", correct: false },
      { text: "CSRF vulnerability due to skipped authenticity token", correct: false },
      { text: "Timing attack on session expiration check", correct: false }
    ],
    explanation: "Marshal.load deserializes Ruby objects from a byte stream and can instantiate arbitrary classes, trigger method calls, and execute code. An attacker crafts a Marshal payload with a gadget chain (e.g., using ERB::Util or Gem::Requirement) to achieve RCE. The base64 layer provides no protection.",
    inputTrace: "params[:session_token] → Base64.decode64 → Marshal.load(decoded) — untrusted bytes reach Ruby's native deserializer",
    trap: "This looks like a session restore feature with proper expiration checking. But Marshal.load executes gadget chains during deserialization, before the expires_at check ever runs. The CSRF skip is a secondary issue.",
    fix: `require 'json'
require 'openssl'

class SessionsController < ApplicationController
  SESSION_SECRET = Rails.application.credentials.session_key!

  def restore
    session_data = params[:session_token]

    parts = session_data.split('.')
    return render json: { error: 'Invalid format' }, status: :bad_request unless parts.length == 2

    payload, signature = parts
    expected = OpenSSL::HMAC.hexdigest('SHA256', SESSION_SECRET, payload)

    unless ActiveSupport::SecurityUtils.secure_compare(signature, expected)
      return render json: { error: 'Invalid session' }, status: :unauthorized
    end

    session_obj = JSON.parse(Base64.decode64(payload), symbolize_names: true)

    if Time.parse(session_obj[:expires_at]) > Time.now
      sign_in_user(session_obj[:user_id])
      render json: { status: 'restored', user_id: session_obj[:user_id] }
    else
      render json: { error: 'Session expired' }, status: :unauthorized
    end
  end
end`,
    filename: "sessions_controller",
    impact: `<div class="impact-highlight"><strong>Exploitability:</strong> High — Ruby Marshal gadget chains are well-known (ysoserial.rb). Base64-encode and send. <strong>Business impact:</strong> Full RCE on the application server. Combined with the CSRF skip, this can be triggered via a cross-site request from any page the victim visits.</div>`,
    prevention: `<div class="prevention-item"><strong>Test:</strong> Send a crafted Marshal payload that triggers Kernel#system and verify it raises an error.</div><div class="prevention-item"><strong>Prevention at scale:</strong> Never use Marshal.load on untrusted input. Use JSON with HMAC signatures for session tokens, or Rails' built-in signed/encrypted cookies. SAST should flag Marshal.load with any non-constant argument.</div>`,
  },

  {
    id: "d07_14",
    day: 7,
    order: 14,
    title: "Invoice XML Parser",
    language: "python",
    difficulty: 2,
    category: "xxe-injection",
    code: `from flask import Flask, request, jsonify
from lxml import etree

app = Flask(__name__)

@app.route('/api/invoices/import', methods=['POST'])
def import_invoice():
    """Import invoice data from XML."""
    xml_data = request.data

    parser = etree.XMLParser(resolve_entities=True)
    tree = etree.fromstring(xml_data, parser)

    invoice = {
        "number": tree.findtext('number'),
        "vendor": tree.findtext('vendor'),
        "amount": float(tree.findtext('amount', '0')),
        "items": [
            {"desc": item.findtext('desc'), "qty": item.findtext('qty')}
            for item in tree.findall('.//item')
        ]
    }

    return jsonify({"imported": True, "invoice": invoice})`,
    vulnerableLine: 11,
    options: [
      { text: "XML External Entity injection via resolve_entities=True allowing file read and SSRF", correct: true },
      { text: "XML Injection — attacker can inject extra invoice items", correct: false },
      { text: "Missing XML schema validation", correct: false },
      { text: "Denial of Service via XML bomb (billion laughs)", correct: false }
    ],
    explanation: "The XMLParser is created with resolve_entities=True, which processes external entity declarations in the XML. An attacker includes <!DOCTYPE foo [<!ENTITY xxe SYSTEM 'file:///etc/passwd'>]> and references &xxe; in a field to read server files, or uses http:// URLs for SSRF to internal services.",
    inputTrace: "request.data (raw XML) → etree.XMLParser(resolve_entities=True) → etree.fromstring → entity references expanded into findtext() results",
    trap: "lxml defaults to resolve_entities=True, so even without that explicit parameter this would be vulnerable. The developer may have added it thinking they needed it for &amp; and &lt; character entities, not realizing it also enables external entities.",
    fix: `from flask import Flask, request, jsonify
from lxml import etree
from defusedxml.lxml import fromstring

app = Flask(__name__)

@app.route('/api/invoices/import', methods=['POST'])
def import_invoice():
    xml_data = request.data

    try:
        tree = fromstring(xml_data)
    except etree.XMLSyntaxError:
        return jsonify({"error": "Invalid XML"}), 400

    invoice = {
        "number": tree.findtext('number'),
        "vendor": tree.findtext('vendor'),
        "amount": float(tree.findtext('amount', '0')),
        "items": [
            {"desc": item.findtext('desc'), "qty": item.findtext('qty')}
            for item in tree.findall('.//item')
        ]
    }

    return jsonify({"imported": True, "invoice": invoice})`,
    filename: "invoice_parser",
    impact: `<div class="impact-highlight"><strong>Exploitability:</strong> High — XXE payloads read /etc/passwd, AWS metadata (http://169.254.169.254), and internal services. Out-of-band exfiltration works even if responses aren't reflected. <strong>Business impact:</strong> Sensitive file disclosure, SSRF to cloud metadata for credential theft, internal network scanning.</div>`,
    prevention: `<div class="prevention-item"><strong>Test:</strong> Send XML with an external entity referencing file:///etc/hostname and verify the content is not reflected.</div><div class="prevention-item"><strong>Prevention at scale:</strong> Use defusedxml or set resolve_entities=False and no_network=True. Never enable external entity resolution. SAST should flag XMLParser without entity restrictions.</div>`,
  },
];
