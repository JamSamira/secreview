const CHALLENGES_D01 = [
  {
    id: "d01_01",
    day: 1,
    order: 1,
    title: "Profile Update Endpoint",
    language: "python",
    difficulty: 1,
    category: "input-tracing",
    code: `from flask import Flask, request, jsonify
from models import db, User

app = Flask(__name__)

@app.route('/api/profile', methods=['PUT'])
def update_profile():
    """Update the authenticated user's profile."""
    user_id = request.json.get('user_id')
    bio = request.json.get('bio', '')
    display_name = request.json.get('display_name', '')

    user = User.query.get(user_id)
    user.bio = bio
    user.display_name = display_name
    db.session.commit()

    return jsonify({"status": "updated"})`,
    vulnerableLine: 9,
    options: [
      { text: "Insecure Direct Object Reference (IDOR)", correct: true },
      { text: "SQL Injection", correct: false },
      { text: "Cross-Site Request Forgery (CSRF)", correct: false },
      { text: "Mass Assignment", correct: false }
    ],
    explanation: "The endpoint claims to update 'the authenticated user's profile', but it reads user_id directly from the request body. Any caller can supply another user's ID and modify their profile. The user_id should come from the authenticated session, not from client input.",
    inputTrace: "request.json['user_id'] → User.query.get(user_id) → user.bio = bio — the caller chooses WHICH user to modify",
    trap: "The docstring says 'authenticated user's profile', so you assume user_id comes from the session. It actually comes from the request body — the client picks whose profile to edit.",
    fix: `@app.route('/api/profile', methods=['PUT'])
@login_required
def update_profile():
    user_id = current_user.id  # from session, not request
    bio = request.json.get('bio', '')
    display_name = request.json.get('display_name', '')

    user = User.query.get(user_id)
    user.bio = bio
    user.display_name = display_name
    db.session.commit()

    return jsonify({"status": "updated"})`,
    filename: "profile_api",
    impact: `<div class="impact-highlight"><strong>Exploitability:</strong> Varies by sink — if untrusted input reaches SQL, shell, or HTML rendering, exploitation is trivial with no authentication required. <strong>Business impact:</strong> Depends on what the sink controls: database access (data breach), OS commands (full server compromise), or rendered output (account takeover via XSS).</div>`,
    prevention: `<div class="prevention-item"><strong>Test:</strong> Write a test that sends untrusted input at every entry point and asserts it never reaches a dangerous sink unvalidated.</div><div class="prevention-item"><strong>Prevention at scale:</strong> Use taint tracking (Semgrep, CodeQL) to flag data flows from sources (request params, headers, env vars) to sinks (SQL, shell, HTML) without sanitization.</div>`,
  },

  {
    id: "d01_02",
    day: 1,
    order: 2,
    title: "Filename Sanitizer",
    language: "ruby",
    difficulty: 1,
    category: "input-tracing",
    code: `class DownloadsController < ApplicationController
  before_action :authenticate_user!

  # Serve user-uploaded files from the safe uploads directory
  def show
    filename = params[:filename]
    safe_dir = Rails.root.join("storage", "uploads")
    filepath = File.join(safe_dir.to_s, filename)

    if File.exist?(filepath)
      send_file filepath
    else
      head :not_found
    end
  end
end`,
    vulnerableLine: 7,
    options: [
      { text: "Path Traversal", correct: true },
      { text: "Insecure File Permissions", correct: false },
      { text: "Missing Authentication", correct: false },
      { text: "No vulnerability present", correct: false }
    ],
    explanation: "The filename parameter comes directly from the user and is joined into a file path with no sanitization. An attacker can supply '../../etc/passwd' to read arbitrary files outside the uploads directory.",
    inputTrace: "params[:filename] → File.join(safe_dir, filename) → send_file filepath — user input becomes a filesystem path with no validation",
    trap: "The variable is called 'safe_dir' and the comment says 'safe uploads directory', but File.join does not prevent directory traversal. The 'safe' name is misleading — no actual sanitization happens.",
    fix: `def show
  filename = File.basename(params[:filename]) # strip path components
  safe_dir = Rails.root.join("storage", "uploads")
  filepath = safe_dir.join(filename)

  # Verify resolved path is still within safe_dir
  unless filepath.to_s.start_with?(safe_dir.to_s)
    head :forbidden
    return
  end

  if File.exist?(filepath)
    send_file filepath
  else
    head :not_found
  end
end`,
    filename: "downloads_controller",
    impact: `<div class="impact-highlight"><strong>Exploitability:</strong> Varies by sink — if untrusted input reaches SQL, shell, or HTML rendering, exploitation is trivial with no authentication required. <strong>Business impact:</strong> Depends on what the sink controls: database access (data breach), OS commands (full server compromise), or rendered output (account takeover via XSS).</div>`,
    prevention: `<div class="prevention-item"><strong>Test:</strong> Write a test that sends untrusted input at every entry point and asserts it never reaches a dangerous sink unvalidated.</div><div class="prevention-item"><strong>Prevention at scale:</strong> Use taint tracking (Semgrep, CodeQL) to flag data flows from sources (request params, headers, env vars) to sinks (SQL, shell, HTML) without sanitization.</div>`,
  },

  {
    id: "d01_03",
    day: 1,
    order: 3,
    title: "Search Autocomplete",
    language: "javascript",
    difficulty: 1,
    category: "input-tracing",
    code: `const express = require('express');
const router = express.Router();
const { Pool } = require('pg');
const pool = new Pool();

// Autocomplete endpoint for the product search bar
router.get('/api/search/suggest', async (req, res) => {
  const term = req.query.q || '';
  const limit = parseInt(req.query.limit) || 10;

  const query = \`
    SELECT name, category
    FROM products
    WHERE name ILIKE '%\${term}%'
    ORDER BY popularity DESC
    LIMIT \${limit}
  \`;

  const result = await pool.query(query);
  res.json(result.rows);
});

module.exports = router;`,
    vulnerableLine: 14,
    options: [
      { text: "SQL Injection", correct: true },
      { text: "Cross-Site Scripting (XSS)", correct: false },
      { text: "Denial of Service via limit", correct: false },
      { text: "No vulnerability present", correct: false }
    ],
    explanation: "The 'term' variable from req.query.q is interpolated directly into the SQL template literal. An attacker can inject arbitrary SQL through the search parameter, for example: q=' OR 1=1; DROP TABLE products; --",
    inputTrace: "req.query.q → term → template literal SQL string → pool.query() — user search term is embedded in raw SQL",
    trap: "The ILIKE pattern and the comment 'autocomplete endpoint' make this look like a simple search. But the template literal (backtick string with ${}) is NOT a parameterized query — it's string interpolation.",
    fix: `router.get('/api/search/suggest', async (req, res) => {
  const term = req.query.q || '';
  const limit = parseInt(req.query.limit) || 10;

  const query = \`
    SELECT name, category
    FROM products
    WHERE name ILIKE $1
    ORDER BY popularity DESC
    LIMIT $2
  \`;

  const result = await pool.query(query, [\`%\${term}%\`, limit]);
  res.json(result.rows);
});`,
    filename: "search_routes",
    impact: `<div class="impact-highlight"><strong>Exploitability:</strong> Varies by sink — if untrusted input reaches SQL, shell, or HTML rendering, exploitation is trivial with no authentication required. <strong>Business impact:</strong> Depends on what the sink controls: database access (data breach), OS commands (full server compromise), or rendered output (account takeover via XSS).</div>`,
    prevention: `<div class="prevention-item"><strong>Test:</strong> Write a test that sends untrusted input at every entry point and asserts it never reaches a dangerous sink unvalidated.</div><div class="prevention-item"><strong>Prevention at scale:</strong> Use taint tracking (Semgrep, CodeQL) to flag data flows from sources (request params, headers, env vars) to sinks (SQL, shell, HTML) without sanitization.</div>`,
  },

  {
    id: "d01_04",
    day: 1,
    order: 4,
    title: "PDF Report Generator",
    language: "python",
    difficulty: 2,
    category: "command-injection",
    code: `import subprocess
from flask import Flask, request, send_file

app = Flask(__name__)

@app.route('/api/reports/pdf', methods=['POST'])
def generate_pdf():
    """Generate a PDF report from the given URL."""
    source_url = request.json.get('url')
    report_name = request.json.get('name', 'report')
    output_path = f"/tmp/{report_name}.pdf"

    # Use wkhtmltopdf to convert the page to PDF
    cmd = f"wkhtmltopdf {source_url} {output_path}"
    result = subprocess.run(cmd, shell=True, capture_output=True)

    if result.returncode == 0:
        return send_file(output_path, as_attachment=True)
    return {"error": "PDF generation failed"}, 500`,
    vulnerableLine: 15,
    options: [
      { text: "Command Injection", correct: true },
      { text: "Server-Side Request Forgery (SSRF)", correct: false },
      { text: "Path Traversal", correct: false },
      { text: "Arbitrary File Read", correct: false }
    ],
    explanation: "Both source_url and report_name from user input are interpolated into a shell command string passed to subprocess.run with shell=True. An attacker can inject shell commands, e.g. url='; rm -rf / #' or name='report; cat /etc/passwd > /tmp/leak #'. Note: SSRF is also a concern via source_url, but the command injection is the primary vulnerability here.",
    inputTrace: "request.json['url'] → f-string → subprocess.run(cmd, shell=True) — user-supplied URL becomes part of a shell command",
    trap: "You might focus on the SSRF risk (fetching internal URLs) and miss that the input goes into a shell command. The f-string + shell=True combination means the attacker controls the shell, not just the URL.",
    fix: `import subprocess, shlex
from flask import Flask, request, send_file
import re

@app.route('/api/reports/pdf', methods=['POST'])
def generate_pdf():
    source_url = request.json.get('url')
    report_name = request.json.get('name', 'report')

    # Validate URL scheme
    if not source_url.startswith(('http://', 'https://')):
        return {"error": "Invalid URL"}, 400

    # Sanitize report name
    report_name = re.sub(r'[^a-zA-Z0-9_-]', '', report_name)
    output_path = f"/tmp/{report_name}.pdf"

    # Use list form — no shell interpretation
    result = subprocess.run(
        ["wkhtmltopdf", source_url, output_path],
        capture_output=True
    )

    if result.returncode == 0:
        return send_file(output_path, as_attachment=True)
    return {"error": "PDF generation failed"}, 500`,
    filename: "report_generator",
    impact: `<div class="impact-highlight"><strong>Exploitability:</strong> Critical. A single semicolon or backtick gives the attacker a shell on your server. <strong>Business impact:</strong> Full server compromise — lateral movement, data exfiltration, cryptomining, ransomware. The attacker inherits the application's OS privileges and network access.</div>`,
    prevention: `<div class="prevention-item"><strong>Test:</strong> Pass <code>; id</code>, <code>$(whoami)</code>, <code>\`cat /etc/passwd\`</code> as input and verify the application doesn't execute them.</div><div class="prevention-item"><strong>Prevention at scale:</strong> Ban os.system/subprocess with shell=True, backticks in Ruby, child_process.exec in JS. Require array-form commands (subprocess.run([...])).</div>`,
  },

  {
    id: "d01_05",
    day: 1,
    order: 5,
    title: "Admin Dashboard Data",
    language: "ruby",
    difficulty: 1,
    category: "input-tracing",
    code: `class AdminController < ApplicationController
  before_action :authenticate_user!

  # Only admins should access the dashboard
  def dashboard
    @role = params[:role] || current_user.role
    @users = User.where(role: @role)
    @recent_signups = User.where("created_at > ?", 30.days.ago)

    if @role == "admin"
      @sensitive_stats = SystemMetrics.all
    end

    render :dashboard
  end
end`,
    vulnerableLine: 6,
    options: [
      { text: "Broken Access Control", correct: true },
      { text: "SQL Injection", correct: false },
      { text: "Cross-Site Scripting (XSS)", correct: false },
      { text: "No vulnerability present", correct: false }
    ],
    explanation: "The @role variable can be overridden by a query parameter (params[:role]). A non-admin user can pass ?role=admin to view admin-only sensitive stats. The comment says 'Only admins should access', but the code lets any authenticated user set the role via the URL.",
    inputTrace: "params[:role] → @role → if @role == 'admin' → @sensitive_stats — user-controlled parameter determines what data is shown",
    trap: "The comment says 'Only admins should access the dashboard', so you might assume there's an admin check. But authenticate_user! only confirms login — it doesn't check roles. And params[:role] lets ANY user claim to be admin.",
    fix: `class AdminController < ApplicationController
  before_action :authenticate_user!
  before_action :require_admin!

  def dashboard
    @role = current_user.role  # always from session
    @users = User.where(role: @role)
    @recent_signups = User.where("created_at > ?", 30.days.ago)

    if current_user.admin?
      @sensitive_stats = SystemMetrics.all
    end

    render :dashboard
  end

  private

  def require_admin!
    head :forbidden unless current_user.admin?
  end
end`,
    filename: "admin_controller",
    impact: `<div class="impact-highlight"><strong>Exploitability:</strong> Varies by sink — if untrusted input reaches SQL, shell, or HTML rendering, exploitation is trivial with no authentication required. <strong>Business impact:</strong> Depends on what the sink controls: database access (data breach), OS commands (full server compromise), or rendered output (account takeover via XSS).</div>`,
    prevention: `<div class="prevention-item"><strong>Test:</strong> Write a test that sends untrusted input at every entry point and asserts it never reaches a dangerous sink unvalidated.</div><div class="prevention-item"><strong>Prevention at scale:</strong> Use taint tracking (Semgrep, CodeQL) to flag data flows from sources (request params, headers, env vars) to sinks (SQL, shell, HTML) without sanitization.</div>`,
  },

  {
    id: "d01_06",
    day: 1,
    order: 6,
    title: "Webhook Handler",
    language: "javascript",
    difficulty: 2,
    category: "input-tracing",
    code: `const express = require('express');
const router = express.Router();
const { exec } = require('child_process');

// Handle deployment webhooks from our CI system
router.post('/webhooks/deploy', (req, res) => {
  const { repo, branch, environment } = req.body;

  // Validate that the deployment target is allowed
  const allowedEnvs = ['staging', 'production', 'dev'];
  if (!allowedEnvs.includes(environment)) {
    return res.status(400).json({ error: 'Invalid environment' });
  }

  // Trigger the deployment script
  const cmd = \`./deploy.sh \${repo} \${branch} \${environment}\`;
  exec(cmd, (error, stdout, stderr) => {
    if (error) {
      return res.status(500).json({ error: 'Deployment failed' });
    }
    res.json({ status: 'deployed', output: stdout });
  });
});

module.exports = router;`,
    vulnerableLine: 17,
    options: [
      { text: "Command Injection", correct: true },
      { text: "Missing Webhook Signature Verification", correct: false },
      { text: "Information Disclosure", correct: false },
      { text: "No vulnerability present", correct: false }
    ],
    explanation: "While 'environment' is validated against an allowlist, 'repo' and 'branch' are user-controlled and injected directly into a shell command via exec(). An attacker can send repo='; rm -rf /' to execute arbitrary commands. The validation of one parameter doesn't secure the others.",
    inputTrace: "req.body.repo → template literal → exec(cmd) — repo and branch from POST body become shell arguments without validation",
    trap: "The environment validation creates a false sense of security. You see the allowlist check and think 'inputs are validated'. But only one of the three interpolated values is checked — repo and branch go straight into the shell.",
    fix: `const { execFile } = require('child_process');

router.post('/webhooks/deploy', (req, res) => {
  const { repo, branch, environment } = req.body;

  const allowedEnvs = ['staging', 'production', 'dev'];
  if (!allowedEnvs.includes(environment)) {
    return res.status(400).json({ error: 'Invalid environment' });
  }

  // Validate repo and branch format
  const safePattern = /^[a-zA-Z0-9._\\/-]+$/;
  if (!safePattern.test(repo) || !safePattern.test(branch)) {
    return res.status(400).json({ error: 'Invalid characters' });
  }

  // Use execFile — no shell interpretation
  execFile('./deploy.sh', [repo, branch, environment], (error, stdout) => {
    if (error) {
      return res.status(500).json({ error: 'Deployment failed' });
    }
    res.json({ status: 'deployed' });
  });
});`,
    filename: "webhook_handler",
    impact: `<div class="impact-highlight"><strong>Exploitability:</strong> Varies by sink — if untrusted input reaches SQL, shell, or HTML rendering, exploitation is trivial with no authentication required. <strong>Business impact:</strong> Depends on what the sink controls: database access (data breach), OS commands (full server compromise), or rendered output (account takeover via XSS).</div>`,
    prevention: `<div class="prevention-item"><strong>Test:</strong> Write a test that sends untrusted input at every entry point and asserts it never reaches a dangerous sink unvalidated.</div><div class="prevention-item"><strong>Prevention at scale:</strong> Use taint tracking (Semgrep, CodeQL) to flag data flows from sources (request params, headers, env vars) to sinks (SQL, shell, HTML) without sanitization.</div>`,
  },

  {
    id: "d01_07",
    day: 1,
    order: 7,
    title: "Log Viewer",
    language: "python",
    difficulty: 2,
    category: "input-tracing",
    code: `from flask import Flask, request, render_template_string

app = Flask(__name__)

LOG_TEMPLATE = """
<h2>Log Viewer</h2>
<p>Showing logs for: {{ username }}</p>
<p>Filter: {{ filter_text }}</p>
<pre>{{ logs }}</pre>
"""

@app.route('/admin/logs')
def view_logs():
    username = request.args.get('user', 'system')
    filter_text = request.args.get('filter', '')

    # Fetch logs from the log service
    logs = fetch_logs(username, filter_text)

    return render_template_string(
        LOG_TEMPLATE,
        username=username,
        filter_text=filter_text,
        logs=logs
    )`,
    vulnerableLine: 21,
    options: [
      { text: "Server-Side Template Injection (SSTI)", correct: true },
      { text: "Cross-Site Scripting (XSS)", correct: false },
      { text: "SQL Injection", correct: false },
      { text: "No vulnerability present", correct: false }
    ],
    explanation: "render_template_string compiles the template on every call. While this specific usage passes variables safely via keyword args (Jinja2 auto-escapes {{ }}), the real danger is that render_template_string opens the door to SSTI if the template itself were ever constructed from user input. However, in this exact code, the template is a constant. The more subtle issue: if LOG_TEMPLATE were ever changed to include user input in the template text (not the variables), it would be SSTI. But as written, the XSS via Jinja2 autoescaping is actually handled. The real vulnerability here is the use of render_template_string itself — it should be render_template with a file-based template to prevent future SSTI if the template construction changes.",
    inputTrace: "request.args → username, filter_text → render_template_string() kwargs — inputs are passed as template variables, but render_template_string is risky by design",
    trap: "You might think the {{ }} syntax means XSS, but Jinja2 auto-escapes by default. The real issue is using render_template_string instead of render_template — it's a code smell that could become SSTI if the template ever incorporates user input directly.",
    fix: `# Move template to templates/log_viewer.html
# Then use render_template instead:

@app.route('/admin/logs')
def view_logs():
    username = request.args.get('user', 'system')
    filter_text = request.args.get('filter', '')
    logs = fetch_logs(username, filter_text)

    return render_template(
        'log_viewer.html',
        username=username,
        filter_text=filter_text,
        logs=logs
    )`,
    filename: "log_viewer",
    impact: `<div class="impact-highlight"><strong>Exploitability:</strong> Varies by sink — if untrusted input reaches SQL, shell, or HTML rendering, exploitation is trivial with no authentication required. <strong>Business impact:</strong> Depends on what the sink controls: database access (data breach), OS commands (full server compromise), or rendered output (account takeover via XSS).</div>`,
    prevention: `<div class="prevention-item"><strong>Test:</strong> Write a test that sends untrusted input at every entry point and asserts it never reaches a dangerous sink unvalidated.</div><div class="prevention-item"><strong>Prevention at scale:</strong> Use taint tracking (Semgrep, CodeQL) to flag data flows from sources (request params, headers, env vars) to sinks (SQL, shell, HTML) without sanitization.</div>`,
  },
];
