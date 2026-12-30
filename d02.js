const CHALLENGES_D02 = [
  // Day 2: SQL & Command Injection
  // ============================================================

  {
    id: "d02_01",
    day: 2,
    order: 1,
    title: "Order Lookup Service",
    language: "python",
    difficulty: 1,
    category: "sql-injection",
    code: `from flask import Flask, request, jsonify
import sqlite3

app = Flask(__name__)

def get_db():
    return sqlite3.connect('orders.db')

@app.route('/api/orders')
def search_orders():
    """Search orders by status and customer name."""
    status = request.args.get('status', 'pending')
    customer = request.args.get('customer', '')

    db = get_db()
    cursor = db.execute(
        "SELECT * FROM orders WHERE status = ? AND customer_name LIKE '%" + customer + "%'",
        (status,)
    )
    results = cursor.fetchall()
    return jsonify(results)`,
    vulnerableLine: 17,
    options: [
      { text: "SQL Injection", correct: true },
      { text: "Broken Authentication", correct: false },
      { text: "Information Disclosure", correct: false },
      { text: "No vulnerability present", correct: false }
    ],
    explanation: "The 'status' parameter is correctly parameterized with ?, but 'customer' is concatenated into the SQL string. This is a partial parameterization mistake — one input is safe, the other is vulnerable. An attacker can inject SQL through the customer parameter.",
    inputTrace: "request.args['customer'] → string concatenation → db.execute() SQL — customer name is spliced into the query string, bypassing the parameterization used for status",
    trap: "You see the parameterized ? for status and the (status,) tuple, and assume the whole query is parameterized. But look closely: customer is concatenated with + into the SQL string, not passed as a parameter.",
    fix: `@app.route('/api/orders')
def search_orders():
    status = request.args.get('status', 'pending')
    customer = request.args.get('customer', '')

    db = get_db()
    cursor = db.execute(
        "SELECT * FROM orders WHERE status = ? AND customer_name LIKE ?",
        (status, f'%{customer}%')
    )
    results = cursor.fetchall()
    return jsonify(results)`,
    filename: "order_service",
    impact: `<div class="impact-highlight"><strong>Exploitability:</strong> High. Tools like sqlmap automate exploitation. Union-based or blind injection can extract entire databases. <strong>Business impact:</strong> Full database compromise — customer PII, financial records, credentials. Regulatory penalties (GDPR, PCI-DSS). An attacker can also modify or delete data, or escalate to OS command execution via xp_cmdshell / COPY FROM PROGRAM.</div>`,
    prevention: `<div class="prevention-item"><strong>Test:</strong> Assert that queries use parameterized statements. Send payloads like <code>\'OR 1=1--</code> and verify they don't alter query behavior.</div><div class="prevention-item"><strong>Prevention at scale:</strong> Ban string interpolation in SQL via linter rules. Use ORM-only queries. Semgrep rule: <code>rules: [{id: no-sql-format, pattern: "f\\"...{$X}...\\"", message: "Use parameterized queries"}]</code></div>`,
  },

  {
    id: "d02_02",
    day: 2,
    order: 2,
    title: "User Role Query",
    language: "ruby",
    difficulty: 1,
    category: "sql-injection",
    code: `class UsersController < ApplicationController
  before_action :authenticate_user!
  before_action :require_admin!

  def index
    sort_column = params[:sort] || "created_at"
    sort_direction = params[:direction] || "desc"

    @users = User.order("#{sort_column} #{sort_direction}")
                 .page(params[:page])
                 .per(25)
  end

  private

  def require_admin!
    head :forbidden unless current_user.admin?
  end
end`,
    vulnerableLine: 9,
    options: [
      { text: "SQL Injection via ORDER BY", correct: true },
      { text: "Missing Authentication", correct: false },
      { text: "Mass Assignment", correct: false },
      { text: "No vulnerability present", correct: false }
    ],
    explanation: "The sort_column and sort_direction are taken from user input and interpolated directly into an ORDER BY clause. Even though ActiveRecord is used, .order() with string interpolation is not parameterized. An attacker could inject: sort=(CASE WHEN (SELECT password FROM users WHERE email='admin@co.com') LIKE 'a%' THEN name ELSE email END) to extract data.",
    inputTrace: "params[:sort] → string interpolation → User.order(\"...\") — user input controls the ORDER BY clause without validation",
    trap: "ActiveRecord's .order() looks safe like other AR methods, and the admin-only access makes it seem low-risk. But .order() with a raw string does NOT sanitize — it passes the string directly to SQL. The admin guard doesn't prevent injection by an authenticated admin.",
    fix: `def index
  allowed_columns = %w[name email created_at role]
  allowed_directions = %w[asc desc]

  sort_column = allowed_columns.include?(params[:sort]) ? params[:sort] : "created_at"
  sort_direction = allowed_directions.include?(params[:direction]) ? params[:direction] : "desc"

  @users = User.order(Arel.sql("#{sort_column} #{sort_direction}"))
               .page(params[:page])
               .per(25)
end`,
    filename: "users_controller",
    impact: `<div class="impact-highlight"><strong>Exploitability:</strong> High. Tools like sqlmap automate exploitation. Union-based or blind injection can extract entire databases. <strong>Business impact:</strong> Full database compromise — customer PII, financial records, credentials. Regulatory penalties (GDPR, PCI-DSS). An attacker can also modify or delete data, or escalate to OS command execution via xp_cmdshell / COPY FROM PROGRAM.</div>`,
    prevention: `<div class="prevention-item"><strong>Test:</strong> Assert that queries use parameterized statements. Send payloads like <code>\'OR 1=1--</code> and verify they don't alter query behavior.</div><div class="prevention-item"><strong>Prevention at scale:</strong> Ban string interpolation in SQL via linter rules. Use ORM-only queries. Semgrep rule: <code>rules: [{id: no-sql-format, pattern: "f\\"...{$X}...\\"", message: "Use parameterized queries"}]</code></div>`,
  },

  {
    id: "d02_03",
    day: 2,
    order: 3,
    title: "MongoDB User Search",
    language: "javascript",
    difficulty: 2,
    category: "nosql-injection",
    code: `const express = require('express');
const router = express.Router();
const { MongoClient } = require('mongodb');

const client = new MongoClient(process.env.MONGO_URI);
const db = client.db('app');

router.post('/api/users/search', async (req, res) => {
  const { username, role } = req.body;

  const users = await db.collection('users').find({
    username: username,
    role: role,
    active: true
  }).toArray();

  res.json(users);
});

module.exports = router;`,
    vulnerableLine: 11,
    options: [
      { text: "NoSQL Injection", correct: true },
      { text: "SQL Injection", correct: false },
      { text: "Missing Input Validation", correct: false },
      { text: "No vulnerability present", correct: false }
    ],
    explanation: "The username and role fields from the request body are passed directly into a MongoDB query. An attacker can send { \"username\": {\"$ne\": \"\"}, \"role\": \"admin\" } to match all admin users, or { \"username\": {\"$regex\": \".*\"} } to match everything. MongoDB operators in JSON input become query operators.",
    inputTrace: "req.body.username → db.collection.find({ username: username }) — if username is an object like {\"$gt\": \"\"}, it becomes a MongoDB operator",
    trap: "This looks like a simple, clean query — no string concatenation, no template literals, just passing values to find(). But MongoDB interprets object values as operators, so {\"$ne\": \"\"} as a 'value' becomes a query that matches all non-empty usernames.",
    fix: `router.post('/api/users/search', async (req, res) => {
  const { username, role } = req.body;

  // Ensure inputs are strings, not objects
  if (typeof username !== 'string' || typeof role !== 'string') {
    return res.status(400).json({ error: 'Invalid input type' });
  }

  const users = await db.collection('users').find({
    username: username,
    role: role,
    active: true
  }).toArray();

  res.json(users);
});`,
    filename: "user_search",
    impact: `<div class="impact-highlight"><strong>Exploitability:</strong> High. JSON operator injection ($gt, $ne, $regex) bypasses authentication and leaks data. <strong>Business impact:</strong> Authentication bypass, data exfiltration. Less tooling than SQL injection but equally damaging when exploited. Can also cause denial of service via expensive regex operators.</div>`,
    prevention: `<div class="prevention-item"><strong>Test:</strong> Send <code>{"$gt": ""}</code> as a field value and verify it doesn't bypass validation or return extra records.</div><div class="prevention-item"><strong>Prevention at scale:</strong> Validate that query parameters are strings, not objects. Use mongo-sanitize or equivalent. Schema validation on input (Joi, pydantic).</div>`,
  },

  {
    id: "d02_04",
    day: 2,
    order: 4,
    title: "Database Backup Script",
    language: "python",
    difficulty: 2,
    category: "command-injection",
    code: `import os
import subprocess
from flask import Flask, request, jsonify
from datetime import datetime

app = Flask(__name__)

@app.route('/admin/backup', methods=['POST'])
def create_backup():
    """Create a database backup with a custom label."""
    db_name = request.json.get('database', 'production')
    label = request.json.get('label', 'manual')
    timestamp = datetime.now().strftime('%Y%m%d_%H%M%S')

    filename = f"backup_{label}_{timestamp}.sql"
    output_path = os.path.join('/backups', filename)

    # Run pg_dump to create the backup
    subprocess.run(
        ['pg_dump', '-d', db_name, '-f', output_path],
        check=True
    )

    return jsonify({"file": filename, "status": "created"})`,
    vulnerableLine: 20,
    options: [
      { text: "Command Injection via database name", correct: true },
      { text: "Path Traversal via label", correct: false },
      { text: "Missing Authentication", correct: false },
      { text: "No vulnerability present", correct: false }
    ],
    explanation: "Although subprocess.run is used with a list (no shell=True), the db_name comes from user input and is passed as the -d argument to pg_dump. An attacker can supply a database name like 'production --host=evil.com' which won't work in list mode, BUT more importantly they can connect to any database on the server by changing the name. The label field also goes into a filename unsanitized. However the main issue is that db_name is fully user-controlled — the attacker can connect to any database the server has access to.",
    inputTrace: "request.json['database'] → subprocess.run(['pg_dump', '-d', db_name, ...]) — user picks which database to dump",
    trap: "You see subprocess.run with a list (not shell=True) and think 'no command injection'. That's correct for shell injection. But the user still controls which database to dump — they can exfiltrate any database the server can reach. Not all injection requires a shell.",
    fix: `ALLOWED_DATABASES = ['production', 'staging', 'analytics']

@app.route('/admin/backup', methods=['POST'])
def create_backup():
    db_name = request.json.get('database', 'production')
    label = request.json.get('label', 'manual')

    if db_name not in ALLOWED_DATABASES:
        return jsonify({"error": "Invalid database"}), 400

    # Sanitize label to alphanumeric + underscore
    import re
    label = re.sub(r'[^a-zA-Z0-9_]', '', label)
    timestamp = datetime.now().strftime('%Y%m%d_%H%M%S')
    filename = f"backup_{label}_{timestamp}.sql"
    output_path = os.path.join('/backups', filename)

    subprocess.run(
        ['pg_dump', '-d', db_name, '-f', output_path],
        check=True
    )
    return jsonify({"file": filename, "status": "created"})`,
    filename: "backup_admin",
    impact: `<div class="impact-highlight"><strong>Exploitability:</strong> Critical. A single semicolon or backtick gives the attacker a shell on your server. <strong>Business impact:</strong> Full server compromise — lateral movement, data exfiltration, cryptomining, ransomware. The attacker inherits the application's OS privileges and network access.</div>`,
    prevention: `<div class="prevention-item"><strong>Test:</strong> Pass <code>; id</code>, <code>$(whoami)</code>, <code>\`cat /etc/passwd\`</code> as input and verify the application doesn't execute them.</div><div class="prevention-item"><strong>Prevention at scale:</strong> Ban os.system/subprocess with shell=True, backticks in Ruby, child_process.exec in JS. Require array-form commands (subprocess.run([...])).</div>`,
  },

  {
    id: "d02_05",
    day: 2,
    order: 5,
    title: "Git Repository Browser",
    language: "ruby",
    difficulty: 2,
    category: "command-injection",
    code: `class ReposController < ApplicationController
  before_action :authenticate_user!

  def show_file
    repo = params[:repo]
    branch = params[:branch] || 'main'
    path = params[:path]

    # Ensure repo exists in our managed directory
    repo_dir = File.join(Settings.repos_root, repo)
    unless Dir.exist?(repo_dir)
      return render json: { error: "Not found" }, status: 404
    end

    # Get file contents using git show
    output = \`cd #{repo_dir} && git show #{branch}:#{path}\`

    render json: { content: output }
  end
end`,
    vulnerableLine: 16,
    options: [
      { text: "Command Injection", correct: true },
      { text: "Path Traversal", correct: false },
      { text: "Information Disclosure", correct: false },
      { text: "Insecure Direct Object Reference", correct: false }
    ],
    explanation: "Ruby backticks execute a shell command. The branch and path parameters are interpolated directly into the shell command. An attacker can inject shell commands via branch like 'main; cat /etc/passwd #'. The Dir.exist? check on repo_dir doesn't sanitize branch or path.",
    inputTrace: "params[:branch] → string interpolation in backtick command → shell execution — branch name becomes part of a shell command",
    trap: "The Dir.exist? check on repo_dir looks like input validation, so you might feel the inputs are being checked. But only the repo directory existence is verified — branch and path are injected into the backtick shell command completely unsanitized.",
    fix: `def show_file
  repo = params[:repo]
  branch = params[:branch] || 'main'
  path = params[:path]

  repo_dir = File.join(Settings.repos_root, repo)
  unless Dir.exist?(repo_dir)
    return render json: { error: "Not found" }, status: 404
  end

  # Validate branch and path contain only safe characters
  unless branch.match?(/\\A[a-zA-Z0-9._\\/-]+\\z/) && path.match?(/\\A[a-zA-Z0-9._\\/-]+\\z/)
    return render json: { error: "Invalid input" }, status: 400
  end

  # Use Open3 to avoid shell interpretation
  require 'open3'
  output, status = Open3.capture2('git', 'show', "#{branch}:#{path}", chdir: repo_dir)

  if status.success?
    render json: { content: output }
  else
    render json: { error: "File not found" }, status: 404
  end
end`,
    filename: "repos_controller",
    impact: `<div class="impact-highlight"><strong>Exploitability:</strong> Critical. A single semicolon or backtick gives the attacker a shell on your server. <strong>Business impact:</strong> Full server compromise — lateral movement, data exfiltration, cryptomining, ransomware. The attacker inherits the application's OS privileges and network access.</div>`,
    prevention: `<div class="prevention-item"><strong>Test:</strong> Pass <code>; id</code>, <code>$(whoami)</code>, <code>\`cat /etc/passwd\`</code> as input and verify the application doesn't execute them.</div><div class="prevention-item"><strong>Prevention at scale:</strong> Ban os.system/subprocess with shell=True, backticks in Ruby, child_process.exec in JS. Require array-form commands (subprocess.run([...])).</div>`,
  },

  {
    id: "d02_06",
    day: 2,
    order: 6,
    title: "Dynamic Report Query",
    language: "javascript",
    difficulty: 2,
    category: "sql-injection",
    code: `const express = require('express');
const router = express.Router();
const knex = require('../db');

router.get('/api/reports', async (req, res) => {
  const { start_date, end_date, group_by } = req.query;

  const results = await knex('transactions')
    .select(knex.raw(\`\${group_by}, SUM(amount) as total\`))
    .whereBetween('created_at', [start_date, end_date])
    .groupByRaw(group_by)
    .orderBy('total', 'desc');

  res.json(results);
});

module.exports = router;`,
    vulnerableLine: 9,
    options: [
      { text: "SQL Injection via knex.raw()", correct: true },
      { text: "Denial of Service", correct: false },
      { text: "Information Disclosure", correct: false },
      { text: "No vulnerability present", correct: false }
    ],
    explanation: "The group_by parameter is used inside knex.raw() and .groupByRaw() without sanitization. While Knex normally parameterizes values, .raw() and .groupByRaw() pass strings directly to SQL. An attacker can inject SQL through the group_by parameter, e.g. '1; DROP TABLE transactions; --'.",
    inputTrace: "req.query.group_by → knex.raw(template literal) → SQL — user input inside knex.raw() bypasses Knex's parameterization",
    trap: "Using Knex (a query builder) gives a false sense of safety. The .whereBetween() call IS parameterized. But .raw() and .groupByRaw() accept raw SQL strings — using them with user input defeats Knex's protections.",
    fix: `router.get('/api/reports', async (req, res) => {
  const { start_date, end_date, group_by } = req.query;

  // Allowlist valid column names for grouping
  const allowedGroupBy = ['category', 'merchant', 'month', 'week'];
  if (!allowedGroupBy.includes(group_by)) {
    return res.status(400).json({ error: 'Invalid group_by column' });
  }

  const results = await knex('transactions')
    .select(knex.raw('??, SUM(amount) as total', [group_by]))
    .whereBetween('created_at', [start_date, end_date])
    .groupBy(group_by)
    .orderBy('total', 'desc');

  res.json(results);
});`,
    filename: "reports_api",
    impact: `<div class="impact-highlight"><strong>Exploitability:</strong> High. Tools like sqlmap automate exploitation. Union-based or blind injection can extract entire databases. <strong>Business impact:</strong> Full database compromise — customer PII, financial records, credentials. Regulatory penalties (GDPR, PCI-DSS). An attacker can also modify or delete data, or escalate to OS command execution via xp_cmdshell / COPY FROM PROGRAM.</div>`,
    prevention: `<div class="prevention-item"><strong>Test:</strong> Assert that queries use parameterized statements. Send payloads like <code>\'OR 1=1--</code> and verify they don't alter query behavior.</div><div class="prevention-item"><strong>Prevention at scale:</strong> Ban string interpolation in SQL via linter rules. Use ORM-only queries. Semgrep rule: <code>rules: [{id: no-sql-format, pattern: "f\\"...{$X}...\\"", message: "Use parameterized queries"}]</code></div>`,
  },

  {
    id: "d02_07",
    day: 2,
    order: 7,
    title: "DNS Lookup Tool",
    language: "python",
    difficulty: 2,
    category: "command-injection",
    code: `from flask import Flask, request, jsonify
import subprocess
import re

app = Flask(__name__)

@app.route('/api/tools/dns', methods=['POST'])
def dns_lookup():
    """Perform a DNS lookup for the given domain."""
    domain = request.json.get('domain', '')

    # Basic domain validation
    if not re.match(r'^[a-zA-Z0-9.-]+$', domain):
        return jsonify({"error": "Invalid domain format"}), 400

    record_type = request.json.get('type', 'A')

    result = subprocess.run(
        f"dig {domain} {record_type}",
        shell=True,
        capture_output=True,
        text=True
    )

    return jsonify({"output": result.stdout})`,
    vulnerableLine: 19,
    options: [
      { text: "Command Injection via record_type", correct: true },
      { text: "Server-Side Request Forgery (SSRF)", correct: false },
      { text: "Information Disclosure", correct: false },
      { text: "No vulnerability present", correct: false }
    ],
    explanation: "The domain parameter IS validated with a regex, but record_type is not validated at all and is injected into a shell command with shell=True. An attacker can send type='A; cat /etc/passwd' to execute arbitrary commands. The validation on domain creates a false sense of security.",
    inputTrace: "request.json['type'] → f-string → subprocess.run(shell=True) — record_type is never validated and goes straight into the shell",
    trap: "The regex validation on 'domain' looks thorough and makes you think inputs are being sanitized. But 'record_type' is a completely separate input that's never checked — it goes directly into the shell command.",
    fix: `ALLOWED_RECORD_TYPES = ['A', 'AAAA', 'MX', 'NS', 'TXT', 'CNAME', 'SOA', 'PTR']

@app.route('/api/tools/dns', methods=['POST'])
def dns_lookup():
    domain = request.json.get('domain', '')

    if not re.match(r'^[a-zA-Z0-9.-]+$', domain):
        return jsonify({"error": "Invalid domain format"}), 400

    record_type = request.json.get('type', 'A')
    if record_type not in ALLOWED_RECORD_TYPES:
        return jsonify({"error": "Invalid record type"}), 400

    result = subprocess.run(
        ['dig', domain, record_type],
        capture_output=True,
        text=True
    )

    return jsonify({"output": result.stdout})`,
    filename: "dns_tool",
    impact: `<div class="impact-highlight"><strong>Exploitability:</strong> Critical. A single semicolon or backtick gives the attacker a shell on your server. <strong>Business impact:</strong> Full server compromise — lateral movement, data exfiltration, cryptomining, ransomware. The attacker inherits the application's OS privileges and network access.</div>`,
    prevention: `<div class="prevention-item"><strong>Test:</strong> Pass <code>; id</code>, <code>$(whoami)</code>, <code>\`cat /etc/passwd\`</code> as input and verify the application doesn't execute them.</div><div class="prevention-item"><strong>Prevention at scale:</strong> Ban os.system/subprocess with shell=True, backticks in Ruby, child_process.exec in JS. Require array-form commands (subprocess.run([...])).</div>`,
  },

  // ============================================================
];
