const CHALLENGES_D03 = [
  // Day 3: XSS & Template Injection
  // ============================================================

  {
    id: "d03_01",
    day: 3,
    order: 1,
    title: "User Profile Page",
    language: "javascript",
    difficulty: 2,
    category: "xss",
    code: `const express = require('express');
const router = express.Router();
const { getUser } = require('../models/user');

router.get('/profile/:id', async (req, res) => {
  const user = await getUser(req.params.id);

  if (!user) {
    return res.status(404).send('User not found');
  }

  const html = \`
    <html>
    <body>
      <h1>\${user.display_name}</h1>
      <div class="bio">\${user.bio}</div>
      <p>Member since: \${user.created_at}</p>
      <a href="\${user.website}">Website</a>
    </body>
    </html>
  \`;

  res.send(html);
});

module.exports = router;`,
    vulnerableLine: 15,
    options: [
      { text: "Stored Cross-Site Scripting (XSS)", correct: true },
      { text: "SQL Injection", correct: false },
      { text: "Server-Side Template Injection", correct: false },
      { text: "Open Redirect", correct: false }
    ],
    explanation: "User-controlled fields (display_name, bio, website) stored in the database are interpolated directly into HTML using template literals. If a user saved '<script>alert(document.cookie)</script>' as their bio, it would execute in every visitor's browser. This is stored/persistent XSS.",
    inputTrace: "user.bio (from database, originally from user input) → template literal → res.send(html) — stored user data is rendered as raw HTML",
    trap: "The data comes from the database, not directly from the URL, so it feels 'safe' or 'internal'. But the database values were originally set by a user — stored XSS means the injection persists and hits every viewer of this profile.",
    fix: `const escapeHtml = (str) => {
  return String(str)
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#039;');
};

router.get('/profile/:id', async (req, res) => {
  const user = await getUser(req.params.id);
  if (!user) return res.status(404).send('User not found');

  // Better: use a real template engine with auto-escaping
  const html = \`
    <html><body>
      <h1>\${escapeHtml(user.display_name)}</h1>
      <div class="bio">\${escapeHtml(user.bio)}</div>
      <p>Member since: \${escapeHtml(user.created_at)}</p>
      <a href="\${escapeHtml(user.website)}">Website</a>
    </body></html>
  \`;
  res.send(html);
});`,
    filename: "profile_routes",
    impact: `<div class="impact-highlight"><strong>Exploitability:</strong> High. Reflected XSS requires a crafted link; stored XSS fires for every visitor. <strong>Business impact:</strong> Session hijacking (steal cookies), account takeover, phishing within the trusted domain, keylogging, cryptocurrency wallet theft. Stored XSS in admin panels gives full application control.</div>`,
    prevention: `<div class="prevention-item"><strong>Test:</strong> Inject <code>&lt;script&gt;alert(1)&lt;/script&gt;</code>, <code>&lt;img onerror=alert(1)&gt;</code>, and event handlers in every user-rendered field. Assert HTML encoding in output.</div><div class="prevention-item"><strong>Prevention at scale:</strong> Content-Security-Policy headers. Auto-escaping templates (enabled by default in React, Django, Rails). Semgrep rules for dangerouslySetInnerHTML, raw(), mark_safe().</div>`,
  },

  {
    id: "d03_02",
    day: 3,
    order: 2,
    title: "Error Page Handler",
    language: "python",
    difficulty: 2,
    category: "xss",
    code: `from flask import Flask, request

app = Flask(__name__)

@app.errorhandler(404)
def page_not_found(e):
    requested_url = request.url
    return f"""
    <html>
    <head><title>Page Not Found</title></head>
    <body>
        <h1>404 - Page Not Found</h1>
        <p>The page <code>{requested_url}</code> does not exist.</p>
        <p>Please check the URL and try again.</p>
        <a href="/">Return to Home</a>
    </body>
    </html>
    """, 404`,
    vulnerableLine: 13,
    options: [
      { text: "Reflected Cross-Site Scripting (XSS)", correct: true },
      { text: "Information Disclosure", correct: false },
      { text: "Open Redirect", correct: false },
      { text: "No vulnerability present", correct: false }
    ],
    explanation: "The request URL is reflected directly into the HTML response without escaping. An attacker can craft a URL containing JavaScript, like /page<script>alert(1)</script>, which will execute in the victim's browser when they visit the link.",
    inputTrace: "request.url → f-string → HTML response — the URL itself is reflected into the page without encoding",
    trap: "Error pages feel like internal infrastructure, not user-facing attack surface. You might think 'it's just showing the URL they already typed'. But the URL is attacker-controlled and reflected into HTML, making this a classic reflected XSS.",
    fix: `from flask import Flask, request
from markupsafe import escape

@app.errorhandler(404)
def page_not_found(e):
    requested_url = escape(request.url)
    return f"""
    <html>
    <head><title>Page Not Found</title></head>
    <body>
        <h1>404 - Page Not Found</h1>
        <p>The page <code>{requested_url}</code> does not exist.</p>
        <a href="/">Return to Home</a>
    </body>
    </html>
    """, 404`,
    filename: "error_handlers",
    impact: `<div class="impact-highlight"><strong>Exploitability:</strong> High. Reflected XSS requires a crafted link; stored XSS fires for every visitor. <strong>Business impact:</strong> Session hijacking (steal cookies), account takeover, phishing within the trusted domain, keylogging, cryptocurrency wallet theft. Stored XSS in admin panels gives full application control.</div>`,
    prevention: `<div class="prevention-item"><strong>Test:</strong> Inject <code>&lt;script&gt;alert(1)&lt;/script&gt;</code>, <code>&lt;img onerror=alert(1)&gt;</code>, and event handlers in every user-rendered field. Assert HTML encoding in output.</div><div class="prevention-item"><strong>Prevention at scale:</strong> Content-Security-Policy headers. Auto-escaping templates (enabled by default in React, Django, Rails). Semgrep rules for dangerouslySetInnerHTML, raw(), mark_safe().</div>`,
  },

  {
    id: "d03_03",
    day: 3,
    order: 3,
    title: "Comment System",
    language: "ruby",
    difficulty: 2,
    category: "xss",
    code: `class CommentsController < ApplicationController
  def create
    @comment = Comment.new(comment_params)
    @comment.user = current_user
    @comment.save!

    redirect_to @comment.post, notice: "Comment added!"
  end

  def show
    @comment = Comment.find(params[:id])
  end

  private

  def comment_params
    params.require(:comment).permit(:body, :post_id)
  end
end

# In app/views/comments/show.html.erb:
# <div class="comment-body">
#   <%= raw @comment.body %>
# </div>`,
    vulnerableLine: 23,
    options: [
      { text: "Stored Cross-Site Scripting (XSS)", correct: true },
      { text: "Mass Assignment", correct: false },
      { text: "SQL Injection", correct: false },
      { text: "No vulnerability present", correct: false }
    ],
    explanation: "The 'raw' helper in the ERB template disables Rails' automatic HTML escaping. User-submitted comment body is rendered as raw HTML, allowing stored XSS. Any JavaScript in the comment will execute when other users view it.",
    inputTrace: "params[:comment][:body] → @comment.body (saved to DB) → raw @comment.body in ERB → unescaped HTML output",
    trap: "The controller looks secure — it uses strong parameters and the standard Rails pattern. The vulnerability is in the view template: 'raw' explicitly bypasses Rails' built-in XSS protection. Without 'raw', Rails would auto-escape the output.",
    fix: `# In app/views/comments/show.html.erb:
# Use the default ERB escaping (no 'raw'):
# <div class="comment-body">
#   <%= @comment.body %>
# </div>
#
# Or if you need rich text, use a sanitizer:
# <div class="comment-body">
#   <%= sanitize @comment.body, tags: %w[p br strong em] %>
# </div>`,
    filename: "comments_controller",
    impact: `<div class="impact-highlight"><strong>Exploitability:</strong> High. Reflected XSS requires a crafted link; stored XSS fires for every visitor. <strong>Business impact:</strong> Session hijacking (steal cookies), account takeover, phishing within the trusted domain, keylogging, cryptocurrency wallet theft. Stored XSS in admin panels gives full application control.</div>`,
    prevention: `<div class="prevention-item"><strong>Test:</strong> Inject <code>&lt;script&gt;alert(1)&lt;/script&gt;</code>, <code>&lt;img onerror=alert(1)&gt;</code>, and event handlers in every user-rendered field. Assert HTML encoding in output.</div><div class="prevention-item"><strong>Prevention at scale:</strong> Content-Security-Policy headers. Auto-escaping templates (enabled by default in React, Django, Rails). Semgrep rules for dangerouslySetInnerHTML, raw(), mark_safe().</div>`,
  },

  {
    id: "d03_04",
    day: 3,
    order: 4,
    title: "Email Template Renderer",
    language: "python",
    difficulty: 2,
    category: "template-injection",
    code: `from flask import Flask, request, jsonify
from jinja2 import Template

app = Flask(__name__)

@app.route('/api/email/preview', methods=['POST'])
def preview_email():
    """Preview an email template with the given variables."""
    template_body = request.json.get('template')
    variables = request.json.get('variables', {})

    # Render the template with provided variables
    tpl = Template(template_body)
    rendered = tpl.render(**variables)

    return jsonify({"preview": rendered})`,
    vulnerableLine: 13,
    options: [
      { text: "Server-Side Template Injection (SSTI)", correct: true },
      { text: "Cross-Site Scripting (XSS)", correct: false },
      { text: "Remote Code Execution", correct: false },
      { text: "No vulnerability present", correct: false }
    ],
    explanation: "The user supplies the template body itself, not just the variables. Jinja2's Template() compiles arbitrary template code, and Jinja2 templates can access Python internals. An attacker can send template='{{ config }}' to leak Flask config, or use more advanced payloads to execute arbitrary Python code via __class__.__mro__ chains.",
    inputTrace: "request.json['template'] → Template(template_body) → tpl.render() — user input IS the template, not data for a template",
    trap: "It looks like a simple template rendering feature. You might focus on the 'variables' input being unsanitized. The real issue is that the template_body itself comes from the user — they control the Jinja2 code, not just the data.",
    fix: `from jinja2 import Environment, SandboxedEnvironment

# Use Jinja2's sandbox to restrict template capabilities
sandbox = SandboxedEnvironment()

@app.route('/api/email/preview', methods=['POST'])
def preview_email():
    template_body = request.json.get('template')
    variables = request.json.get('variables', {})

    # SandboxedEnvironment restricts access to dangerous attributes
    tpl = sandbox.from_string(template_body)
    rendered = tpl.render(**variables)

    return jsonify({"preview": rendered})`,
    filename: "email_preview",
    impact: `<div class="impact-highlight"><strong>Exploitability:</strong> Critical. Server-side template injection (SSTI) often leads to remote code execution. Client-side template injection enables XSS. <strong>Business impact:</strong> RCE means full server compromise. Even client-side variants enable account takeover. SSTI in Jinja2/ERB/EJS can read environment variables containing secrets.</div>`,
    prevention: `<div class="prevention-item"><strong>Test:</strong> Send <code>{{7*7}}</code> (Jinja2), <code>&lt;%= 7*7 %&gt;</code> (ERB), <code>\${7*7}</code> (EJS) and check if the output is 49.</div><div class="prevention-item"><strong>Prevention at scale:</strong> Never pass user input as a template string. Use sandboxed template environments. Lint for string concatenation in template rendering calls.</div>`,
  },

  {
    id: "d03_05",
    day: 3,
    order: 5,
    title: "Search Results Page",
    language: "javascript",
    difficulty: 2,
    category: "xss",
    code: `const express = require('express');
const router = express.Router();

router.get('/search', (req, res) => {
  const query = req.query.q || '';
  const results = performSearch(query);

  let html = '<html><body>';
  html += '<h1>Search Results</h1>';
  html += '<form><input name="q" value="' + query + '"></form>';

  if (results.length === 0) {
    html += '<p>No results found for: <b>' + query + '</b></p>';
  } else {
    results.forEach(r => {
      html += '<div class="result">';
      html += '<a href="' + r.url + '">' + escapeHtml(r.title) + '</a>';
      html += '<p>' + escapeHtml(r.snippet) + '</p>';
      html += '</div>';
    });
  }

  html += '</body></html>';
  res.send(html);
});

function escapeHtml(str) {
  return str.replace(/</g, '&lt;').replace(/>/g, '&gt;');
}

module.exports = router;`,
    vulnerableLine: 10,
    options: [
      { text: "Reflected Cross-Site Scripting (XSS)", correct: true },
      { text: "SQL Injection", correct: false },
      { text: "Open Redirect", correct: false },
      { text: "No vulnerability present", correct: false }
    ],
    explanation: "The search query is inserted into the HTML input's value attribute AND into the 'No results' message without escaping. While results titles and snippets ARE escaped with escapeHtml(), the query itself is not. An attacker can inject: q=\" onfocus=alert(1) autofocus=\" to break out of the attribute, or q=<script>alert(1)</script> in the body text.",
    inputTrace: "req.query.q → string concatenation into HTML value attribute and body text — query appears unescaped in two places while other output IS escaped",
    trap: "There IS an escapeHtml function, and it IS used for search results. This makes the code look security-aware. But the query parameter itself — used in the input value and the 'no results' message — is never passed through escapeHtml().",
    fix: `router.get('/search', (req, res) => {
  const query = req.query.q || '';
  const results = performSearch(query);

  let html = '<html><body>';
  html += '<h1>Search Results</h1>';
  html += '<form><input name="q" value="' + escapeHtml(query) + '"></form>';

  if (results.length === 0) {
    html += '<p>No results found for: <b>' + escapeHtml(query) + '</b></p>';
  } else {
    results.forEach(r => {
      html += '<div class="result">';
      html += '<a href="' + escapeHtml(r.url) + '">' + escapeHtml(r.title) + '</a>';
      html += '<p>' + escapeHtml(r.snippet) + '</p>';
      html += '</div>';
    });
  }

  html += '</body></html>';
  res.send(html);
});`,
    filename: "search_routes",
    impact: `<div class="impact-highlight"><strong>Exploitability:</strong> High. Reflected XSS requires a crafted link; stored XSS fires for every visitor. <strong>Business impact:</strong> Session hijacking (steal cookies), account takeover, phishing within the trusted domain, keylogging, cryptocurrency wallet theft. Stored XSS in admin panels gives full application control.</div>`,
    prevention: `<div class="prevention-item"><strong>Test:</strong> Inject <code>&lt;script&gt;alert(1)&lt;/script&gt;</code>, <code>&lt;img onerror=alert(1)&gt;</code>, and event handlers in every user-rendered field. Assert HTML encoding in output.</div><div class="prevention-item"><strong>Prevention at scale:</strong> Content-Security-Policy headers. Auto-escaping templates (enabled by default in React, Django, Rails). Semgrep rules for dangerouslySetInnerHTML, raw(), mark_safe().</div>`,
  },

  {
    id: "d03_06",
    day: 3,
    order: 6,
    title: "Notification Mailer",
    language: "ruby",
    difficulty: 2,
    category: "template-injection",
    code: `class NotificationMailer < ApplicationMailer
  def custom_notification(user, subject, body_template)
    @user = user
    @greeting = "Hello #{user.display_name},"

    # Allow admins to define custom email templates
    mail(
      to: user.email,
      subject: subject
    ) do |format|
      format.html { render inline: body_template, locals: { user: @user } }
    end
  end
end

# Called from the controller:
# NotificationMailer.custom_notification(
#   user,
#   params[:subject],
#   params[:body_template]
# ).deliver_later`,
    vulnerableLine: 11,
    options: [
      { text: "Server-Side Template Injection via render inline", correct: true },
      { text: "Cross-Site Scripting (XSS)", correct: false },
      { text: "Email Header Injection", correct: false },
      { text: "No vulnerability present", correct: false }
    ],
    explanation: "The 'render inline:' in Rails evaluates ERB by default. The body_template comes from user input (params[:body_template]). An attacker can submit ERB code like '<%= system(\"id\") %>' or '<%= File.read(\"/etc/passwd\") %>' to execute arbitrary Ruby on the server.",
    inputTrace: "params[:body_template] → render inline: body_template → ERB evaluation — user-supplied string is compiled and executed as Ruby template code",
    trap: "The comment says 'Allow admins to define custom templates', so it feels intentional. But render inline: compiles ERB, giving template authors full Ruby execution. Even if limited to admins, any admin account compromise gives RCE.",
    fix: `class NotificationMailer < ApplicationMailer
  def custom_notification(user, subject, template_name)
    @user = user
    @greeting = "Hello #{user.display_name},"

    # Use pre-defined templates only
    allowed_templates = %w[welcome reminder alert]
    template = allowed_templates.include?(template_name) ? template_name : 'default'

    mail(
      to: user.email,
      subject: subject,
      template_name: template
    )
  end
end`,
    filename: "notification_mailer",
    impact: `<div class="impact-highlight"><strong>Exploitability:</strong> Critical. Server-side template injection (SSTI) often leads to remote code execution. Client-side template injection enables XSS. <strong>Business impact:</strong> RCE means full server compromise. Even client-side variants enable account takeover. SSTI in Jinja2/ERB/EJS can read environment variables containing secrets.</div>`,
    prevention: `<div class="prevention-item"><strong>Test:</strong> Send <code>{{7*7}}</code> (Jinja2), <code>&lt;%= 7*7 %&gt;</code> (ERB), <code>\${7*7}</code> (EJS) and check if the output is 49.</div><div class="prevention-item"><strong>Prevention at scale:</strong> Never pass user input as a template string. Use sandboxed template environments. Lint for string concatenation in template rendering calls.</div>`,
  },

  {
    id: "d03_07",
    day: 3,
    order: 7,
    title: "React Dashboard Widget",
    language: "javascript",
    difficulty: 2,
    category: "xss",
    code: `import React, { useState, useEffect } from 'react';

function AnnouncementWidget() {
  const [announcement, setAnnouncement] = useState(null);

  useEffect(() => {
    fetch('/api/announcements/latest')
      .then(res => res.json())
      .then(data => setAnnouncement(data));
  }, []);

  if (!announcement) return <div>Loading...</div>;

  return (
    <div className="widget">
      <h3>{announcement.title}</h3>
      <div
        className="announcement-body"
        dangerouslySetInnerHTML={{ __html: announcement.body }}
      />
      <span className="author">— {announcement.author_name}</span>
    </div>
  );
}

export default AnnouncementWidget;`,
    vulnerableLine: 19,
    options: [
      { text: "Stored Cross-Site Scripting (XSS)", correct: true },
      { text: "Insecure API Call", correct: false },
      { text: "Missing Input Validation", correct: false },
      { text: "No vulnerability present", correct: false }
    ],
    explanation: "dangerouslySetInnerHTML renders raw HTML from the API response without sanitization. If an attacker can control the announcement body (e.g., via a compromised admin account or SQL injection elsewhere), they can inject arbitrary JavaScript that executes for every dashboard user. React is named this prop 'dangerously' for a reason.",
    inputTrace: "API response → announcement.body → dangerouslySetInnerHTML → rendered as raw HTML in the DOM",
    trap: "React normally auto-escapes JSX expressions (like {announcement.title}), so React components feel safe. But dangerouslySetInnerHTML explicitly opts out of this protection. The title IS safe; the body is NOT.",
    fix: `import DOMPurify from 'dompurify';

function AnnouncementWidget() {
  const [announcement, setAnnouncement] = useState(null);

  useEffect(() => {
    fetch('/api/announcements/latest')
      .then(res => res.json())
      .then(data => setAnnouncement(data));
  }, []);

  if (!announcement) return <div>Loading...</div>;

  // Sanitize HTML before rendering
  const cleanBody = DOMPurify.sanitize(announcement.body);

  return (
    <div className="widget">
      <h3>{announcement.title}</h3>
      <div
        className="announcement-body"
        dangerouslySetInnerHTML={{ __html: cleanBody }}
      />
      <span className="author">— {announcement.author_name}</span>
    </div>
  );
}`,
    filename: "AnnouncementWidget",
    impact: `<div class="impact-highlight"><strong>Exploitability:</strong> High. Reflected XSS requires a crafted link; stored XSS fires for every visitor. <strong>Business impact:</strong> Session hijacking (steal cookies), account takeover, phishing within the trusted domain, keylogging, cryptocurrency wallet theft. Stored XSS in admin panels gives full application control.</div>`,
    prevention: `<div class="prevention-item"><strong>Test:</strong> Inject <code>&lt;script&gt;alert(1)&lt;/script&gt;</code>, <code>&lt;img onerror=alert(1)&gt;</code>, and event handlers in every user-rendered field. Assert HTML encoding in output.</div><div class="prevention-item"><strong>Prevention at scale:</strong> Content-Security-Policy headers. Auto-escaping templates (enabled by default in React, Django, Rails). Semgrep rules for dangerouslySetInnerHTML, raw(), mark_safe().</div>`,
  },

  // ============================================================
];
