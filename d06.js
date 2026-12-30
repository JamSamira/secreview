const CHALLENGES_D06 = [
  // Day 6: Framework Methods That Fool You
  // ============================================================

  {
    id: "d06_01",
    day: 6,
    order: 1,
    title: "Rails User Search",
    language: "ruby",
    difficulty: 3,
    category: "framework",
    code: `class SearchController < ApplicationController
  before_action :authenticate_user!

  def users
    field = params[:field] || "name"
    value = params[:q]

    # Use ActiveRecord's where with hash syntax for safety
    @users = User.where("#{field} LIKE ?", "%#{value}%")
                 .limit(20)

    render json: @users.map { |u| { id: u.id, name: u.name, email: u.email } }
  end
end`,
    vulnerableLine: 8,
    options: [
      { text: "SQL Injection via column name interpolation", correct: true },
      { text: "Information Disclosure", correct: false },
      { text: "Mass Assignment", correct: false },
      { text: "No vulnerability present", correct: false }
    ],
    explanation: "The 'value' parameter is correctly parameterized with the ? placeholder. But the 'field' parameter (the column name) is interpolated directly into the SQL string. Column names can't be parameterized with ?, so they must be validated against an allowlist. An attacker can inject SQL through the field parameter.",
    inputTrace: "params[:field] → string interpolation → User.where(\"#{field} LIKE ?\") — column name is user-controlled and injected into SQL",
    trap: "The ? placeholder for 'value' makes this look properly parameterized. ActiveRecord's .where() with ? IS safe for values. But column names (the part before LIKE) can't be parameterized — they're part of SQL structure, not data. The 'field' interpolation is easy to miss next to the safe '?' usage.",
    fix: `def users
  allowed_fields = %w[name email department title]
  field = allowed_fields.include?(params[:field]) ? params[:field] : "name"
  value = params[:q]

  @users = User.where("#{field} LIKE ?", "%#{value}%").limit(20)

  render json: @users.map { |u| { id: u.id, name: u.name, email: u.email } }
end`,
    filename: "search_controller",
    impact: `<div class="impact-highlight"><strong>Exploitability:</strong> Varies by specific framework method misuse. Often high because developers trust framework methods to be safe by default. <strong>Business impact:</strong> Framework-specific vulnerabilities are often in authentication, authorization, or data handling — meaning account takeover, data breach, or privilege escalation.</div>`,
    prevention: `<div class="prevention-item"><strong>Test:</strong> Write tests specific to the framework method being used — verify mark_safe only on static content, raw() only on pre-sanitized strings, etc.</div><div class="prevention-item"><strong>Prevention at scale:</strong> Semgrep rules for dangerous framework methods. Code review checklist per framework. Keep framework security guides bookmarked and updated.</div>`,
  },

  {
    id: "d06_02",
    day: 6,
    order: 2,
    title: "Django Form Handling",
    language: "python",
    difficulty: 3,
    category: "framework",
    code: `from django.shortcuts import render, redirect
from django.contrib.auth.decorators import login_required
from django.utils.safestring import mark_safe
import json

@login_required
def user_dashboard(request):
    """Render the user dashboard with dynamic config."""
    user_prefs = {
        "theme": request.user.profile.theme,
        "name": request.user.get_full_name(),
        "notifications": request.user.profile.notification_settings,
    }

    # Pass config to JavaScript
    config_json = mark_safe(json.dumps(user_prefs))

    return render(request, 'dashboard.html', {
        'user_config': config_json
    })

# In dashboard.html:
# <script>
#   const config = {{ user_config }};
# </script>`,
    vulnerableLine: 16,
    options: [
      { text: "XSS via mark_safe on user-controlled data", correct: true },
      { text: "Information Disclosure", correct: false },
      { text: "Missing CSRF Token", correct: false },
      { text: "No vulnerability present", correct: false }
    ],
    explanation: "mark_safe() tells Django's template engine to skip HTML escaping. The user's name and theme preferences are user-controlled — if a user sets their name to '</script><script>alert(1)</script>', the mark_safe() will prevent Django from escaping it, resulting in XSS when the JSON is rendered in the script tag.",
    inputTrace: "request.user.get_full_name() → json.dumps() → mark_safe() → template {{ user_config }} — user-controlled name bypasses Django's auto-escaping",
    trap: "json.dumps() seems like it would handle escaping, and the data comes from the authenticated user's own profile. But json.dumps doesn't HTML-encode, and mark_safe explicitly disables Django's HTML escaping. A user can XSS themselves (self-XSS) or, more importantly, an admin viewing user profiles would be affected.",
    fix: `from django.core.serializers.json import DjangoJSONEncoder

@login_required
def user_dashboard(request):
    user_prefs = {
        "theme": request.user.profile.theme,
        "name": request.user.get_full_name(),
        "notifications": request.user.profile.notification_settings,
    }

    # Use Django's json_script filter instead of mark_safe
    return render(request, 'dashboard.html', {
        'user_config': user_prefs
    })

# In dashboard.html — use the |json_script filter:
# {{ user_config|json_script:"user-config" }}
# <script>
#   const config = JSON.parse(
#     document.getElementById('user-config').textContent
#   );
# </script>`,
    filename: "views",
    impact: `<div class="impact-highlight"><strong>Exploitability:</strong> Varies by specific framework method misuse. Often high because developers trust framework methods to be safe by default. <strong>Business impact:</strong> Framework-specific vulnerabilities are often in authentication, authorization, or data handling — meaning account takeover, data breach, or privilege escalation.</div>`,
    prevention: `<div class="prevention-item"><strong>Test:</strong> Write tests specific to the framework method being used — verify mark_safe only on static content, raw() only on pre-sanitized strings, etc.</div><div class="prevention-item"><strong>Prevention at scale:</strong> Semgrep rules for dangerous framework methods. Code review checklist per framework. Keep framework security guides bookmarked and updated.</div>`,
  },

  {
    id: "d06_03",
    day: 6,
    order: 3,
    title: "Express Middleware Order",
    language: "javascript",
    difficulty: 3,
    category: "framework",
    code: `const express = require('express');
const rateLimit = require('express-rate-limit');
const helmet = require('helmet');
const { authenticate } = require('./middleware/auth');

const app = express();

// Security headers
app.use(helmet());

// Parse JSON bodies
app.use(express.json());

// API routes
app.use('/api/public', require('./routes/public'));
app.use('/api/admin', authenticate, require('./routes/admin'));

// Rate limiting
const limiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  max: 100
});
app.use(limiter);

// Health check
app.get('/health', (req, res) => res.json({ status: 'ok' }));

module.exports = app;`,
    vulnerableLine: 23,
    options: [
      { text: "Rate limiter applied after routes (never executes for API)", correct: true },
      { text: "Missing CORS configuration", correct: false },
      { text: "Helmet misconfiguration", correct: false },
      { text: "No vulnerability present", correct: false }
    ],
    explanation: "Express middleware executes in the order it's registered. The rate limiter is added AFTER the API routes. Since the routes send responses (ending the request), the rate limiter middleware never runs for /api/* paths. It only applies to /health and any routes registered after it.",
    inputTrace: "HTTP request → helmet → json parser → routes (response sent) → rate limiter (NEVER REACHED) — middleware ordering defeats the rate limit",
    trap: "All the right security packages are installed and configured: helmet, rate limiter, authentication. The code looks security-conscious. But in Express, ORDER MATTERS — middleware registered after routes is dead code for those routes.",
    fix: `const app = express();

// Security headers
app.use(helmet());

// Rate limiting — BEFORE routes
const limiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  max: 100
});
app.use(limiter);

// Parse JSON bodies
app.use(express.json());

// API routes
app.use('/api/public', require('./routes/public'));
app.use('/api/admin', authenticate, require('./routes/admin'));

// Health check
app.get('/health', (req, res) => res.json({ status: 'ok' }));`,
    filename: "app",
    impact: `<div class="impact-highlight"><strong>Exploitability:</strong> Varies by specific framework method misuse. Often high because developers trust framework methods to be safe by default. <strong>Business impact:</strong> Framework-specific vulnerabilities are often in authentication, authorization, or data handling — meaning account takeover, data breach, or privilege escalation.</div>`,
    prevention: `<div class="prevention-item"><strong>Test:</strong> Write tests specific to the framework method being used — verify mark_safe only on static content, raw() only on pre-sanitized strings, etc.</div><div class="prevention-item"><strong>Prevention at scale:</strong> Semgrep rules for dangerous framework methods. Code review checklist per framework. Keep framework security guides bookmarked and updated.</div>`,
  },

  {
    id: "d06_04",
    day: 6,
    order: 4,
    title: "Rails Redirect",
    language: "ruby",
    difficulty: 3,
    category: "framework",
    code: `class AuthController < ApplicationController
  def login
    user = User.find_by(email: params[:email])

    if user&.authenticate(params[:password])
      sign_in(user)
      redirect_to params[:return_to] || root_path
    else
      flash[:alert] = "Invalid credentials"
      redirect_to login_path
    end
  end

  def logout
    sign_out
    redirect_to login_path
  end
end`,
    vulnerableLine: 7,
    options: [
      { text: "Open Redirect via return_to parameter", correct: true },
      { text: "Missing CSRF Protection", correct: false },
      { text: "Session Fixation", correct: false },
      { text: "No vulnerability present", correct: false }
    ],
    explanation: "redirect_to with a user-controlled URL (params[:return_to]) allows an attacker to redirect users to a malicious site after login. An attacker crafts a login link with return_to=https://evil.com/phishing. After legitimate login, the user is redirected to the phishing site, which could steal credentials or tokens.",
    inputTrace: "params[:return_to] → redirect_to — user-controlled URL becomes the post-login redirect destination",
    trap: "Post-login redirects are a common, expected feature. The || root_path fallback makes it look like there's a safe default. But the redirect_to in Rails follows arbitrary URLs unless you restrict it to local paths.",
    fix: `def login
  user = User.find_by(email: params[:email])

  if user&.authenticate(params[:password])
    sign_in(user)
    # Only allow local redirects
    return_to = params[:return_to]
    if return_to.present? && return_to.start_with?('/')  && !return_to.start_with?('//')
      redirect_to return_to
    else
      redirect_to root_path
    end
  else
    flash[:alert] = "Invalid credentials"
    redirect_to login_path
  end
end`,
    filename: "auth_controller",
    impact: `<div class="impact-highlight"><strong>Exploitability:</strong> Varies by specific framework method misuse. Often high because developers trust framework methods to be safe by default. <strong>Business impact:</strong> Framework-specific vulnerabilities are often in authentication, authorization, or data handling — meaning account takeover, data breach, or privilege escalation.</div>`,
    prevention: `<div class="prevention-item"><strong>Test:</strong> Write tests specific to the framework method being used — verify mark_safe only on static content, raw() only on pre-sanitized strings, etc.</div><div class="prevention-item"><strong>Prevention at scale:</strong> Semgrep rules for dangerous framework methods. Code review checklist per framework. Keep framework security guides bookmarked and updated.</div>`,
  },

  {
    id: "d06_05",
    day: 6,
    order: 5,
    title: "Django QuerySet Filter",
    language: "python",
    difficulty: 3,
    category: "framework",
    code: `from django.http import JsonResponse
from django.contrib.auth.decorators import login_required
from myapp.models import Product

@login_required
def product_search(request):
    """Search products with dynamic filters."""
    filters = {}

    if request.GET.get('category'):
        filters['category'] = request.GET['category']

    if request.GET.get('min_price'):
        filters['price__gte'] = request.GET['min_price']

    if request.GET.get('max_price'):
        filters['price__lte'] = request.GET['max_price']

    # Support custom field lookups
    for key, value in request.GET.items():
        if key.startswith('filter_'):
            field_lookup = key[7:]  # strip 'filter_' prefix
            filters[field_lookup] = value

    products = Product.objects.filter(**filters).values('id', 'name', 'price')
    return JsonResponse(list(products), safe=False)`,
    vulnerableLine: 24,
    options: [
      { text: "ORM Injection via dynamic field lookups", correct: true },
      { text: "SQL Injection", correct: false },
      { text: "Information Disclosure", correct: false },
      { text: "No vulnerability present", correct: false }
    ],
    explanation: "Django's ORM supports powerful lookup expressions like field__contains, field__regex, and even cross-relation lookups like author__password__startswith. By accepting arbitrary filter_ parameters, an attacker can send filter_author__password__startswith=pbkdf2 to probe password hashes, or filter_author__email__regex=.* to enumerate data across relations.",
    inputTrace: "request.GET['filter_X'] → filters[X] → Product.objects.filter(**filters) — attacker controls Django ORM lookup expressions including cross-relation queries",
    trap: "Django's ORM is not raw SQL, so it feels safe. The filter() method with **kwargs is a standard Django pattern. But the double-underscore syntax (field__lookup) is powerful enough to traverse relations and extract sensitive data from related models.",
    fix: `ALLOWED_FILTER_FIELDS = {
    'category': 'category',
    'brand': 'brand',
    'in_stock': 'in_stock',
}

@login_required
def product_search(request):
    filters = {}

    if request.GET.get('category'):
        filters['category'] = request.GET['category']
    if request.GET.get('min_price'):
        filters['price__gte'] = request.GET['min_price']
    if request.GET.get('max_price'):
        filters['price__lte'] = request.GET['max_price']

    # Only allow pre-defined filter fields
    for key, value in request.GET.items():
        if key.startswith('filter_'):
            field = key[7:]
            if field in ALLOWED_FILTER_FIELDS:
                filters[ALLOWED_FILTER_FIELDS[field]] = value

    products = Product.objects.filter(**filters).values('id', 'name', 'price')
    return JsonResponse(list(products), safe=False)`,
    filename: "product_views",
    impact: `<div class="impact-highlight"><strong>Exploitability:</strong> Varies by specific framework method misuse. Often high because developers trust framework methods to be safe by default. <strong>Business impact:</strong> Framework-specific vulnerabilities are often in authentication, authorization, or data handling — meaning account takeover, data breach, or privilege escalation.</div>`,
    prevention: `<div class="prevention-item"><strong>Test:</strong> Write tests specific to the framework method being used — verify mark_safe only on static content, raw() only on pre-sanitized strings, etc.</div><div class="prevention-item"><strong>Prevention at scale:</strong> Semgrep rules for dangerous framework methods. Code review checklist per framework. Keep framework security guides bookmarked and updated.</div>`,
  },

  {
    id: "d06_06",
    day: 6,
    order: 6,
    title: "Express Static Files",
    language: "javascript",
    difficulty: 3,
    category: "framework",
    code: `const express = require('express');
const path = require('path');
const app = express();

// Serve the React frontend
app.use(express.static(path.join(__dirname, 'public')));

// API routes
app.use('/api', require('./routes/api'));

// Serve .env for frontend config
app.get('/config', (req, res) => {
  res.sendFile(path.join(__dirname, '.env'));
});

// SPA fallback: serve index.html for all unmatched routes
app.get('*', (req, res) => {
  res.sendFile(path.join(__dirname, 'public', 'index.html'));
});

app.listen(3000);`,
    vulnerableLine: 13,
    options: [
      { text: "Sensitive File Exposure (.env served over HTTP)", correct: true },
      { text: "Path Traversal", correct: false },
      { text: "Missing CORS Headers", correct: false },
      { text: "No vulnerability present", correct: false }
    ],
    explanation: "The /config endpoint directly serves the .env file, which typically contains database credentials, API keys, and secrets. This makes all server-side secrets accessible to anyone who can reach the endpoint. Even if the intent was to serve 'frontend config', the .env file contains ALL environment variables, not just public ones.",
    inputTrace: "GET /config → res.sendFile(.env) → all environment variables exposed — server secrets served as a public endpoint",
    trap: "The comment says 'frontend config', making it seem intentional and harmless. If you're scanning for injection or complex attacks, you might skip over a simple sendFile call. But serving .env is catastrophic — it contains every secret the server knows.",
    fix: `// Create a separate public config endpoint with ONLY public values
app.get('/config', (req, res) => {
  res.json({
    apiUrl: process.env.PUBLIC_API_URL,
    appName: process.env.PUBLIC_APP_NAME,
    analyticsId: process.env.PUBLIC_ANALYTICS_ID,
    // Never expose: DATABASE_URL, JWT_SECRET, API_KEYS, etc.
  });
});`,
    filename: "server",
    impact: `<div class="impact-highlight"><strong>Exploitability:</strong> Varies by specific framework method misuse. Often high because developers trust framework methods to be safe by default. <strong>Business impact:</strong> Framework-specific vulnerabilities are often in authentication, authorization, or data handling — meaning account takeover, data breach, or privilege escalation.</div>`,
    prevention: `<div class="prevention-item"><strong>Test:</strong> Write tests specific to the framework method being used — verify mark_safe only on static content, raw() only on pre-sanitized strings, etc.</div><div class="prevention-item"><strong>Prevention at scale:</strong> Semgrep rules for dangerous framework methods. Code review checklist per framework. Keep framework security guides bookmarked and updated.</div>`,
  },

  {
    id: "d06_07",
    day: 6,
    order: 7,
    title: "Rails Params Handling",
    language: "ruby",
    difficulty: 3,
    category: "framework",
    code: `class ApiController < ApplicationController
  skip_before_action :verify_authenticity_token

  def webhook
    payload = JSON.parse(request.body.read)
    event_type = payload["type"]
    data = payload["data"]

    case event_type
    when "user.created"
      handle_user_created(data)
    when "payment.completed"
      handle_payment_completed(data)
    else
      Rails.logger.warn("Unknown webhook event: #{event_type}")
    end

    head :ok
  end

  private

  def handle_payment_completed(data)
    order = Order.find_by(external_id: data["order_id"])
    return unless order

    order.update(
      status: "paid",
      amount: data["amount"],
      paid_at: Time.current
    )
  end
end`,
    vulnerableLine: 2,
    options: [
      { text: "CSRF protection disabled without webhook signature verification", correct: true },
      { text: "SQL Injection", correct: false },
      { text: "Mass Assignment", correct: false },
      { text: "No vulnerability present", correct: false }
    ],
    explanation: "skip_before_action :verify_authenticity_token disables Rails' CSRF protection for the entire controller. While webhooks legitimately need CSRF disabled (they come from external services, not browsers), there's no webhook signature verification. Anyone can POST fake webhook events to mark orders as paid without actually paying.",
    inputTrace: "Any HTTP POST → no CSRF check, no signature check → handle_payment_completed → order.update(status: 'paid') — unauthenticated requests can mark orders as paid",
    trap: "skip_before_action :verify_authenticity_token is a common pattern for webhook endpoints, so it looks normal. The code handles events correctly and even has proper error handling. But without verifying the webhook signature (e.g., Stripe's webhook secret), anyone can forge events.",
    fix: `class ApiController < ApplicationController
  skip_before_action :verify_authenticity_token

  def webhook
    # Verify webhook signature
    signature = request.headers["X-Webhook-Signature"]
    payload = request.body.read

    unless verify_webhook_signature(payload, signature)
      head :unauthorized
      return
    end

    parsed = JSON.parse(payload)
    event_type = parsed["type"]
    data = parsed["data"]

    case event_type
    when "user.created"
      handle_user_created(data)
    when "payment.completed"
      handle_payment_completed(data)
    end

    head :ok
  end

  private

  def verify_webhook_signature(payload, signature)
    expected = OpenSSL::HMAC.hexdigest(
      "SHA256",
      Rails.application.credentials.webhook_secret,
      payload
    )
    ActiveSupport::SecurityUtils.secure_compare(expected, signature.to_s)
  end
end`,
    filename: "api_controller",
    impact: `<div class="impact-highlight"><strong>Exploitability:</strong> Varies by specific framework method misuse. Often high because developers trust framework methods to be safe by default. <strong>Business impact:</strong> Framework-specific vulnerabilities are often in authentication, authorization, or data handling — meaning account takeover, data breach, or privilege escalation.</div>`,
    prevention: `<div class="prevention-item"><strong>Test:</strong> Write tests specific to the framework method being used — verify mark_safe only on static content, raw() only on pre-sanitized strings, etc.</div><div class="prevention-item"><strong>Prevention at scale:</strong> Semgrep rules for dangerous framework methods. Code review checklist per framework. Keep framework security guides bookmarked and updated.</div>`,
  },

  // ============================================================
];
