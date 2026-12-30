const CHALLENGES_D11_SET2 = [
  {
    id: "d11_08",
    day: 11,
    order: 8,
    title: "Request Logger Middleware",
    language: "python",
    difficulty: 1,
    category: "log-injection",
    code: `from flask import Flask, request
import logging

app = Flask(__name__)
logger = logging.getLogger('audit')

@app.before_request
def log_request():
    username = request.headers.get('X-Username', 'anonymous')
    action = request.args.get('action', 'unknown')
    logger.info(f"User {username} performed {action} on {request.path}")

@app.route('/api/transfer', methods=['POST'])
def transfer():
    amount = request.json.get('amount')
    to_account = request.json.get('to_account')
    logger.info(f"Transfer: {amount} to {to_account}")
    return {'status': 'ok'}`,
    vulnerableLine: 11,
    options: [
      { text: "Log injection via user-controlled headers and parameters written to log output", correct: true },
      { text: "Missing authentication on the transfer endpoint", correct: false },
      { text: "Sensitive data exposure in transfer logs", correct: false },
      { text: "No vulnerability — logging user actions is a security best practice", correct: false }
    ],
    explanation: "The X-Username header and action parameter are user-controlled and written directly into log entries. An attacker can inject newlines and fake log entries: X-Username=admin\\nINFO:audit:User admin performed delete_all. This forges audit trails and can mislead incident response.",
    inputTrace: "request.headers['X-Username'], request.args['action'] -> f-string -> logger.info() — user input written directly into structured log lines",
    trap: "Logging requests looks like a security best practice. The trap is that log injection isn't about logging too much — it's about letting user input control log format and content, which breaks audit integrity.",
    fix: `import re

@app.before_request
def log_request():
    username = request.headers.get('X-Username', 'anonymous')
    action = request.args.get('action', 'unknown')
    # Strip newlines and control characters to prevent log injection
    safe_username = re.sub(r'[\\r\\n\\t]', '', username)[:64]
    safe_action = re.sub(r'[\\r\\n\\t]', '', action)[:32]
    logger.info("User %s performed %s on %s", safe_username, safe_action, request.path)`,
    filename: "request_logger",
    impact: `<div class="impact-highlight"><strong>Exploitability:</strong> Easy — inject newlines via headers or query params to forge log entries. <strong>Business impact:</strong> Corrupted audit trail, false evidence during incident response, potential compliance violations when logs are relied on for SOC2/PCI.</div>`,
    prevention: `<div class="prevention-item"><strong>Test:</strong> Send X-Username header with embedded \\n characters and verify the log file shows a single line, not multiple.</div><div class="prevention-item"><strong>Prevention at scale:</strong> Strip or encode control characters from all user input before logging. Use structured logging (JSON) where field boundaries can't be forged.</div>`,
  },

  {
    id: "d11_09",
    day: 11,
    order: 9,
    title: "Authentication Error Handler",
    language: "javascript",
    difficulty: 1,
    category: "info-disclosure",
    code: `const express = require('express');
const jwt = require('jsonwebtoken');
const router = express.Router();

router.post('/api/auth/login', async (req, res) => {
  try {
    const { email, password } = req.body;
    const user = await User.findOne({ email });

    if (!user) {
      return res.status(401).json({ error: \`No account found for \${email}\` });
    }

    if (!await user.comparePassword(password)) {
      return res.status(401).json({ error: 'Invalid password for this account' });
    }

    const token = jwt.sign({ id: user.id, role: user.role }, process.env.JWT_SECRET);
    res.json({ token, user: { id: user.id, email: user.email, role: user.role } });
  } catch (err) {
    res.status(500).json({ error: err.message, stack: err.stack });
  }
});

module.exports = router;`,
    vulnerableLine: 11,
    options: [
      { text: "User enumeration via different error messages for invalid email vs invalid password", correct: true },
      { text: "JWT token exposure in the response body", correct: false },
      { text: "Stack trace exposure in the catch block is the primary issue", correct: false },
      { text: "Missing rate limiting on login attempts", correct: false }
    ],
    explanation: "The endpoint returns different messages for 'no account found' vs 'invalid password', allowing attackers to enumerate valid email addresses. The stack trace in the catch block is also a vulnerability, but user enumeration is the more impactful and commonly exploited issue.",
    inputTrace: "req.body.email -> User.findOne -> distinct error messages reveal whether the email exists in the database",
    trap: "The stack trace leak in the catch block is obvious, but it's the error handler people look at. The real high-value vulnerability is the user enumeration in the main flow — different messages for 'user not found' vs 'wrong password' let attackers build a list of valid accounts.",
    fix: `router.post('/api/auth/login', async (req, res) => {
  try {
    const { email, password } = req.body;
    const user = await User.findOne({ email });

    // Generic message for both cases — prevents user enumeration
    if (!user || !await user.comparePassword(password)) {
      return res.status(401).json({ error: 'Invalid email or password' });
    }

    const token = jwt.sign({ id: user.id, role: user.role }, process.env.JWT_SECRET);
    res.json({ token, user: { id: user.id, email: user.email, role: user.role } });
  } catch (err) {
    console.error('Login error:', err);
    res.status(500).json({ error: 'An internal error occurred' });
  }
});`,
    filename: "auth_handler",
    impact: `<div class="impact-highlight"><strong>Exploitability:</strong> Trivial — automated tools can enumerate thousands of emails per minute by checking response messages. <strong>Business impact:</strong> Validated email list enables targeted credential stuffing, phishing campaigns, and social engineering.</div>`,
    prevention: `<div class="prevention-item"><strong>Test:</strong> Send login requests with a known-valid and known-invalid email, both with wrong passwords. Both responses should be identical (message, timing, status code).</div><div class="prevention-item"><strong>Prevention at scale:</strong> Use a single generic error message for all authentication failures. Add constant-time comparison to prevent timing-based enumeration.</div>`,
  },

  {
    id: "d11_10",
    day: 11,
    order: 10,
    title: "Exception Detail API",
    language: "ruby",
    difficulty: 2,
    category: "stack-trace-exposure",
    code: `class ApiController < ApplicationController
  rescue_from StandardError, with: :handle_error

  private

  def handle_error(exception)
    error_data = {
      error: exception.class.name,
      message: exception.message,
      backtrace: exception.backtrace&.first(10),
      params: request.params.except(:controller, :action),
      environment: {
        ruby_version: RUBY_VERSION,
        rails_version: Rails.version,
        database: ActiveRecord::Base.connection_db_config.configuration_hash
      }
    }

    Rails.logger.error(error_data.to_json)
    render json: error_data, status: :internal_server_error
  end
end`,
    vulnerableLine: 7,
    options: [
      { text: "Database credentials and stack traces exposed in API error responses", correct: true },
      { text: "Logging sensitive request parameters", correct: false },
      { text: "Missing CSRF protection in the API controller", correct: false },
      { text: "Rescue from StandardError is too broad", correct: false }
    ],
    explanation: "The error handler sends the full exception details including stack trace, request parameters, Ruby/Rails versions, and critically the database connection configuration (which includes host, username, password, database name) directly in the JSON response to the client.",
    inputTrace: "Any unhandled exception -> handle_error -> ActiveRecord::Base.connection_db_config.configuration_hash -> JSON response to client with DB credentials",
    trap: "The developer had good intentions — structured error logging is a best practice. But the same data object used for logging is also sent in the response. The database configuration hash is the critical leak: it contains connection credentials.",
    fix: `def handle_error(exception)
  error_id = SecureRandom.uuid

  # Log full details server-side only
  Rails.logger.error({
    error_id: error_id,
    error: exception.class.name,
    message: exception.message,
    backtrace: exception.backtrace&.first(10)
  }.to_json)

  # Return only a reference ID to the client
  render json: {
    error: 'Internal server error',
    error_id: error_id,
    message: 'An unexpected error occurred. Please contact support with this error ID.'
  }, status: :internal_server_error
end`,
    filename: "api_controller",
    impact: `<div class="impact-highlight"><strong>Exploitability:</strong> Trivial — trigger any server error (malformed input, 404, type error) and the response includes DB credentials and version info. <strong>Business impact:</strong> Direct database access with leaked credentials, targeted exploits using disclosed version information.</div>`,
    prevention: `<div class="prevention-item"><strong>Test:</strong> Send deliberately malformed requests and verify error responses contain only a generic message and error ID, never stack traces or configuration data.</div><div class="prevention-item"><strong>Prevention at scale:</strong> Never share the same error object between logging and client responses. Use error correlation IDs. Filter ActiveRecord connection config from all outputs.</div>`,
  },

  {
    id: "d11_11",
    day: 11,
    order: 11,
    title: "Debug Mode Health Check",
    language: "python",
    difficulty: 1,
    category: "debug-endpoint",
    code: `from flask import Flask, jsonify
import os
import psutil
import sys

app = Flask(__name__)

@app.route('/health')
def health():
    return jsonify({'status': 'ok'})

@app.route('/debug/info')
def debug_info():
    return jsonify({
        'python_version': sys.version,
        'env_vars': dict(os.environ),
        'memory_mb': psutil.Process().memory_info().rss / 1024 / 1024,
        'open_connections': len(psutil.net_connections()),
        'cpu_percent': psutil.cpu_percent(),
        'cwd': os.getcwd(),
        'loaded_modules': list(sys.modules.keys()),
        'pid': os.getpid()
    })`,
    vulnerableLine: 15,
    options: [
      { text: "Unauthenticated debug endpoint exposes environment variables including secrets", correct: true },
      { text: "Memory and CPU information enables denial of service attacks", correct: false },
      { text: "Process ID disclosure allows signal injection attacks", correct: false },
      { text: "No vulnerability — debug endpoints are standard for monitoring", correct: false }
    ],
    explanation: "The /debug/info endpoint requires no authentication and returns dict(os.environ), which includes all environment variables — typically containing DATABASE_URL, API keys, JWT secrets, cloud credentials, and other secrets. Any internet-facing request to this path leaks every secret on the server.",
    inputTrace: "GET /debug/info (no auth) -> os.environ -> full environment variable dump including secrets in JSON response",
    trap: "It sits next to a legitimate /health endpoint and looks like standard infrastructure tooling. The endpoint name 'debug/info' suggests it was meant for development but was never removed or restricted before deployment.",
    fix: `@app.route('/debug/info')
@require_admin_auth
def debug_info():
    # Only expose non-sensitive operational metrics
    return jsonify({
        'python_version': sys.version,
        'memory_mb': psutil.Process().memory_info().rss / 1024 / 1024,
        'cpu_percent': psutil.cpu_percent(),
        'uptime_seconds': time.time() - START_TIME
    })
    # Never expose: os.environ, sys.modules, working directory, PID`,
    filename: "debug_endpoint",
    impact: `<div class="impact-highlight"><strong>Exploitability:</strong> Trivial — a single GET request with no authentication. <strong>Business impact:</strong> Full secret compromise: database credentials, API keys, JWT signing keys, cloud provider tokens. This is often the fastest path to total system compromise.</div>`,
    prevention: `<div class="prevention-item"><strong>Test:</strong> Scan for common debug paths (/debug, /debug/info, /_debug, /actuator) and verify they either 404 or require authentication.</div><div class="prevention-item"><strong>Prevention at scale:</strong> Never expose os.environ. Use a CI check that greps for os.environ in route handlers. Remove debug routes in production builds or gate them behind VPN + auth.</div>`,
  },

  {
    id: "d11_12",
    day: 11,
    order: 12,
    title: "Payment Processing Logger",
    language: "ruby",
    difficulty: 2,
    category: "sensitive-data-logging",
    code: `class PaymentsController < ApplicationController
  before_action :authenticate_user!

  def create
    payment_params = params.require(:payment).permit(
      :amount, :currency, :card_number, :cvv, :expiry, :billing_name
    )

    Rails.logger.info("[Payment] Processing: #{payment_params.to_h}")

    begin
      result = PaymentGateway.charge(payment_params)
      Rails.logger.info("[Payment] Success: order=#{result.order_id} amount=#{payment_params[:amount]}")
      render json: { order_id: result.order_id }
    rescue PaymentGateway::DeclinedError => e
      Rails.logger.warn("[Payment] Declined: #{payment_params.to_h} reason=#{e.message}")
      render json: { error: 'Payment declined' }, status: :payment_required
    end
  end
end`,
    vulnerableLine: 9,
    options: [
      { text: "Credit card numbers and CVVs logged in plaintext — PCI DSS violation", correct: true },
      { text: "Payment gateway credentials exposed in error messages", correct: false },
      { text: "Missing CSRF protection on payment endpoint", correct: false },
      { text: "Mass assignment vulnerability in payment params", correct: false }
    ],
    explanation: "payment_params.to_h is logged at INFO level on both success and failure paths, which includes card_number, cvv, and expiry in plaintext. This violates PCI DSS requirements 3.3 and 3.4 (mask PAN, never store CVV). Log aggregation systems (Splunk, ELK, Datadog) would retain these in searchable plaintext.",
    inputTrace: "params[:payment] including :card_number, :cvv -> payment_params.to_h -> Rails.logger.info/warn -> log files and log aggregation systems",
    trap: "The developer used strong_parameters (permit), which is a good Rails practice for mass assignment prevention. But permit doesn't sanitize for logging — it still includes every permitted field. The logging looks like standard audit logging.",
    fix: `def create
  payment_params = params.require(:payment).permit(
    :amount, :currency, :card_number, :cvv, :expiry, :billing_name
  )

  # Log only non-sensitive fields
  safe_log = payment_params.to_h.slice('amount', 'currency', 'billing_name')
  safe_log['card_last4'] = payment_params[:card_number]&.last(4)
  Rails.logger.info("[Payment] Processing: #{safe_log}")

  begin
    result = PaymentGateway.charge(payment_params)
    Rails.logger.info("[Payment] Success: order=#{result.order_id} amount=#{payment_params[:amount]}")
    render json: { order_id: result.order_id }
  rescue PaymentGateway::DeclinedError => e
    Rails.logger.warn("[Payment] Declined: #{safe_log} reason=#{e.message}")
    render json: { error: 'Payment declined' }, status: :payment_required
  end
end`,
    filename: "payments_controller",
    impact: `<div class="impact-highlight"><strong>Exploitability:</strong> Any log reader (ops, dev, SIEM) can harvest card numbers. No external attack needed. <strong>Business impact:</strong> PCI DSS non-compliance (automatic), potential fines up to $500K/month, mandatory forensic audit, loss of card processing ability.</div>`,
    prevention: `<div class="prevention-item"><strong>Test:</strong> Process a test payment and grep log output for the full card number. It must never appear.</div><div class="prevention-item"><strong>Prevention at scale:</strong> Build a log sanitizer that redacts known sensitive patterns (16-digit numbers, CVV-length fields). Use PCI scoping to ensure cardholder data never reaches log aggregation.</div>`,
  },

  {
    id: "d11_13",
    day: 11,
    order: 13,
    title: "GraphQL Error Formatter",
    language: "javascript",
    difficulty: 2,
    category: "verbose-errors",
    code: `const { ApolloServer } = require('apollo-server-express');

const server = new ApolloServer({
  typeDefs,
  resolvers,
  formatError: (err) => {
    // Log the full error for debugging
    console.error('GraphQL Error:', JSON.stringify(err, null, 2));

    return {
      message: err.message,
      path: err.path,
      extensions: {
        code: err.extensions?.code || 'INTERNAL_ERROR',
        exception: {
          stacktrace: err.extensions?.exception?.stacktrace,
          query: err.extensions?.exception?.query,
          bindings: err.extensions?.exception?.bindings,
        },
        serviceName: process.env.SERVICE_NAME,
        nodeVersion: process.version,
      }
    };
  },
  introspection: true,
  playground: true,
});`,
    vulnerableLine: 10,
    options: [
      { text: "SQL queries, parameter bindings, and stack traces leaked in GraphQL error responses", correct: true },
      { text: "Introspection and playground enabled in production", correct: false },
      { text: "Console.error leaks errors to stdout", correct: false },
      { text: "Missing authentication on GraphQL endpoint", correct: false }
    ],
    explanation: "The formatError function passes through the exception's stacktrace, underlying SQL query, and query bindings (parameter values) to the client. When a database error occurs, the full SQL statement and bound values (which may include user data or internal IDs) are returned. Combined with service name and node version, this gives attackers a detailed map.",
    inputTrace: "Any failing GraphQL query -> resolver error -> formatError -> err.extensions.exception.query/bindings/stacktrace -> client response",
    trap: "formatError looks like it's sanitizing errors (it's a custom formatter, not the default). But it passes through the most dangerous fields: the raw SQL query and its bindings. Introspection/playground are also issues but less critical than leaking queries.",
    fix: `const server = new ApolloServer({
  typeDefs,
  resolvers,
  formatError: (err) => {
    const errorId = crypto.randomUUID();
    console.error('GraphQL Error:', errorId, JSON.stringify(err, null, 2));

    // Only return safe information to clients
    return {
      message: err.extensions?.code === 'BAD_USER_INPUT'
        ? err.message
        : 'An internal error occurred',
      path: err.path,
      extensions: {
        code: err.extensions?.code || 'INTERNAL_ERROR',
        errorId,
      }
    };
  },
  introspection: process.env.NODE_ENV !== 'production',
  playground: process.env.NODE_ENV !== 'production',
});`,
    filename: "graphql_server",
    impact: `<div class="impact-highlight"><strong>Exploitability:</strong> Send malformed queries to trigger DB errors; the response contains the full SQL and bound parameter values. <strong>Business impact:</strong> Database schema disclosure, query pattern leaks enabling SQL injection, parameter values exposing internal data.</div>`,
    prevention: `<div class="prevention-item"><strong>Test:</strong> Send intentionally malformed GraphQL queries and verify responses never contain SQL, stack traces, or server configuration.</div><div class="prevention-item"><strong>Prevention at scale:</strong> Strip all exception details from client responses in production. Use error IDs for correlation. Disable introspection and playground in production.</div>`,
  },

  {
    id: "d11_14",
    day: 11,
    order: 14,
    title: "Webhook Event Logger",
    language: "python",
    difficulty: 2,
    category: "log-injection",
    code: `from fastapi import FastAPI, Request
import logging
import json

app = FastAPI()
logger = logging.getLogger("webhooks")

@app.post("/webhooks/{provider}")
async def receive_webhook(provider: str, request: Request):
    body = await request.json()
    headers = dict(request.headers)

    log_entry = {
        "provider": provider,
        "event": body.get("event_type", "unknown"),
        "timestamp": body.get("timestamp"),
        "headers": headers,
        "payload": body
    }
    logger.info(f"Webhook received: {json.dumps(log_entry)}")

    if body.get("event_type") == "payment.completed":
        await process_payment(body)
        logger.info(f"Payment processed: customer={body['customer_email']} amount={body['amount']}")

    return {"status": "received"}`,
    vulnerableLine: 20,
    options: [
      { text: "Webhook secrets from headers and sensitive payment data logged in plaintext", correct: true },
      { text: "Missing webhook signature verification allows spoofed events", correct: false },
      { text: "Log injection via provider path parameter", correct: false },
      { text: "JSON parsing without size limits enables denial of service", correct: false }
    ],
    explanation: "The entire request headers dictionary (including Authorization, X-Webhook-Secret, and signature headers) is logged alongside the full payload body. For payment events, customer email and amount are logged explicitly. Webhook secrets in logs allow attackers to forge future webhooks.",
    inputTrace: "request.headers (including auth headers) + request.json() (full payload with PII) -> log_entry dict -> logger.info -> log storage with secrets and customer data",
    trap: "Missing webhook signature verification is a real issue, but it's what people look for first. The more damaging vulnerability is logging the full headers dictionary — this captures webhook signing secrets that enable an attacker to forge authenticated webhooks indefinitely.",
    fix: `SENSITIVE_HEADERS = {'authorization', 'x-webhook-secret', 'x-signature', 'x-hub-signature-256'}

@app.post("/webhooks/{provider}")
async def receive_webhook(provider: str, request: Request):
    body = await request.json()
    # Filter sensitive headers before logging
    safe_headers = {
        k: v for k, v in request.headers.items()
        if k.lower() not in SENSITIVE_HEADERS
    }

    log_entry = {
        "provider": provider,
        "event": body.get("event_type", "unknown"),
        "timestamp": body.get("timestamp"),
        "headers": safe_headers,
    }
    logger.info("Webhook received: %s", json.dumps(log_entry))

    if body.get("event_type") == "payment.completed":
        await process_payment(body)
        logger.info("Payment processed: customer=%s amount=%s",
                     body.get('customer_email', '')[:3] + '***', body.get('amount'))

    return {"status": "received"}`,
    filename: "webhook_logger",
    impact: `<div class="impact-highlight"><strong>Exploitability:</strong> Read access to logs (breach, insider, misconfigured log service) exposes webhook signing secrets and customer PII. <strong>Business impact:</strong> Leaked webhook secrets allow forging payment events, triggering fake order fulfillment. Customer email/payment data in logs creates GDPR/PCI exposure.</div>`,
    prevention: `<div class="prevention-item"><strong>Test:</strong> Send a webhook with a known secret header and grep logs — the secret value must not appear.</div><div class="prevention-item"><strong>Prevention at scale:</strong> Maintain a denylist of sensitive header names and strip them before logging. Never log full payload bodies for financial events. Use structured logging with explicit field selection.</div>`,
  },
];
