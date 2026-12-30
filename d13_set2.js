const CHALLENGES_D13_SET2 = [
  {
    id: "d13_08",
    day: 13,
    order: 8,
    title: "GraphQL Query Depth Abuse",
    language: "javascript",
    difficulty: 1,
    category: "graphql-abuse",
    code: `const { ApolloServer, gql } = require('apollo-server-express');

const typeDefs = gql\`
  type User {
    id: ID!
    name: String!
    friends: [User!]!
    posts: [Post!]!
  }
  type Post {
    id: ID!
    title: String!
    author: User!
    comments: [Comment!]!
  }
  type Comment {
    id: ID!
    body: String!
    author: User!
  }
  type Query {
    user(id: ID!): User
  }
\`;

const server = new ApolloServer({
  typeDefs,
  resolvers,
  introspection: true,
});

server.applyMiddleware({ app });`,
    vulnerableLine: 25,
    options: [
      { text: "No query depth or complexity limits — circular references enable exponential resource consumption", correct: true },
      { text: "Introspection enabled allows schema discovery", correct: false },
      { text: "Missing authentication on the GraphQL endpoint", correct: false },
      { text: "N+1 query problem in the resolver structure", correct: false }
    ],
    explanation: "User.friends returns [User], User.posts returns [Post], Post.author returns User, and Comment.author returns User — creating circular references. Without depth limits, an attacker can send: { user(id:1) { friends { friends { friends { posts { comments { author { friends { ... }}}}}}}} } nesting 20+ levels deep, causing exponential database queries and memory consumption.",
    inputTrace: "Deeply nested GraphQL query -> resolver chain follows circular references -> each level multiplies DB queries exponentially -> server OOM or CPU exhaustion",
    trap: "Circular type references are normal in GraphQL schemas and required for relational data. The vulnerability isn't the schema design — it's the missing depth/complexity limits on the server. Introspection is a lesser issue that distracts.",
    fix: `const depthLimit = require('graphql-depth-limit');
const { createComplexityLimitRule } = require('graphql-validation-complexity');

const server = new ApolloServer({
  typeDefs,
  resolvers,
  introspection: process.env.NODE_ENV !== 'production',
  validationRules: [
    depthLimit(5),
    createComplexityLimitRule(1000),
  ],
  plugins: [{
    requestDidStart: () => ({
      didResolveOperation({ request, document }) {
        // Log complex queries for monitoring
      }
    })
  }]
});`,
    filename: "graphql_schema",
    impact: `<div class="impact-highlight"><strong>Exploitability:</strong> A single deeply nested query can consume gigabytes of memory and thousands of DB queries. <strong>Business impact:</strong> Denial of service — one request can crash the server or exhaust database connections, taking down the entire API.</div>`,
    prevention: `<div class="prevention-item"><strong>Test:</strong> Send a query nested 20 levels deep through circular references and verify the server rejects it before execution.</div><div class="prevention-item"><strong>Prevention at scale:</strong> Set query depth limits (5-10), complexity limits (cost per field), and timeout per query. Use persisted queries in production to allow only pre-approved query shapes.</div>`,
  },

  {
    id: "d13_09",
    day: 13,
    order: 9,
    title: "User Profile Update API",
    language: "python",
    difficulty: 1,
    category: "mass-assignment",
    code: `from fastapi import FastAPI, Depends
from sqlalchemy.orm import Session
from pydantic import BaseModel
from typing import Optional

app = FastAPI()

class UserUpdate(BaseModel):
    class Config:
        extra = 'allow'

@app.patch("/api/users/me")
async def update_profile(updates: UserUpdate, db: Session = Depends(get_db),
                          user = Depends(get_current_user)):
    update_data = updates.dict(exclude_unset=True)

    for field, value in update_data.items():
        setattr(user, field, value)

    db.commit()
    db.refresh(user)
    return {"user": user.to_dict()}`,
    vulnerableLine: 17,
    options: [
      { text: "Mass assignment: extra='allow' lets users set any model field including role and is_admin", correct: true },
      { text: "Missing input validation on update values", correct: false },
      { text: "SQL injection through setattr with user-controlled field names", correct: false },
      { text: "No vulnerability — Pydantic validates the input schema", correct: false }
    ],
    explanation: "The Pydantic model uses extra='allow', which accepts any field beyond those defined. Combined with the loop that calls setattr for every key, an attacker can send {\"role\": \"admin\", \"is_admin\": true, \"is_verified\": true} to modify any column on the User model, including privilege fields.",
    inputTrace: "Request body with arbitrary fields -> UserUpdate(extra='allow') accepts them -> updates.dict() includes them -> setattr(user, field, value) writes to ORM model -> db.commit() persists to database",
    trap: "FastAPI + Pydantic looks safe by default because Pydantic normally validates schemas strictly. But extra='allow' disables that protection, and the developer may have added it to allow 'flexible' updates. The setattr loop is the execution path but the root cause is the permissive schema.",
    fix: `class UserUpdate(BaseModel):
    name: Optional[str] = None
    email: Optional[str] = None
    bio: Optional[str] = None
    avatar_url: Optional[str] = None
    # Explicitly list only user-editable fields
    # No extra='allow' — unknown fields are rejected

@app.patch("/api/users/me")
async def update_profile(updates: UserUpdate, db: Session = Depends(get_db),
                          user = Depends(get_current_user)):
    update_data = updates.dict(exclude_unset=True)

    ALLOWED_FIELDS = {'name', 'email', 'bio', 'avatar_url'}
    for field, value in update_data.items():
        if field in ALLOWED_FIELDS:
            setattr(user, field, value)

    db.commit()
    db.refresh(user)
    return {"user": user.to_dict()}`,
    filename: "user_profile_api",
    impact: `<div class="impact-highlight"><strong>Exploitability:</strong> Send {"is_admin": true} in a PATCH request. <strong>Business impact:</strong> Privilege escalation to admin for any authenticated user. Full account takeover if email or password_hash fields are writable.</div>`,
    prevention: `<div class="prevention-item"><strong>Test:</strong> Send a PATCH with is_admin=true and role=admin fields and verify they are ignored or rejected.</div><div class="prevention-item"><strong>Prevention at scale:</strong> Never use extra='allow' on input models. Explicitly list editable fields. Use separate Pydantic models for create vs update vs admin-update. Allowlist fields in the update loop.</div>`,
  },

  {
    id: "d13_10",
    day: 13,
    order: 10,
    title: "Token Bucket Rate Limiter",
    language: "ruby",
    difficulty: 2,
    category: "broken-rate-limiting",
    code: `class RateLimiter
  def initialize(redis)
    @redis = redis
  end

  def check_rate_limit(request)
    identifier = request.headers['X-Forwarded-For'] || request.ip
    key = "rate_limit:#{identifier}"

    current = @redis.get(key).to_i
    if current >= 100
      return false
    end

    @redis.incr(key)
    @redis.expire(key, 60) unless @redis.ttl(key) > 0
    true
  end
end

class ApplicationController < ActionController::Base
  before_action :enforce_rate_limit

  def enforce_rate_limit
    unless RateLimiter.new(REDIS).check_rate_limit(request)
      render json: { error: 'Rate limited' }, status: :too_many_requests
    end
  end
end`,
    vulnerableLine: 7,
    options: [
      { text: "Rate limit bypass via X-Forwarded-For header spoofing — attacker controls the identifier", correct: true },
      { text: "TOCTOU race condition between get and incr allows burst overflow", correct: false },
      { text: "Redis key expiry race condition loses the TTL", correct: false },
      { text: "No vulnerability — X-Forwarded-For is the standard way to identify clients behind proxies", correct: false }
    ],
    explanation: "The rate limiter uses X-Forwarded-For as the client identifier, which is a client-controlled header. An attacker can send a different X-Forwarded-For value with each request (10.0.0.1, 10.0.0.2, ...), getting a fresh rate limit bucket each time. Without a trusted proxy stripping/overwriting this header, rate limiting is completely bypassed.",
    inputTrace: "Attacker sets X-Forwarded-For header -> used as rate limit key -> each unique value gets its own 100-request bucket -> unlimited requests",
    trap: "X-Forwarded-For is widely used for client identification and many rate limiting tutorials recommend it. The TOCTOU race (get then incr) is a real but secondary issue. The fundamental flaw is trusting a client-controlled header as an identity source.",
    fix: `def check_rate_limit(request)
  # Use the direct connection IP, not the client-controlled header
  # Trust X-Forwarded-For only if the immediate connection is from a known proxy
  if TRUSTED_PROXY_IPS.include?(request.ip)
    identifier = request.headers['X-Forwarded-For']&.split(',')&.first&.strip || request.ip
  else
    identifier = request.ip
  end

  key = "rate_limit:#{identifier}"

  # Atomic increment with Lua script to avoid TOCTOU
  count = @redis.eval(
    "local c = redis.call('incr', KEYS[1]); if c == 1 then redis.call('expire', KEYS[1], 60) end; return c",
    keys: [key]
  )
  count <= 100
end`,
    filename: "rate_limiter",
    impact: `<div class="impact-highlight"><strong>Exploitability:</strong> Trivial — rotate X-Forwarded-For header values to get unlimited requests. <strong>Business impact:</strong> Brute force attacks, credential stuffing, API abuse, and resource exhaustion as if no rate limiting existed.</div>`,
    prevention: `<div class="prevention-item"><strong>Test:</strong> Send 200 requests with rotating X-Forwarded-For values and verify the server enforces the rate limit based on the actual source IP, not the header.</div><div class="prevention-item"><strong>Prevention at scale:</strong> Trust X-Forwarded-For only from known proxy IPs. Use the rightmost untrusted IP, not the leftmost. Combine IP-based limits with authenticated user limits. Use atomic Redis operations (INCR + EXPIRE in Lua).</div>`,
  },

  {
    id: "d13_11",
    day: 13,
    order: 11,
    title: "Internal API Key Configuration",
    language: "javascript",
    difficulty: 1,
    category: "api-key-exposure",
    code: `const express = require('express');
const router = express.Router();

const API_CONFIG = {
  stripe: { key: 'stripe_secret_4eC39HqLyjWDarjtT1zdp7dc', endpoint: 'https://api.stripe.com' },
  sendgrid: { key: 'SG.xxxxx.yyyyyy', endpoint: 'https://api.sendgrid.com' },
  maps: { key: 'AIzaSyB-example-key-here', endpoint: 'https://maps.googleapis.com' },
};

router.get('/api/config', auth, (req, res) => {
  // Return config for the frontend
  const clientConfig = {
    maps_key: API_CONFIG.maps.key,
    stripe_public: API_CONFIG.stripe.key,
    support_email: 'support@example.com',
  };
  res.json(clientConfig);
});

router.post('/api/payments/charge', auth, async (req, res) => {
  const response = await fetch(API_CONFIG.stripe.endpoint + '/v1/charges', {
    method: 'POST',
    headers: { 'Authorization': \`Bearer \${API_CONFIG.stripe.key}\` },
    body: new URLSearchParams(req.body),
  });
  res.json(await response.json());
});

module.exports = router;`,
    vulnerableLine: 15,
    options: [
      { text: "Stripe secret key (sk_live_) sent to frontend — secret keys must never leave the server", correct: true },
      { text: "API keys hardcoded in source code instead of environment variables", correct: false },
      { text: "Missing CSRF protection on the payment endpoint", correct: false },
      { text: "Request body forwarded directly to Stripe without validation", correct: false }
    ],
    explanation: "The /api/config endpoint returns API_CONFIG.stripe.key to the frontend, which is an sk_live_ secret key. Stripe secret keys allow full API access: creating charges, refunds, reading customer data, modifying account settings. The developer likely confused it with the publishable key (pk_live_).",
    inputTrace: "API_CONFIG.stripe.key (sk_live_ secret) -> clientConfig.stripe_public -> res.json() -> sent to any authenticated user's browser",
    trap: "The field is named 'stripe_public', which makes it look intentional — as if it's a publishable key. But the value comes from the same config object used for server-side charges (sk_live_), not a separate public key. Hardcoded keys are also bad practice, but that's secondary.",
    fix: `const API_CONFIG = {
  stripe_secret: process.env.STRIPE_SECRET_KEY,
  stripe_public: process.env.STRIPE_PUBLISHABLE_KEY,
  sendgrid: process.env.SENDGRID_API_KEY,
  maps: process.env.GOOGLE_MAPS_KEY,
};

router.get('/api/config', auth, (req, res) => {
  // Only return truly public keys
  res.json({
    maps_key: API_CONFIG.maps,
    stripe_public: API_CONFIG.stripe_public,  // pk_live_*, not sk_live_*
    support_email: 'support@example.com',
  });
});`,
    filename: "api_config",
    impact: `<div class="impact-highlight"><strong>Exploitability:</strong> Any authenticated user can call /api/config and obtain the Stripe secret key. <strong>Business impact:</strong> Full Stripe account control: create fraudulent charges, issue refunds, access all customer payment data, modify webhooks.</div>`,
    prevention: `<div class="prevention-item"><strong>Test:</strong> Call /api/config and verify no response field starts with sk_, SG., or other secret key prefixes. Only pk_ (publishable) keys should appear.</div><div class="prevention-item"><strong>Prevention at scale:</strong> Separate public and secret keys in configuration. Use environment variables. Add CI checks that grep for secret key patterns (sk_live_, SG.) in frontend-serving routes. Never store secret and public keys in the same config object.</div>`,
  },

  {
    id: "d13_12",
    day: 13,
    order: 12,
    title: "Batch User Deletion API",
    language: "python",
    difficulty: 2,
    category: "batch-abuse",
    code: `from fastapi import FastAPI, Depends
from pydantic import BaseModel
from typing import List

app = FastAPI()

class BatchDeleteRequest(BaseModel):
    user_ids: List[int]

@app.post("/api/admin/users/batch-delete")
async def batch_delete_users(request: BatchDeleteRequest,
                              db = Depends(get_db),
                              admin = Depends(require_admin)):
    deleted = []
    errors = []

    for user_id in request.user_ids:
        user = await db.get(User, user_id)
        if user:
            if user.role == 'admin' and user.id != admin.id:
                errors.append({"id": user_id, "error": "Cannot delete other admins"})
                continue
            await db.delete(user)
            deleted.append(user_id)
        else:
            errors.append({"id": user_id, "error": "User not found"})

    await db.commit()
    return {"deleted": deleted, "errors": errors, "total": len(deleted)}`,
    vulnerableLine: 8,
    options: [
      { text: "No limit on batch size — an attacker can send millions of IDs to enumerate users and cause DoS", correct: true },
      { text: "Admin can delete themselves causing an orphaned session", correct: false },
      { text: "Missing CSRF protection on the delete endpoint", correct: false },
      { text: "Error messages reveal which user IDs exist vs don't exist", correct: false }
    ],
    explanation: "The user_ids list has no maximum size. An attacker with admin access can send user_ids: [1, 2, 3, ..., 10000000] to enumerate all valid user IDs (via the 'User not found' vs 'deleted' response), cause a denial of service (millions of DB lookups in one request), and potentially delete the entire user base in a single API call.",
    inputTrace: "request.user_ids (unbounded list) -> for loop iterates all IDs -> individual DB lookups per ID -> response reveals existence of each ID",
    trap: "The endpoint has proper admin authorization and even prevents admins from deleting each other. The error handling looks thorough. But there's no batch size limit, so the unbounded list enables abuse. User enumeration through the error response is a secondary issue.",
    fix: `MAX_BATCH_SIZE = 100

class BatchDeleteRequest(BaseModel):
    user_ids: List[int]

    @validator('user_ids')
    def validate_batch_size(cls, v):
        if len(v) > MAX_BATCH_SIZE:
            raise ValueError(f'Batch size cannot exceed {MAX_BATCH_SIZE}')
        if len(v) != len(set(v)):
            raise ValueError('Duplicate IDs not allowed')
        return v

@app.post("/api/admin/users/batch-delete")
async def batch_delete_users(request: BatchDeleteRequest,
                              db = Depends(get_db),
                              admin = Depends(require_admin)):
    # Use bulk query instead of N individual lookups
    users = await db.execute(
        select(User).where(User.id.in_(request.user_ids))
    )
    # ... process with audit logging`,
    filename: "batch_delete_api",
    impact: `<div class="impact-highlight"><strong>Exploitability:</strong> Send a list of millions of IDs in one request — no tooling beyond curl needed. <strong>Business impact:</strong> Mass data deletion, user enumeration, database exhaustion. A single API call could delete every non-admin user or hang the database for minutes.</div>`,
    prevention: `<div class="prevention-item"><strong>Test:</strong> Send a batch request with 10,000 IDs and verify the server rejects it with a 400 error before processing any deletions.</div><div class="prevention-item"><strong>Prevention at scale:</strong> Enforce maximum batch sizes on all batch endpoints. Use bulk SQL operations instead of per-item loops. Rate limit batch endpoints separately from single-item endpoints. Add audit logging for bulk operations.</div>`,
  },

  {
    id: "d13_13",
    day: 13,
    order: 13,
    title: "REST API Versioning Middleware",
    language: "ruby",
    difficulty: 2,
    category: "auth-bypass",
    code: `class ApiVersionMiddleware
  def initialize(app)
    @app = app
  end

  def call(env)
    request = Rack::Request.new(env)
    path = request.path_info

    # Route versioned API requests
    if path.start_with?('/api/v2/')
      env['api.version'] = 'v2'
      @app.call(env)
    elsif path.start_with?('/api/v1/')
      env['api.version'] = 'v1'
      @app.call(env)
    elsif path.start_with?('/api/')
      # Legacy unversioned API — redirect to v1
      env['PATH_INFO'] = path.sub('/api/', '/api/v1/')
      env['api.version'] = 'v1'
      @app.call(env)
    else
      @app.call(env)
    end
  end
end

# config/routes.rb
# namespace :api do
#   namespace :v1 do
#     resources :users, only: [:index, :show, :update]
#   end
#   namespace :v2 do
#     resources :users  # Full CRUD with new auth middleware
#   end
# end`,
    vulnerableLine: 19,
    options: [
      { text: "Path rewriting bypasses v2 auth middleware — /api/users routes to v1 without v2 auth checks", correct: true },
      { text: "Missing API version validation allows arbitrary version numbers", correct: false },
      { text: "Legacy API redirect creates an open redirect vulnerability", correct: false },
      { text: "No vulnerability — this is standard API versioning", correct: false }
    ],
    explanation: "The middleware rewrites unversioned /api/ paths to /api/v1/ internally. If v2 added authentication middleware that v1 lacks, attackers can access /api/users (rewritten to v1) to bypass v2's auth. The routes comment shows v2 has 'new auth middleware' and full CRUD, but v1 is still accessible through the unversioned path.",
    inputTrace: "GET /api/users -> middleware rewrites to /api/v1/users -> v1 controller (no v2 auth middleware) -> bypasses the new authentication layer",
    trap: "API versioning middleware looks like infrastructure code, not security code. The comment says v2 has 'new auth middleware', implying v1 doesn't have it. The path rewrite makes v1 accessible under a path that doesn't look versioned, so it may not appear in security reviews of the v2 API.",
    fix: `def call(env)
  request = Rack::Request.new(env)
  path = request.path_info

  if path.start_with?('/api/v2/')
    env['api.version'] = 'v2'
    @app.call(env)
  elsif path.start_with?('/api/v1/')
    # Return deprecation notice — v1 is decommissioned
    [410, {'Content-Type' => 'application/json'},
     ['{"error":"API v1 is deprecated. Use /api/v2/"}']]
  elsif path.start_with?('/api/')
    # Redirect unversioned to current version (v2 with auth)
    env['PATH_INFO'] = path.sub('/api/', '/api/v2/')
    env['api.version'] = 'v2'
    @app.call(env)
  else
    @app.call(env)
  end
end`,
    filename: "api_version_middleware",
    impact: `<div class="impact-highlight"><strong>Exploitability:</strong> Access /api/<resource> instead of /api/v2/<resource> to bypass v2 authentication. <strong>Business impact:</strong> Complete authentication bypass for all protected API endpoints. Attackers get the same access as the old unauthenticated v1 API.</div>`,
    prevention: `<div class="prevention-item"><strong>Test:</strong> Call /api/users without authentication and verify it doesn't return data. Test that all three path patterns (/api/v1/, /api/v2/, /api/) enforce the same auth.</div><div class="prevention-item"><strong>Prevention at scale:</strong> Decommission old API versions entirely. Never silently rewrite to older versions. Apply authentication at the highest middleware level, not per-version. Audit all path prefixes that reach each controller.</div>`,
  },

  {
    id: "d13_14",
    day: 13,
    order: 14,
    title: "Webhook Delivery Retry API",
    language: "javascript",
    difficulty: 2,
    category: "ssrf",
    code: `const express = require('express');
const axios = require('axios');
const router = express.Router();

router.post('/api/webhooks/test', auth, async (req, res) => {
  const { url, payload, headers } = req.body;

  // Validate URL format
  try {
    new URL(url);
  } catch {
    return res.status(400).json({ error: 'Invalid URL' });
  }

  try {
    const response = await axios.post(url, payload, {
      headers: { ...headers, 'User-Agent': 'WebhookTest/1.0' },
      timeout: 10000,
      maxRedirects: 5,
    });

    res.json({
      status: response.status,
      headers: response.headers,
      body: response.data,
    });
  } catch (err) {
    res.json({
      status: err.response?.status || 0,
      error: err.message,
    });
  }
});

module.exports = router;`,
    vulnerableLine: 15,
    options: [
      { text: "SSRF — user-controlled URL with response body returned enables internal network scanning and data exfiltration", correct: true },
      { text: "Custom headers injection allows request smuggling", correct: false },
      { text: "Following redirects may lead to open redirect exploitation", correct: false },
      { text: "No vulnerability — URL validation and timeout are properly configured", correct: false }
    ],
    explanation: "The endpoint accepts any URL, makes a server-side request, and returns the full response (status, headers, body). An attacker can target internal services: url='http://169.254.169.254/latest/meta-data/iam/security-credentials/' to steal AWS credentials, or url='http://internal-api:8080/admin' to access internal APIs. The URL() constructor only validates format, not destination.",
    inputTrace: "req.body.url (attacker-controlled) -> axios.post() from server -> response.data returned to attacker -> internal network data exfiltrated",
    trap: "The URL validation looks like a security check, but URL() only validates syntax (is it a valid URL?), not safety (is it an internal address?). The timeout prevents hanging, but 10 seconds is plenty to exfiltrate data. maxRedirects: 5 enables redirect-based SSRF bypasses.",
    fix: `const { isPrivateIP } = require('./network-utils');
const dns = require('dns').promises;

router.post('/api/webhooks/test', auth, async (req, res) => {
  const { url, payload } = req.body;

  try {
    const parsed = new URL(url);

    // Block private/internal networks
    if (['localhost', '127.0.0.1', '0.0.0.0'].includes(parsed.hostname)) {
      return res.status(400).json({ error: 'Internal addresses not allowed' });
    }

    // Resolve DNS and check for private IPs (prevents DNS rebinding)
    const addresses = await dns.resolve(parsed.hostname);
    if (addresses.some(isPrivateIP)) {
      return res.status(400).json({ error: 'Internal addresses not allowed' });
    }

    // Only allow HTTPS
    if (parsed.protocol !== 'https:') {
      return res.status(400).json({ error: 'HTTPS required' });
    }

    const response = await axios.post(url, payload, {
      timeout: 5000,
      maxRedirects: 0,  // No redirects to prevent SSRF bypass
      headers: { 'User-Agent': 'WebhookTest/1.0' },
    });

    res.json({ status: response.status });
    // Don't return response body — prevents data exfiltration
  } catch (err) {
    res.json({ status: 0, error: 'Delivery failed' });
  }
});`,
    filename: "webhook_test",
    impact: `<div class="impact-highlight"><strong>Exploitability:</strong> Send url=http://169.254.169.254/... to steal cloud credentials, or probe internal services. Full response returned. <strong>Business impact:</strong> AWS/GCP credential theft, internal service enumeration, access to databases and admin panels on the internal network.</div>`,
    prevention: `<div class="prevention-item"><strong>Test:</strong> Send requests targeting 169.254.169.254, localhost, 10.0.0.0/8, and verify they are all blocked before any network request is made.</div><div class="prevention-item"><strong>Prevention at scale:</strong> Resolve DNS and validate against private IP ranges before making requests. Block redirects or re-validate after each redirect. Don't return response bodies from webhook test endpoints. Use an egress proxy that blocks internal destinations.</div>`,
  },
];
