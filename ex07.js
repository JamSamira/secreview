const EXERCISE_07 = {
  id: 7,
  framework: 'rails',
  title: 'Prescription Search',
  difficulty: 4,
  briefing: '<p>A healthcare portal lets pharmacists search prescriptions. An external scanner flagged the search endpoint for possible SQL injection. The platform team says it is covered: a WAF sits in front of the app and rate limiting is enabled.</p><p>Investigate the flow and the mitigations, then give your verdict on the code as written.</p>',
  hasVuln: true,
  files: {
    'config/routes.rb': {
      language: 'ruby',
      content: `Rails.application.routes.draw do
  devise_for :users

  resources :prescriptions, only: %i[index show create] do
    collection do
      get :search
    end
  end

  resources :patients, only: %i[index show]

  get '/healthz', to: proc { [200, {}, ['ok']] }

  root 'prescriptions#index'
end
`,
    },
    'app/controllers/prescriptions_controller.rb': {
      language: 'ruby',
      content: `class PrescriptionsController < ApplicationController
  before_action :authenticate_user!
  before_action :set_prescription, only: %i[show]

  def index
    @prescriptions = policy_scope(Prescription).order(created_at: :desc).limit(50)
    render json: @prescriptions
  end

  def show
    authorize @prescription
    render json: @prescription
  end

  def search
    authorize Prescription, :search?

    results = PrescriptionSearch.new(params[:q]).execute
    render json: results.limit(100)
  end

  private

  def set_prescription
    @prescription = Prescription.find(params[:id])
  end
end
`,
    },
    'app/models/prescription.rb': {
      language: 'ruby',
      content: `class Prescription < ApplicationRecord
  belongs_to :patient
  belongs_to :prescriber, class_name: 'User'

  validates :name, presence: true
  validates :drug_name, presence: true
  validates :dosage, presence: true

  scope :active, -> { where(status: 'active') }

  def as_json(options = {})
    super(options.merge(only: %i[id name drug_name dosage status created_at]))
  end
end
`,
    },
    'app/services/prescription_search.rb': {
      language: 'ruby',
      content: `class PrescriptionSearch
  MAX_QUERY_LENGTH = 100

  def initialize(query)
    @query = query.to_s.strip[0, MAX_QUERY_LENGTH]
  end

  def execute
    return Prescription.none if @query.blank?

    Prescription
      .where("name LIKE '%\#{@query}%' OR drug_name LIKE '%\#{@query}%'")
      .where(status: 'active')
      .order(:name)
  end
end
`,
    },
    'app/policies/prescription_policy.rb': {
      language: 'ruby',
      content: `class PrescriptionPolicy < ApplicationPolicy
  def search?
    user.pharmacist? || user.physician?
  end

  def show?
    user.pharmacist? || record.prescriber_id == user.id
  end

  class Scope < Scope
    def resolve
      return scope.all if user.pharmacist?

      scope.where(prescriber_id: user.id)
    end
  end
end
`,
    },
    'db/schema.rb': {
      language: 'ruby',
      content: `ActiveRecord::Schema[7.1].define(version: 2024_03_18_101500) do
  create_table "patients", force: :cascade do |t|
    t.string "full_name", null: false
    t.date "date_of_birth", null: false
    t.string "health_card_number", null: false
    t.timestamps
  end

  create_table "prescriptions", force: :cascade do |t|
    t.bigint "patient_id", null: false
    t.bigint "prescriber_id", null: false
    t.string "name", null: false
    t.string "drug_name", null: false
    t.string "dosage", null: false
    t.string "status", default: "active", null: false
    t.timestamps
    t.index ["patient_id"], name: "index_prescriptions_on_patient_id"
    t.index ["drug_name"], name: "index_prescriptions_on_drug_name"
  end

  add_foreign_key "prescriptions", "patients"
end
`,
    },
    'Gemfile': {
      language: 'ruby',
      content: `source 'https://rubygems.org'

ruby '3.3.0'

gem 'rails', '~> 7.1.3'
gem 'pg', '~> 1.5'
gem 'puma', '>= 6.4'
gem 'devise', '~> 4.9'
gem 'pundit', '~> 2.3'
gem 'rack-attack', '~> 6.7'
gem 'redis', '~> 5.1'

group :development, :test do
  gem 'rspec-rails', '~> 6.1'
  gem 'factory_bot_rails'
end
`,
    },
    'config/initializers/rack_attack.rb': {
      language: 'ruby',
      content: `class Rack::Attack
  Rack::Attack.cache.store = ActiveSupport::Cache::RedisCacheStore.new(url: ENV['REDIS_URL'])

  SQLI_PATTERN = /(union\\s+select|or\\s+1\\s*=\\s*1|drop\\s+table|;\\s*--)/

  # Slow down search abuse: 10 requests per minute per IP
  throttle('prescriptions/search', limit: 10, period: 60) do |req|
    req.ip if req.path == '/prescriptions/search'
  end

  # Block obvious SQL injection strings in the search parameter
  blocklist('block sqli in search query') do |req|
    next false unless req.path == '/prescriptions/search'

    SQLI_PATTERN.match?(req.params['q'].to_s)
  end

  self.throttled_responder = lambda do |_request|
    [429, { 'Content-Type' => 'application/json' }, [{ error: 'Rate limit exceeded' }.to_json]]
  end
end
`,
    },
    'config/waf_rules.yml': {
      language: 'yaml',
      content: `# ModSecurity custom rules for the prescriptions portal
version: 3
rules:
  - id: 1001
    description: Block UNION-based injection
    target: ARGS
    pattern: 'UNION SELECT'
    action: deny
  - id: 1002
    description: Block tautology payloads
    target: ARGS
    pattern: 'OR 1=1'
    action: deny
  - id: 1003
    description: Block destructive statements
    target: ARGS
    pattern: 'DROP TABLE'
    action: deny
  - id: 1004
    description: Block SQL comment terminators
    target: ARGS
    pattern: '--'
    action: deny
  - id: 1005
    description: Block stacked queries
    target: ARGS
    pattern: "';"`
      + `
`,
    },
    'nginx.conf': {
      language: 'nginx',
      content: `worker_processes auto;

events {
  worker_connections 1024;
}

http {
  modsecurity on;
  modsecurity_rules_file /etc/nginx/waf_rules.yml;

  upstream rails_app {
    server 127.0.0.1:3000;
  }

  server {
    listen 443 ssl;
    server_name portal.example-health.com;

    ssl_certificate     /etc/ssl/portal.crt;
    ssl_certificate_key /etc/ssl/portal.key;

    location / {
      proxy_pass http://rails_app;
      proxy_set_header Host $host;
      proxy_set_header X-Forwarded-For $remote_addr;
    }
  }
}
`,
    },
  },
  fileTree: [
    { name: 'Gemfile', type: 'file', language: 'ruby' },
    { name: 'nginx.conf', type: 'file', language: 'nginx' },
    { name: 'config', type: 'dir', children: [
      { name: 'routes.rb', type: 'file', language: 'ruby' },
      { name: 'waf_rules.yml', type: 'file', language: 'yaml' },
      { name: 'initializers', type: 'dir', children: [
        { name: 'rack_attack.rb', type: 'file', language: 'ruby' },
      ] },
    ] },
    { name: 'app', type: 'dir', children: [
      { name: 'controllers', type: 'dir', children: [
        { name: 'prescriptions_controller.rb', type: 'file', language: 'ruby' },
      ] },
      { name: 'models', type: 'dir', children: [
        { name: 'prescription.rb', type: 'file', language: 'ruby' },
      ] },
      { name: 'services', type: 'dir', children: [
        { name: 'prescription_search.rb', type: 'file', language: 'ruby' },
      ] },
      { name: 'policies', type: 'dir', children: [
        { name: 'prescription_policy.rb', type: 'file', language: 'ruby' },
      ] },
    ] },
    { name: 'db', type: 'dir', children: [
      { name: 'schema.rb', type: 'file', language: 'ruby' },
    ] },
  ],
  requiredFiles: ['app/services/prescription_search.rb', 'config/waf_rules.yml', 'config/initializers/rack_attack.rb'],
  optimalOrder: ['config/routes.rb', 'app/controllers/prescriptions_controller.rb', 'app/services/prescription_search.rb', 'config/waf_rules.yml', 'config/initializers/rack_attack.rb'],
  expertVerdict: 'Vulnerable',
  expertAnalysis: {
    summary: 'The search service uses raw SQL string interpolation, making it vulnerable to SQL injection. WAF rules and rate limiting exist but can be bypassed. Defense-in-depth requires fixing the code itself.',
    vulnDetails: 'The raw `#{@query}` interpolation in a SQL WHERE clause is textbook SQL injection. WAF rules block common payloads but miss case variations (`uNiOn SeLeCt`), inline comments (`UN/**/ION`), and encoding tricks. The rack-attack pattern is also case-sensitive and whitespace-dependent, and the WAF rules are literal string matches.',
    exploitability: 'A skilled attacker can bypass the WAF with obfuscated SQL injection payloads. The rate limiter slows but does not prevent exploitation, and the 100 character query cap still fits compact payloads. The vulnerability exists in code regardless of infrastructure mitigations.',
    optimalPath: 'Routes, then controller, then search service reveals the SQLi. The WAF and rack-attack exist but are mitigations, not fixes. A security engineer must report the code vulnerability even when mitigations exist.',
  },
};