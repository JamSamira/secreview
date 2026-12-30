const SCENARIO_01 = {
  id: 1,
  title: 'CVE-2024-28182: Unsafe YAML Deserialization',
  difficulty: 2,
  cve: {
    id: 'CVE-2024-28182',
    severity: 'CRITICAL',
    cvss: 9.8,
    description: '<p>The <code>yaml_loader</code> gem before 4.0.0 replaces <code>YAML.load</code> with an unrestricted loader that instantiates arbitrary Ruby objects. An attacker who controls the YAML document passed to <code>YAML.load</code> can build gadget chains that lead to remote code execution in the application process.</p>',
    affectedPackage: 'yaml_loader',
    affectedVersions: '< 4.0.0',
    exploitationDetails: 'Public PoC available. Actively exploited in the wild.',
  },
  framework: 'rails',
  files: {
    'Gemfile': {
      language: 'ruby',
      content: `source 'https://rubygems.org'

ruby '3.2.2'

gem 'rails', '~> 7.0.8'
gem 'pg', '~> 1.5'
gem 'puma', '~> 6.4'
gem 'bootsnap', require: false
gem 'yaml_loader', '~> 3.2'
gem 'jbuilder'
gem 'devise', '~> 4.9'

group :development, :test do
  gem 'rspec-rails'
end
`
    },
    'Gemfile.lock': {
      language: 'yaml',
      content: `GEM
  remote: https://rubygems.org/
  specs:
    actionpack (7.0.8)
      rack (~> 2.0, >= 2.2.4)
    activerecord (7.0.8)
      activemodel (= 7.0.8)
    bootsnap (1.17.0)
    devise (4.9.3)
      bcrypt (~> 3.0)
      railties (>= 4.1.0)
    jbuilder (2.11.5)
    pg (1.5.4)
    psych (5.1.0)
      stringio
    puma (6.4.0)
      nio4r (~> 2.0)
    rails (7.0.8)
      actionpack (= 7.0.8)
      activerecord (= 7.0.8)
    yaml_loader (3.2.1)
      psych (>= 4.0)

PLATFORMS
  x86_64-linux

DEPENDENCIES
  bootsnap
  devise (~> 4.9)
  jbuilder
  pg (~> 1.5)
  puma (~> 6.4)
  rails (~> 7.0.8)
  yaml_loader (~> 3.2)
`
    },
    'config/routes.rb': {
      language: 'ruby',
      content: `Rails.application.routes.draw do
  devise_for :users

  namespace :api do
    resources :imports, only: [:create, :show]
    resources :reports, only: [:index]
  end

  get '/up', to: proc { [200, {}, ['OK']] }
end
`
    },
    'app/controllers/imports_controller.rb': {
      language: 'ruby',
      content: `class ImportsController < ApplicationController
  before_action :authenticate_user!

  # POST /api/imports
  def create
    service = ImportService.new(params[:data], current_user)
    result = service.process

    if result.success?
      render json: { id: result.record.id, status: 'imported' }, status: :created
    else
      render json: { error: result.error }, status: :unprocessable_entity
    end
  rescue ImportService::InvalidFormat => e
    render json: { error: e.message }, status: :bad_request
  end

  # GET /api/imports/:id
  def show
    record = current_user.import_records.find(params[:id])
    render json: record.as_json(only: [:id, :status, :created_at])
  end
end
`
    },
    'app/services/import_service.rb': {
      language: 'ruby',
      content: `require 'yaml_loader'

class ImportService
  class InvalidFormat < StandardError; end
  Result = Struct.new(:success?, :record, :error)

  def initialize(data, user)
    @data = data
    @user = user
  end

  def process
    raise InvalidFormat, 'No data supplied' if @data.blank?

    # yaml_loader swaps in its own loader for YAML.load
    payload = YAML.load(@data)
    raise InvalidFormat, 'Expected a mapping' unless payload.is_a?(Hash)

    record = ImportRecord.create!(
      user: @user,
      source: payload['source'],
      entries: payload['entries'],
      status: 'pending'
    )
    Result.new(true, record, nil)
  rescue Psych::SyntaxError => e
    Result.new(false, nil, e.message)
  end
end
`
    },
    'app/models/import_record.rb': {
      language: 'ruby',
      content: `class ImportRecord < ApplicationRecord
  belongs_to :user

  STATUSES = %w[pending processed failed].freeze

  validates :source, presence: true
  validates :status, inclusion: { in: STATUSES }

  scope :recent, -> { order(created_at: :desc).limit(50) }

  def mark_processed!
    update!(status: 'processed')
  end
end
`
    },
    'config/initializers/yaml_config.rb': {
      language: 'ruby',
      content: `# Formatting defaults for YAML emitted by the exporter.
# These only affect YAML.dump output, not how documents are loaded.
YAML::ENGINE.yamler = 'psych' if defined?(YAML::ENGINE)

Psych::Visitors::YAMLTree.class_eval do
  # Keep exported documents readable
  def self.default_line_width
    120
  end
end
`
    },
  },
  fileTree: [
    { name: 'Gemfile', type: 'file', language: 'ruby' },
    { name: 'Gemfile.lock', type: 'file', language: 'yaml' },
    { name: 'app', type: 'dir', children: [
      { name: 'controllers', type: 'dir', children: [
        { name: 'imports_controller.rb', type: 'file', language: 'ruby' }
      ]},
      { name: 'models', type: 'dir', children: [
        { name: 'import_record.rb', type: 'file', language: 'ruby' }
      ]},
      { name: 'services', type: 'dir', children: [
        { name: 'import_service.rb', type: 'file', language: 'ruby' }
      ]}
    ]},
    { name: 'config', type: 'dir', children: [
      { name: 'initializers', type: 'dir', children: [
        { name: 'yaml_config.rb', type: 'file', language: 'ruby' }
      ]},
      { name: 'routes.rb', type: 'file', language: 'ruby' }
    ]}
  ],
  expertConditions: [
    { title: 'Vulnerable version installed', detail: 'Gemfile.lock shows yaml_loader 3.2.1, which is below the fixed version 4.0.0' },
    { title: 'Untrusted input reaches YAML.load', detail: 'import_service.rb calls YAML.load(@data) where @data comes directly from params[:data]' },
    { title: 'Endpoint reachable by attacker', detail: 'POST /api/imports requires authentication but any authenticated user can call it' },
  ],
  expertVerdict: 'Exploitable',
  expertConfidence: 'HIGH',
  expertAnalysis: {
    summary: '<p>The application is exploitable. A vulnerable <code>yaml_loader</code> release is installed, and request data flows unmodified into <code>YAML.load</code>, which the gem has replaced with an unrestricted object loader.</p>',
    vulnDetails: '<p>yaml_loader 3.2.1 patches <code>YAML.load</code> so it deserializes arbitrary Ruby classes. Before 4.0.0 there is no safe-mode switch, so any document handed to <code>YAML.load</code> can instantiate gadget objects and execute code.</p>',
    exploitability: '<p>The attacker needs only a normal user account. They POST a crafted YAML document as <code>data</code> to <code>/api/imports</code>; <code>ImportsController#create</code> hands it to <code>ImportService#process</code>, which loads it before any validation. Code runs inside the Puma worker.</p>',
    optimalPath: '<p>Start at <code>Gemfile.lock</code> to confirm the version (3.2.1 &lt; 4.0.0). Check <code>routes.rb</code> and the controller to see how the service is reached and who can reach it, then read <code>import_service.rb</code> to confirm the sink. <code>yaml_config.rb</code> is a red herring: it only affects dump formatting and does not enable safe loading.</p>',
    conditionTable: [
      { condition: 'Vulnerable version installed', met: true, evidence: 'yaml_loader 3.2.1 in Gemfile.lock' },
      { condition: 'Untrusted input reaches YAML.load', met: true, evidence: 'import_service.rb: YAML.load(@data), @data from params[:data]' },
      { condition: 'Endpoint reachable by attacker', met: true, evidence: 'POST /api/imports, any authenticated user' },
    ],
  },
  requiredFiles: ['Gemfile.lock', 'app/services/import_service.rb', 'app/controllers/imports_controller.rb'],
  optimalOrder: ['Gemfile.lock', 'config/routes.rb', 'app/controllers/imports_controller.rb', 'app/services/import_service.rb'],
};
