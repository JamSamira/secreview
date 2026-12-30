const EXERCISE_01 = {
  id: 1,
  framework: 'rails',
  title: 'Patient API Access Control',
  difficulty: 1,
  briefing: '<p>You are reviewing a healthcare API service. A security scanner flagged a potential authorization issue in the patient data endpoint. Investigate the codebase to determine if patients\' medical records could be accessed by unauthorized practitioners.</p>',
  hasVuln: true,
  files: {
    'config/routes.rb': {
      language: 'ruby',
      content: `Rails.application.routes.draw do
  # Health check for the load balancer
  get '/up', to: proc { [200, {}, ['OK']] }

  namespace :api do
    # Practitioner-facing endpoints
    resources :patients, only: [:index, :show, :update]

    resources :appointments, only: [:index, :show] do
      member do
        post :cancel
      end
    end
  end

  root to: proc { [404, {}, ['Not Found']] }
end
`
    },
    'app/controllers/api/patients_controller.rb': {
      language: 'ruby',
      content: `module Api
  class PatientsController < ApplicationController
    include Pundit::Authorization

    before_action :authenticate_practitioner!
    before_action :set_patient, only: [:show, :update]

    # GET /api/patients
    def index
      @patients = current_practitioner.patients
                                      .active
                                      .order(:name)
                                      .page(params[:page])

      render json: PatientSerializer.new(@patients)
    end

    # GET /api/patients/:id
    def show
      render json: PatientSerializer.new(@patient)
    end

    # PATCH /api/patients/:id
    def update
      if @patient.update(patient_params)
        render json: PatientSerializer.new(@patient)
      else
        render json: { errors: @patient.errors.full_messages }, status: :unprocessable_entity
      end
    end

    private

    def set_patient
      @patient = Patient.find(params[:id])
    end

    def patient_params
      params.require(:patient).permit(:name, :phone, :email, :address)
    end
  end
end
`
    },
    'app/middleware/authentication.rb': {
      language: 'ruby',
      content: `require 'jwt'

# Rack middleware that verifies the practitioner JWT and exposes the
# practitioner on the request env for downstream controllers.
class Authentication
  ALGORITHM = 'HS256'.freeze

  def initialize(app)
    @app = app
  end

  def call(env)
    request = Rack::Request.new(env)
    token = bearer_token(request)

    if token
      payload = decode(token)
      env['current_practitioner'] = Practitioner.find_by(id: payload['sub']) if payload
    end

    @app.call(env)
  end

  private

  def bearer_token(request)
    header = request.get_header('HTTP_AUTHORIZATION')
    header&.sub(/\\ABearer /, '')
  end

  def decode(token)
    secret = Rails.application.credentials.jwt_secret
    JWT.decode(token, secret, true, algorithm: ALGORITHM).first
  rescue JWT::DecodeError, JWT::ExpiredSignature
    nil
  end
end
`
    },
    'app/models/patient.rb': {
      language: 'ruby',
      content: `class Patient < ApplicationRecord
  belongs_to :practitioner
  has_many :appointments, dependent: :destroy

  validates :name, presence: true
  validates :medical_record_number, presence: true, uniqueness: true
  validates :date_of_birth, presence: true

  scope :active, -> { where(archived_at: nil) }
  scope :for_practitioner, ->(practitioner) { where(practitioner_id: practitioner.id) }
  scope :upcoming_appointments, -> { joins(:appointments).merge(Appointment.upcoming) }

  before_validation :normalize_phone

  def age
    return unless date_of_birth

    ((Time.zone.today - date_of_birth) / 365.25).floor
  end

  private

  def normalize_phone
    self.phone = phone.to_s.gsub(/\\D/, '') if phone.present?
  end
end
`
    },
    'app/policies/patient_policy.rb': {
      language: 'ruby',
      content: `class PatientPolicy < ApplicationPolicy
  # Practitioners may only see patients assigned to them.
  def show?
    record.practitioner_id == user.id
  end

  def update?
    show?
  end

  def index?
    user.present?
  end

  class Scope < Scope
    def resolve
      scope.where(practitioner_id: user.id)
    end
  end
end
`
    },
    'app/serializers/patient_serializer.rb': {
      language: 'ruby',
      content: `class PatientSerializer
  include JSONAPI::Serializer

  attributes :id,
             :name,
             :date_of_birth,
             :medical_record_number,
             :practitioner_id

  attribute :age do |patient|
    patient.age
  end
end
`
    },
    'Gemfile': {
      language: 'ruby',
      content: `source 'https://rubygems.org'

ruby '3.3.0'

gem 'rails', '~> 7.1.3'
gem 'pg', '~> 1.5'
gem 'puma', '>= 6.0'

gem 'jwt', '~> 2.7'
gem 'pundit', '~> 2.3'
gem 'jbuilder'
gem 'jsonapi-serializer'
gem 'kaminari'

group :development, :test do
  gem 'rspec-rails'
  gem 'factory_bot_rails'
  gem 'brakeman', require: false
end
`
    },
  },
  fileTree: [
    { name: 'app', type: 'dir', children: [
      { name: 'controllers', type: 'dir', children: [
        { name: 'api', type: 'dir', children: [
          { name: 'patients_controller.rb', type: 'file', language: 'ruby' }
        ]}
      ]},
      { name: 'middleware', type: 'dir', children: [
        { name: 'authentication.rb', type: 'file', language: 'ruby' }
      ]},
      { name: 'models', type: 'dir', children: [
        { name: 'patient.rb', type: 'file', language: 'ruby' }
      ]},
      { name: 'policies', type: 'dir', children: [
        { name: 'patient_policy.rb', type: 'file', language: 'ruby' }
      ]},
      { name: 'serializers', type: 'dir', children: [
        { name: 'patient_serializer.rb', type: 'file', language: 'ruby' }
      ]}
    ]},
    { name: 'config', type: 'dir', children: [
      { name: 'routes.rb', type: 'file', language: 'ruby' }
    ]},
    { name: 'Gemfile', type: 'file', language: 'ruby' }
  ],
  requiredFiles: [
    'config/routes.rb',
    'app/controllers/api/patients_controller.rb',
    'app/policies/patient_policy.rb'
  ],
  optimalOrder: [
    'config/routes.rb',
    'app/controllers/api/patients_controller.rb',
    'app/policies/patient_policy.rb',
    'app/models/patient.rb'
  ],
  expertVerdict: 'Vulnerable',
  expertAnalysis: {
    summary: 'The show action fetches a patient by URL parameter without authorization. The Pundit policy exists and correctly checks ownership, but authorize @patient is never called in the controller.',
    vulnDetails: '<p>The <code>index</code> action is correctly scoped through <code>current_practitioner.patients</code>, but <code>set_patient</code> (used by <code>show</code> and <code>update</code>) calls <code>Patient.find(params[:id])</code> against the whole table. <code>PatientPolicy#show?</code> and <code>#update?</code> check <code>record.practitioner_id == user.id</code>, yet the controller includes <code>Pundit::Authorization</code> and never calls <code>authorize</code>. The protection is defined but unused. The <code>for_practitioner</code> scope on the model is also unused.</p>',
    exploitability: '<p>Any authenticated practitioner can enumerate patient IDs and read or modify any patient\'s records, including medical record numbers and dates of birth. The serializer exposes <code>practitioner_id</code>, which aids enumeration. Exploitation needs only a valid practitioner token and sequential requests to <code>/api/patients/:id</code>.</p>',
    optimalPath: '<p>Start with routes to find the endpoint, then the controller to see <code>Patient.find(params[:id])</code>. Noticing there is no <code>authorize</code> call leads you to the policy file, confirming the check exists but is never applied. The model is a final check that no default scope narrows the lookup.</p>',
  },
};