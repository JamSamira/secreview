const EXERCISE_04 = {
  id: 4,
  framework: 'rails',
  title: 'User Settings Endpoint',
  difficulty: 2,
  briefing: '<p>You are reviewing a Rails application\'s user settings endpoint. A SAST scanner flagged the <code>update</code> action for potential mass assignment, noting that the settings model contains sensitive columns. Investigate whether a user could modify fields they should not be able to, such as elevating their own privileges.</p>',
  hasVuln: false,
  files: {
    'config/routes.rb': {
      language: 'ruby',
      content: `Rails.application.routes.draw do
  devise_for :users

  # Singular resource: always operates on the signed-in user's settings
  resource :settings, only: [:show, :update]

  resources :notifications, only: [:index] do
    collection do
      post :mark_all_read
    end
  end

  root 'dashboard#index'
end
`
    },
    'app/controllers/settings_controller.rb': {
      language: 'ruby',
      content: `class SettingsController < ApplicationController
  include Pundit::Authorization

  before_action :authenticate_user!
  before_action :set_settings

  # GET /settings
  def show
    authorize @settings
    render json: SettingsSerializer.new(@settings)
  end

  # PATCH /settings
  def update
    authorize @settings

    if @settings.update(settings_params)
      render json: SettingsSerializer.new(@settings)
    else
      render json: { errors: @settings.errors.full_messages }, status: :unprocessable_entity
    end
  end

  private

  def set_settings
    @settings = current_user.settings || current_user.build_settings
  end

  def settings_params
    params.require(:settings).permit(
      :theme,
      :notifications_email,
      :notifications_push,
      :timezone,
      :language
    )
  end
end
`
    },
    'app/models/user.rb': {
      language: 'ruby',
      content: `class User < ApplicationRecord
  devise :database_authenticatable, :registerable,
         :recoverable, :rememberable, :validatable

  has_one :settings, dependent: :destroy
  has_many :notifications, dependent: :destroy

  validates :name, presence: true, length: { maximum: 100 }

  after_create :create_default_settings

  def display_name
    name.presence || email.split('@').first
  end

  private

  def create_default_settings
    create_settings!(theme: 'light', timezone: 'UTC', language: 'en')
  end
end
`
    },
    'app/models/settings.rb': {
      language: 'ruby',
      content: `# == Schema Information
#
# Table name: settings
#
#  id                  :bigint           not null, primary key
#  user_id             :bigint           not null
#  theme               :string           default("light")
#  notifications_email :boolean          default(TRUE)
#  notifications_push  :boolean          default(TRUE)
#  timezone            :string           default("UTC")
#  language            :string           default("en")
#  role                :string           default("member")
#  admin               :boolean          default(FALSE)
#
class Settings < ApplicationRecord
  THEMES = %w[light dark system].freeze

  belongs_to :user

  validates :theme, presence: true, inclusion: { in: THEMES }
  validates :timezone, inclusion: { in: ActiveSupport::TimeZone.all.map(&:name) + ['UTC'] }
end
`
    },
    'app/policies/settings_policy.rb': {
      language: 'ruby',
      content: `class SettingsPolicy < ApplicationPolicy
  def show?
    owner?
  end

  def update?
    owner?
  end

  private

  def owner?
    user.present? && record.user_id == user.id
  end
end
`
    },
    'app/serializers/settings_serializer.rb': {
      language: 'ruby',
      content: `class SettingsSerializer
  include JSONAPI::Serializer

  attributes :theme,
             :notifications_email,
             :notifications_push,
             :timezone,
             :language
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

gem 'devise', '~> 4.9'
gem 'pundit', '~> 2.3'
gem 'jsonapi-serializer'

group :development, :test do
  gem 'rspec-rails'
  gem 'brakeman', require: false
end
`
    },
  },
  fileTree: [
    { name: 'app', type: 'dir', children: [
      { name: 'controllers', type: 'dir', children: [
        { name: 'settings_controller.rb', type: 'file', language: 'ruby' }
      ]},
      { name: 'models', type: 'dir', children: [
        { name: 'settings.rb', type: 'file', language: 'ruby' },
        { name: 'user.rb', type: 'file', language: 'ruby' }
      ]},
      { name: 'policies', type: 'dir', children: [
        { name: 'settings_policy.rb', type: 'file', language: 'ruby' }
      ]},
      { name: 'serializers', type: 'dir', children: [
        { name: 'settings_serializer.rb', type: 'file', language: 'ruby' }
      ]}
    ]},
    { name: 'config', type: 'dir', children: [
      { name: 'routes.rb', type: 'file', language: 'ruby' }
    ]},
    { name: 'Gemfile', type: 'file', language: 'ruby' }
  ],
  requiredFiles: [
    'app/controllers/settings_controller.rb',
    'app/policies/settings_policy.rb',
    'app/serializers/settings_serializer.rb'
  ],
  optimalOrder: [
    'config/routes.rb',
    'app/controllers/settings_controller.rb',
    'app/models/settings.rb',
    'app/policies/settings_policy.rb'
  ],
  expertVerdict: 'Not Vulnerable',
  expertAnalysis: {
    summary: 'This is a false positive. Strong params correctly restrict the update to safe fields only. The Pundit policy is properly applied, and the controller scopes to current_user. The model has role and admin columns, but they are not in the permitted params list.',
    vulnDetails: '<p>The SAST scanner likely flagged the <code>update</code> call because the Settings model has sensitive columns (<code>role</code>, <code>admin</code>). However, <code>settings_params</code> only permits <code>:theme, :notifications_email, :notifications_push, :timezone, :language</code>, so the sensitive columns are excluded. The settings record is loaded through <code>current_user</code> (no ID is taken from the request), <code>authorize @settings</code> is called in both actions, and the serializer returns only the safe fields.</p>',
    exploitability: '<p>N/A, no vulnerability exists. An attacker sending <code>{settings: {admin: true}}</code> would have the <code>admin</code> field silently dropped by strong params. There is no ID parameter to tamper with because the route is a singular resource.</p>',
    optimalPath: '<p>Routes show it is a singular resource (scoped to the current user). The controller shows strong params: check what is permitted against the columns that exist in the model. The model confirms the sensitive columns are not permitted, and the policy confirms authorization is applied. This is a correct implementation.</p>',
  },
};