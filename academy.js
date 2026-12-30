/* ===== Academy lessons: repo structure for Rails, Django, Express ===== */

const ACADEMY_LESSONS = [
  /* ------------------------------------------------------------------ RAILS */
  {
    framework: 'rails',
    language: 'ruby',
    title: 'Rails Service Structure',
    dirTree: [
      {
        name: 'app', type: 'dir',
        annotation: 'Main application code: controllers, models, services, policies, serializers and views.',
        securityNote: 'Most reviewable logic lives here. Start from controllers and follow calls inward.',
        children: [
          {
            name: 'controllers', type: 'dir',
            annotation: 'Handle HTTP requests, parse params, call services and render responses.',
            securityNote: 'Check for IDOR (Patient.find(params[:id]) without scoping), mass assignment (permit lists), missing authorize calls and skipped before_actions.',
            children: [
              { name: 'application_controller.rb', type: 'file', language: 'ruby', annotation: 'Base controller. Authentication filters and global rescue handlers usually live here.', securityNote: 'A skip_before_action :authenticate_user! in a child controller disables auth for that endpoint.' },
              { name: 'patients_controller.rb', type: 'file', language: 'ruby', annotation: 'Patient CRUD endpoints.', securityNote: 'Look at how the :id param is used and whether strong parameters are restrictive.' },
            ],
          },
          {
            name: 'models', type: 'dir',
            annotation: 'ActiveRecord models: validations, associations, scopes and callbacks.',
            securityNote: 'Look for string interpolation in where() clauses, attr_accessible-style leftovers and unscoped default queries.',
            children: [
              { name: 'patient.rb', type: 'file', language: 'ruby', annotation: 'Patient model and its scopes.', securityNote: 'Custom scopes using raw SQL fragments are SQL injection candidates.' },
            ],
          },
          {
            name: 'services', type: 'dir',
            annotation: 'Business logic objects that controllers delegate to.',
            securityNote: 'Often contain hand-built queries and calls to external systems that bypass model-level protections.',
            children: [
              { name: 'patient_lookup_service.rb', type: 'file', language: 'ruby', annotation: 'Search and lookup logic for patients.', securityNote: 'Search code is a common home for interpolated SQL.' },
            ],
          },
          {
            name: 'policies', type: 'dir',
            annotation: 'Pundit-style authorization policies: who may do what to which record.',
            securityNote: 'Verify every controller action calls authorize and that policy scopes restrict records to the caller.',
            children: [
              { name: 'patient_policy.rb', type: 'file', language: 'ruby', annotation: 'Rules for viewing and changing patients.', securityNote: 'Check the Scope class: a scope returning all records defeats the policy.' },
            ],
          },
          {
            name: 'serializers', type: 'dir',
            annotation: 'Decide which fields are exposed in API responses.',
            securityNote: 'Sensitive data exposure happens here: look for attributes :all or fields such as ssn, password_digest, tokens.',
            children: [
              { name: 'patient_serializer.rb', type: 'file', language: 'ruby', annotation: 'Fields returned for a patient.', securityNote: 'Compare the attribute list to what the caller is allowed to see.' },
            ],
          },
          {
            name: 'views', type: 'dir',
            annotation: 'Templates for rendered output (HTML, JSON builders).',
            securityNote: 'Look for raw, html_safe and unescaped output (XSS) and for builders that dump whole models.',
            children: [
              {
                name: 'patients', type: 'dir',
                annotation: 'Templates for the patients resource.',
                children: [
                  { name: 'show.json.jbuilder', type: 'file', language: 'ruby', annotation: 'JSON template for a single patient.', securityNote: 'json.extract! on a whole record may leak columns.' },
                ],
              },
            ],
          },
        ],
      },
      {
        name: 'config', type: 'dir',
        annotation: 'Application configuration: routes, environments, initializers.',
        securityNote: 'Routes define the attack surface; initializers configure auth, CORS and session handling.',
        children: [
          { name: 'routes.rb', type: 'file', language: 'ruby', annotation: 'Maps URLs to controller actions.', securityNote: 'Find every route to the resource, including nested, member and legacy routes. Check which are inside authenticated scopes.' },
          {
            name: 'initializers', type: 'dir',
            annotation: 'Code run at boot to configure gems and framework settings.',
            securityNote: 'Authentication, CORS, session and cookie settings are configured here.',
            children: [
              { name: 'devise.rb', type: 'file', language: 'ruby', annotation: 'Devise authentication configuration.', securityNote: 'Check password length, lockout, token expiry and pepper or secret handling.' },
            ],
          },
        ],
      },
      {
        name: 'db', type: 'dir',
        annotation: 'Database schema and migrations.',
        securityNote: 'Reveals which columns exist (sensitive fields) and whether they are encrypted.',
        children: [
          { name: 'schema.rb', type: 'file', language: 'ruby', annotation: 'Current database schema.', securityNote: 'Use it to find sensitive columns such as ssn or api_token stored in plain text.' },
          {
            name: 'migrate', type: 'dir',
            annotation: 'Ordered schema change history.',
            children: [
              { name: '20240101_create_patients.rb', type: 'file', language: 'ruby', annotation: 'Creates the patients table.' },
            ],
          },
        ],
      },
      {
        name: 'spec', type: 'dir',
        annotation: 'Automated tests (RSpec).',
        securityNote: 'Tests show intended behaviour. Missing authorization tests hint at missing authorization.',
        children: [
          {
            name: 'requests', type: 'dir',
            annotation: 'Request-level tests that exercise endpoints end to end.',
            children: [
              { name: 'patients_spec.rb', type: 'file', language: 'ruby', annotation: 'Tests for the patients endpoints.' },
            ],
          },
        ],
      },
      { name: 'Gemfile', type: 'file', language: 'ruby', annotation: 'Ruby dependency list.', securityNote: 'Check for outdated or vulnerable gems and unpinned git sources.' },
      { name: 'Dockerfile', type: 'file', language: 'dockerfile', annotation: 'Container build definition.', securityNote: 'Look for running as root, secrets baked into layers and unpinned base images.' },
      {
        name: '.github', type: 'dir',
        annotation: 'GitHub configuration.',
        children: [
          {
            name: 'workflows', type: 'dir',
            annotation: 'CI/CD pipeline definitions.',
            securityNote: 'Check for untrusted input in run steps, over-broad permissions and secrets exposure.',
            children: [
              { name: 'ci.yml', type: 'file', language: 'yaml', annotation: 'Build, test and deploy workflow.' },
            ],
          },
        ],
      },
    ],
    requestFlow: {
      request: 'GET /patients/123',
      steps: [
        { file: 'config/routes.rb', label: 'Routing', code: 'resources :patients, only: [:show]', explanation: 'Maps the URL to PatientsController#show. Check whether the route sits inside an authenticated scope.' },
        { file: 'app/controllers/application_controller.rb', label: 'Authentication', code: 'before_action :authenticate_user!', explanation: 'Runs before every action. Confirm the child controller does not skip it.' },
        { file: 'app/controllers/patients_controller.rb', label: 'Controller', code: 'def show\n  @patient = Patient.find(params[:id])\n  authorize @patient\n  render json: @patient, serializer: PatientSerializer\nend', explanation: 'The id comes straight from the URL. Patient.find is unscoped, so everything depends on the authorize call.' },
        { file: 'app/policies/patient_policy.rb', label: 'Authorization', code: 'def show?\n  record.provider_id == user.provider_id\nend', explanation: 'Decides whether this user may see this record. A policy returning true, or a missing authorize call, is an IDOR.' },
        { file: 'app/models/patient.rb', label: 'Model', code: 'class Patient < ApplicationRecord\n  belongs_to :provider\n  scope :for_provider, ->(p) { where(provider_id: p.id) }\nend', explanation: 'Where the query is built. Scoped lookups through associations are safer than global finds.' },
        { file: 'app/serializers/patient_serializer.rb', label: 'Serializer', code: 'class PatientSerializer < ActiveModel::Serializer\n  attributes :id, :name, :dob\nend', explanation: 'Controls the fields in the response. Adding ssn or tokens here leaks them to every caller who can read the record.' },
      ],
    },
    quiz: [
      {
        question: 'An IDOR vulnerability is reported in the patient API. Which files do you check first, and in what order?',
        correctFiles: ['app/controllers/patients_controller.rb', 'app/policies/patient_policy.rb', 'config/routes.rb'],
        optimalOrder: ['config/routes.rb', 'app/controllers/patients_controller.rb', 'app/policies/patient_policy.rb'],
        explanation: 'Start with routes to find the endpoint, then the controller to see how the ID is used, then the policy to check authorization scoping.',
      },
      {
        question: 'A report says users can set their own role by adding a parameter to a patient update. Where do you look for mass assignment?',
        correctFiles: ['app/controllers/patients_controller.rb', 'app/models/patient.rb'],
        optimalOrder: ['app/controllers/patients_controller.rb', 'app/models/patient.rb'],
        explanation: 'Strong parameters (permit lists) are in the controller. Then the model confirms which attributes are sensitive and whether callbacks or enums can be abused.',
      },
      {
        question: 'A scanner flags possible SQL injection in patient search. Which files could contain the vulnerable query?',
        correctFiles: ['app/services/patient_lookup_service.rb', 'app/models/patient.rb', 'app/controllers/patients_controller.rb'],
        optimalOrder: ['app/controllers/patients_controller.rb', 'app/services/patient_lookup_service.rb', 'app/models/patient.rb'],
        explanation: 'Follow the user input: the controller receives the search param, the service builds the query, and model scopes may interpolate it into SQL.',
      },
      {
        question: 'The API returns more patient fields than the UI shows. Where do you check which fields are exposed?',
        correctFiles: ['app/serializers/patient_serializer.rb', 'app/views/patients/show.json.jbuilder', 'db/schema.rb'],
        optimalOrder: ['app/serializers/patient_serializer.rb', 'app/views/patients/show.json.jbuilder', 'db/schema.rb'],
        explanation: 'Serializers and JSON views select the response fields. The schema then tells you which sensitive columns exist and could leak.',
      },
      {
        question: 'Session tokens never seem to expire. Where is authentication configured?',
        correctFiles: ['config/initializers/devise.rb', 'app/controllers/application_controller.rb'],
        optimalOrder: ['config/initializers/devise.rb', 'app/controllers/application_controller.rb'],
        explanation: 'Devise settings (timeouts, lockout, token lifetime) are in the initializer. ApplicationController shows how authentication is enforced globally.',
      },
    ],
  },

  /* ----------------------------------------------------------------- DJANGO */
  {
    framework: 'django',
    language: 'python',
    title: 'Django/FastAPI Service Structure',
    dirTree: [
      {
        name: 'project', type: 'dir',
        annotation: 'Project-level configuration package.',
        securityNote: 'Global security settings and the URL map live here.',
        children: [
          { name: 'urls.py', type: 'file', language: 'python', annotation: 'Root URL configuration mapping paths to views.', securityNote: 'Find every route to the feature, including include() sub-routers and admin or debug URLs.' },
          { name: 'settings.py', type: 'file', language: 'python', annotation: 'Django settings: middleware, auth classes, secrets, DEBUG.', securityNote: 'Check DEBUG, ALLOWED_HOSTS, SECRET_KEY, middleware order, DEFAULT_PERMISSION_CLASSES and hardcoded credentials.' },
          { name: 'wsgi.py', type: 'file', language: 'python', annotation: 'WSGI entry point for the production server.' },
        ],
      },
      {
        name: 'app', type: 'dir',
        annotation: 'Application package with the business logic.',
        securityNote: 'Follow requests from views down into services and models.',
        children: [
          { name: 'views.py', type: 'file', language: 'python', annotation: 'Request handlers (or routers in FastAPI).', securityNote: 'Check permission_classes, queryset scoping and what user input flows into services.' },
          { name: 'models.py', type: 'file', language: 'python', annotation: 'ORM models.', securityNote: 'Look for raw() and extra() queries and sensitive fields stored unencrypted.' },
          { name: 'serializers.py', type: 'file', language: 'python', annotation: 'Input validation and output shaping (DRF or Pydantic).', securityNote: 'fields = "__all__" can expose or accept too much; URL fields without validation feed SSRF.' },
          { name: 'permissions.py', type: 'file', language: 'python', annotation: 'Custom permission classes.', securityNote: 'has_object_permission is often forgotten, which leaves object-level access unchecked.' },
          {
            name: 'middleware', type: 'dir',
            annotation: 'Code that wraps every request and response.',
            securityNote: 'Authentication, CSRF and header handling happen here. Ordering matters.',
            children: [
              { name: 'auth.py', type: 'file', language: 'python', annotation: 'Custom authentication middleware.', securityNote: 'Look for path allowlists, header-trust shortcuts and early returns that skip auth.' },
            ],
          },
          {
            name: 'services', type: 'dir',
            annotation: 'Business logic and external integrations.',
            securityNote: 'Outbound HTTP calls and money-moving logic live here.',
            children: [
              { name: 'transfer_service.py', type: 'file', language: 'python', annotation: 'Creates and processes transfers.', securityNote: 'Check amount validation, race conditions and ownership checks on the accounts.' },
              { name: 'webhook_client.py', type: 'file', language: 'python', annotation: 'Sends webhook notifications to user-supplied URLs.', securityNote: 'SSRF candidate: is the destination validated against internal address ranges?' },
            ],
          },
          {
            name: 'utils', type: 'dir',
            annotation: 'Shared helpers.',
            securityNote: 'Catch-all helpers often hide dangerous calls such as pickle, yaml.load, subprocess.',
            children: [
              { name: 'export.py', type: 'file', language: 'python', annotation: 'Import and export helpers.', securityNote: 'Check for pickle.loads and yaml.load on user-controlled data.' },
            ],
          },
        ],
      },
      {
        name: 'templates', type: 'dir',
        annotation: 'HTML templates.',
        securityNote: 'Look for |safe, mark_safe and autoescape off (XSS).',
        children: [
          { name: 'base.html', type: 'file', language: 'html', annotation: 'Base layout template.' },
        ],
      },
      {
        name: 'static', type: 'dir',
        annotation: 'Static assets served directly.',
        children: [
          { name: 'app.js', type: 'file', language: 'javascript', annotation: 'Front-end script.', securityNote: 'Client code is untrusted: never rely on it for access control.' },
        ],
      },
      { name: 'requirements.txt', type: 'file', language: 'text', annotation: 'Python dependency list.', securityNote: 'Check for outdated, unpinned or vulnerable packages.' },
      { name: 'Dockerfile', type: 'file', language: 'dockerfile', annotation: 'Container build definition.', securityNote: 'Look for ENV secrets, running as root and copied .env files.' },
      {
        name: 'tests', type: 'dir',
        annotation: 'Automated tests.',
        securityNote: 'Test fixtures sometimes contain real-looking secrets or tokens.',
        children: [
          { name: 'test_transfers.py', type: 'file', language: 'python', annotation: 'Tests for the transfers endpoints.' },
        ],
      },
    ],
    requestFlow: {
      request: 'POST /api/transfers/',
      steps: [
        { file: 'project/urls.py', label: 'Routing', code: "path('api/transfers/', TransferView.as_view())", explanation: 'Maps the URL to the view. Check that the route is not exposed outside the authenticated API prefix.' },
        { file: 'app/middleware/auth.py', label: 'Middleware', code: "if request.path.startswith('/api/public'):\n    return self.get_response(request)\nrequest.user = authenticate(request)", explanation: 'Runs on every request. Path-based skips and trust in client headers are classic bypasses.' },
        { file: 'app/views.py', label: 'View', code: 'class TransferView(APIView):\n    permission_classes = [IsAuthenticated]\n    def post(self, request):\n        ser = TransferSerializer(data=request.data)\n        ser.is_valid(raise_exception=True)\n        return Response(TransferService.create(request.user, ser.validated_data))', explanation: 'Permission classes live here. IsAuthenticated alone does not check object ownership.' },
        { file: 'app/serializers.py', label: 'Validation', code: 'class TransferSerializer(serializers.Serializer):\n    from_account = serializers.IntegerField()\n    to_account = serializers.IntegerField()\n    amount = serializers.DecimalField(max_digits=12, decimal_places=2)', explanation: 'Validation boundary. Missing min_value on amount allows negative transfers; account ids are not checked for ownership here.' },
        { file: 'app/services/transfer_service.py', label: 'Service', code: 'def create(user, data):\n    src = Account.objects.get(id=data["from_account"])\n    src.balance -= data["amount"]\n    src.save()', explanation: 'Business logic. Account is fetched without checking src.owner == user, and the update is not atomic.' },
        { file: 'app/models.py', label: 'Model and response', code: 'class Account(models.Model):\n    owner = models.ForeignKey(User, on_delete=models.CASCADE)\n    balance = models.DecimalField(max_digits=12, decimal_places=2)', explanation: 'The ORM persists the change and the view returns the result. Check what the response includes.' },
      ],
    },
    quiz: [
      {
        question: 'Users can make the server call arbitrary URLs through the webhook feature. Where do you look for SSRF?',
        correctFiles: ['app/services/webhook_client.py', 'app/serializers.py', 'app/views.py'],
        optimalOrder: ['app/views.py', 'app/serializers.py', 'app/services/webhook_client.py'],
        explanation: 'Follow the URL from the view, through serializer validation (is it checked?), to the client that actually makes the outbound request.',
      },
      {
        question: 'Some API endpoints respond without any login. Which files control access?',
        correctFiles: ['project/settings.py', 'app/middleware/auth.py', 'project/urls.py'],
        optimalOrder: ['project/settings.py', 'app/middleware/auth.py', 'project/urls.py'],
        explanation: 'Settings define default authentication and permission classes and middleware order. The auth middleware may skip paths, and urls.py shows which routes exist.',
      },
      {
        question: 'A dependency scan hints at insecure deserialization. Where might pickle or yaml.load be used?',
        correctFiles: ['app/utils/export.py', 'app/services/transfer_service.py'],
        optimalOrder: ['app/utils/export.py', 'app/services/transfer_service.py'],
        explanation: 'Utility helpers for import and export are the usual home of pickle and yaml.load. Services that process uploaded or queued data are the next place to look.',
      },
      {
        question: 'A low-privilege user can read other accounts. Where are permissions enforced?',
        correctFiles: ['app/views.py', 'app/permissions.py', 'project/settings.py'],
        optimalOrder: ['app/views.py', 'app/permissions.py', 'project/settings.py'],
        explanation: 'Views declare permission_classes, permissions.py implements them (including object-level checks), and settings supply the defaults.',
      },
      {
        question: 'You suspect hardcoded secrets in the repository. Where do secrets typically leak?',
        correctFiles: ['project/settings.py', 'Dockerfile', 'tests/test_transfers.py'],
        optimalOrder: ['project/settings.py', 'Dockerfile', 'tests/test_transfers.py'],
        explanation: 'SECRET_KEY and database credentials are often inlined in settings, ENV lines in Dockerfiles bake secrets into images, and tests may embed real tokens.',
      },
    ],
  },

  /* ---------------------------------------------------------------- EXPRESS */
  {
    framework: 'express',
    language: 'javascript',
    title: 'Express Service Structure',
    dirTree: [
      { name: 'app.js', type: 'file', language: 'javascript', annotation: 'Application entry point: wires middleware and routers.', securityNote: 'Check middleware order, helmet, CORS and error handling that leaks stack traces.' },
      {
        name: 'routes', type: 'dir',
        annotation: 'Route definitions mapping URLs and methods to controllers.',
        securityNote: 'Each route should list its middleware. Routes without auth middleware are exposed.',
        children: [
          { name: 'users.js', type: 'file', language: 'javascript', annotation: 'User routes, including settings.', securityNote: 'Check that the :id param is tied to the authenticated user.' },
        ],
      },
      {
        name: 'middleware', type: 'dir',
        annotation: 'Functions that run before controllers: auth, validation, rate limiting.',
        securityNote: 'Security controls live here; check that they are actually applied to routes.',
        children: [
          { name: 'auth.js', type: 'file', language: 'javascript', annotation: 'JWT verification middleware.', securityNote: 'Look for algorithms: none, missing expiry checks and fallback secrets.' },
          { name: 'rateLimiter.js', type: 'file', language: 'javascript', annotation: 'Request rate limiting.', securityNote: 'Check the key (IP header trust) and whether sensitive routes are covered.' },
        ],
      },
      {
        name: 'controllers', type: 'dir',
        annotation: 'Request handlers that read input and produce responses.',
        securityNote: 'User input enters here: look at req.body, req.params, req.query and what reaches queries, files and responses.',
        children: [
          { name: 'usersController.js', type: 'file', language: 'javascript', annotation: 'Handlers for user endpoints.', securityNote: 'Check for unsanitised input in queries, res.send of user data and merging of req.body into objects.' },
        ],
      },
      {
        name: 'models', type: 'dir',
        annotation: 'Database models (for example Mongoose schemas).',
        securityNote: 'Check schema strictness and which fields clients may set.',
        children: [
          { name: 'user.js', type: 'file', language: 'javascript', annotation: 'User schema and queries.', securityNote: 'Queries built from req.body objects allow NoSQL operator injection such as {"$ne": null}.' },
        ],
      },
      {
        name: 'services', type: 'dir',
        annotation: 'Business logic and helpers called from controllers.',
        securityNote: 'File access and deep-merge utilities are common homes of path traversal and prototype pollution.',
        children: [
          { name: 'fileService.js', type: 'file', language: 'javascript', annotation: 'Reads and writes user files such as avatars.', securityNote: 'Check whether user-supplied names are joined to a base path without normalisation.' },
          { name: 'settingsService.js', type: 'file', language: 'javascript', annotation: 'Merges user settings into stored settings.', securityNote: 'Recursive merge of user input without blocking __proto__ enables prototype pollution.' },
        ],
      },
      {
        name: 'config', type: 'dir',
        annotation: 'Configuration loading from environment variables.',
        securityNote: 'Look for hardcoded fallbacks such as process.env.JWT_SECRET || "secret".',
        children: [
          { name: 'index.js', type: 'file', language: 'javascript', annotation: 'Central config: JWT, database and CORS settings.', securityNote: 'JWT algorithm, expiry and secret handling are defined here.' },
        ],
      },
      { name: 'package.json', type: 'file', language: 'json', annotation: 'Dependencies and scripts.', securityNote: 'Check for vulnerable packages (old lodash, jsonwebtoken) and install scripts.' },
      { name: 'package-lock.json', type: 'file', language: 'json', annotation: 'Exact resolved dependency versions.', securityNote: 'Shows the versions actually installed, including transitive dependencies.' },
      { name: 'Dockerfile', type: 'file', language: 'dockerfile', annotation: 'Container build definition.', securityNote: 'Look for running as root and copied .env files.' },
      { name: '.env.example', type: 'file', language: 'text', annotation: 'Template of expected environment variables.', securityNote: 'Real secrets sometimes get committed here by mistake.' },
      {
        name: 'tests', type: 'dir',
        annotation: 'Automated tests.',
        children: [
          { name: 'users.test.js', type: 'file', language: 'javascript', annotation: 'Tests for user endpoints.' },
        ],
      },
    ],
    requestFlow: {
      request: 'PUT /api/users/:id/settings',
      steps: [
        { file: 'routes/users.js', label: 'Routing', code: "router.put('/:id/settings', authenticate, limiter, usersController.updateSettings);", explanation: 'Shows which middleware guard the route and in what order. A missing authenticate here means no auth at all.' },
        { file: 'middleware/auth.js', label: 'JWT middleware', code: "const payload = jwt.verify(token, config.jwtSecret);\nreq.user = payload;\nnext();", explanation: 'Verifies the token and sets req.user. Check the algorithm list, expiry and where the secret comes from.' },
        { file: 'middleware/rateLimiter.js', label: 'Rate limiter', code: 'module.exports = rateLimit({ windowMs: 60000, max: 100 });', explanation: 'Limits abuse. Check the key generator: trusting X-Forwarded-For lets attackers rotate their identity.' },
        { file: 'controllers/usersController.js', label: 'Controller', code: 'exports.updateSettings = async (req, res) => {\n  const user = await User.findById(req.params.id);\n  Object.assign(user.settings, req.body);\n  await user.save();\n  res.json(user);\n};', explanation: 'The id is not compared with req.user.id (IDOR), req.body is merged unfiltered (mass assignment, prototype pollution) and the whole user is returned.' },
        { file: 'models/user.js', label: 'Model', code: 'const UserSchema = new Schema({\n  email: String,\n  role: String,\n  settings: Object,\n});', explanation: 'Schema defines what can be stored. A loose Object field and a role field next to user-controlled data are red flags.' },
        { file: 'controllers/usersController.js', label: 'Response', code: 'res.json(user);', explanation: 'Whatever is passed to res.json is exposed. Returning the whole user document leaks hashes and internal fields.' },
      ],
    },
    quiz: [
      {
        question: 'A report claims requests with a __proto__ key change behaviour across the app. Where do you check for prototype pollution?',
        correctFiles: ['controllers/usersController.js', 'services/settingsService.js', 'package.json'],
        optimalOrder: ['controllers/usersController.js', 'services/settingsService.js', 'package.json'],
        explanation: 'Controllers receive the body, merge helpers in services perform the unsafe recursive merge, and package.json reveals vulnerable merge libraries such as old lodash.',
      },
      {
        question: 'A user name appears unescaped on a page. Where does user input reach output?',
        correctFiles: ['controllers/usersController.js', 'app.js'],
        optimalOrder: ['controllers/usersController.js', 'app.js'],
        explanation: 'Controllers build responses (res.send with user data), and app.js sets the view engine, security headers and content-type behaviour that determine whether it executes.',
      },
      {
        question: 'Avatar downloads accept a filename parameter. Which files perform the file operations?',
        correctFiles: ['services/fileService.js', 'controllers/usersController.js'],
        optimalOrder: ['controllers/usersController.js', 'services/fileService.js'],
        explanation: 'The controller passes the user-supplied name along and the file service joins it to a path; that join is where traversal (../) must be blocked.',
      },
      {
        question: 'Tokens seem to be accepted after they should expire. Where is JWT configured?',
        correctFiles: ['middleware/auth.js', 'config/index.js', '.env.example'],
        optimalOrder: ['middleware/auth.js', 'config/index.js', '.env.example'],
        explanation: 'The middleware verifies tokens and options, config holds algorithm, expiry and secret fallbacks, and .env.example may reveal real or weak default secrets.',
      },
      {
        question: 'Login accepts {"password": {"$ne": null}}. Where are the queries built?',
        correctFiles: ['models/user.js', 'controllers/usersController.js'],
        optimalOrder: ['controllers/usersController.js', 'models/user.js'],
        explanation: 'The controller passes req.body objects straight into the query and the model layer runs it; type-checking input as strings is the fix.',
      },
    ],
  },
];
