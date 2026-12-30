const RAILS_NEW_QUIZ = [
  {
    question: 'A penetration test reveals that the CI pipeline can be triggered by a pull request from a fork, and the workflow uses pull_request_target with a checkout of the PR branch. Where do you investigate?',
    correctFiles: ['.github/workflows/ci.yml', 'Gemfile'],
    optimalOrder: ['.github/workflows/ci.yml', 'Gemfile'],
    explanation: 'The workflow file defines the trigger event and checkout behaviour — pull_request_target with PR branch checkout runs untrusted code with write permissions. Gemfile matters because a poisoned dependency in the PR could execute during bundle install in CI.',
  },
  {
    question: 'An audit shows the application container runs as root and the base image is unpinned. Where are the container security issues?',
    correctFiles: ['Dockerfile', 'Gemfile'],
    optimalOrder: ['Dockerfile', 'Gemfile'],
    explanation: 'Dockerfile defines the base image tag, USER directive and whether secrets are copied into layers. Gemfile pins dependency versions that get installed inside the image — unpinned git sources can pull malicious code at build time.',
  },
  {
    question: 'A bug bounty report says a before_action filter is skipped on certain endpoints, allowing unauthenticated access. Where do you verify this?',
    correctFiles: ['app/controllers/patients_controller.rb', 'app/controllers/application_controller.rb', 'config/routes.rb'],
    optimalOrder: ['app/controllers/patients_controller.rb', 'app/controllers/application_controller.rb', 'config/routes.rb'],
    explanation: 'The child controller may have skip_before_action that overrides the parent. ApplicationController defines the global filter. Routes show which actions are exposed and confirm the attack surface.',
  },
  {
    question: 'A patient record was modified by someone who should not have had access, but the policy file looks correct. Where else could the authorization be broken?',
    correctFiles: ['app/controllers/patients_controller.rb', 'app/policies/patient_policy.rb', 'config/routes.rb'],
    optimalOrder: ['app/controllers/patients_controller.rb', 'app/policies/patient_policy.rb', 'config/routes.rb'],
    explanation: 'The most common cause is a controller action that never calls authorize at all — the policy exists but is not invoked. Check the controller for missing authorize calls, then the policy for overly permissive scopes, and routes for alternate paths to the same resource.',
  },
  {
    question: 'A code review finds raw SQL fragments in a scope method. Which files do you check to trace the user input that reaches it?',
    correctFiles: ['app/models/patient.rb', 'app/services/patient_lookup_service.rb', 'app/controllers/patients_controller.rb'],
    optimalOrder: ['app/controllers/patients_controller.rb', 'app/services/patient_lookup_service.rb', 'app/models/patient.rb'],
    explanation: 'Start at the controller where user input enters, follow it through the service that calls the scope, and end at the model where the raw SQL fragment lives. The fix must be at the query, but exploitation depends on the input path.',
  },
  {
    question: 'The API response for a patient includes their SSN in certain requests but not others. Where do you check for information disclosure?',
    correctFiles: ['app/serializers/patient_serializer.rb', 'app/views/patients/show.json.jbuilder', 'db/schema.rb'],
    optimalOrder: ['app/serializers/patient_serializer.rb', 'app/views/patients/show.json.jbuilder', 'db/schema.rb'],
    explanation: 'Serializers control which fields appear in the API response — a conditional or wildcard attribute list can leak sensitive columns. The jbuilder view is an alternate rendering path. The schema confirms which sensitive columns exist.',
  },
  {
    question: 'An automated scan reports a timing attack on the password reset token comparison. Where is the comparison implemented?',
    correctFiles: ['app/controllers/application_controller.rb', 'app/models/patient.rb', 'config/initializers/devise.rb'],
    optimalOrder: ['config/initializers/devise.rb', 'app/controllers/application_controller.rb', 'app/models/patient.rb'],
    explanation: 'Devise handles password resets — its initializer configures token behaviour and may expose a timing-unsafe comparison. ApplicationController may have custom token verification. The model could contain hand-rolled token checks using == instead of secure_compare.',
  },
  {
    question: 'Test coverage is high, but no test verifies that a regular user cannot access another user\'s patient. Where do you confirm this gap?',
    correctFiles: ['spec/requests/patients_spec.rb', 'app/policies/patient_policy.rb'],
    optimalOrder: ['spec/requests/patients_spec.rb', 'app/policies/patient_policy.rb'],
    explanation: 'The request spec should include a test where user A requests user B\'s patient and gets 403. Its absence hints that authorization was never tested. The policy shows the intended rule, so you can write the missing test.',
  },
  {
    question: 'The database stores API tokens in a plain text column. Where do you assess the exposure?',
    correctFiles: ['db/schema.rb', 'app/serializers/patient_serializer.rb', 'app/models/patient.rb'],
    optimalOrder: ['db/schema.rb', 'app/serializers/patient_serializer.rb', 'app/models/patient.rb'],
    explanation: 'The schema reveals unencrypted token columns. The serializer determines whether those columns are exposed in API responses. The model shows whether any encryption or hashing callback is applied before persistence.',
  },
  {
    question: 'A developer added a new nested route for patient documents but forgot to restrict it. How do you find and assess the exposure?',
    correctFiles: ['config/routes.rb', 'app/controllers/patients_controller.rb', 'app/policies/patient_policy.rb'],
    optimalOrder: ['config/routes.rb', 'app/controllers/patients_controller.rb', 'app/policies/patient_policy.rb'],
    explanation: 'Routes reveal the new nested resource and whether it sits inside an authenticated scope. The controller shows whether the new action checks ownership. The policy confirms whether a rule exists for the new action or falls through to a permissive default.',
  },
];

const DJANGO_NEW_QUIZ = [
  {
    question: 'An attacker can transfer money from accounts they do not own. Where is the ownership check missing?',
    correctFiles: ['app/services/transfer_service.py', 'app/views.py', 'app/permissions.py'],
    optimalOrder: ['app/services/transfer_service.py', 'app/views.py', 'app/permissions.py'],
    explanation: 'The service fetches the account by ID without verifying the owner matches the authenticated user. The view should enforce object-level permissions before calling the service. permissions.py is where has_object_permission should be implemented.',
  },
  {
    question: 'A negative transfer amount lets an attacker drain money from the destination account. Where is validation enforced?',
    correctFiles: ['app/serializers.py', 'app/services/transfer_service.py'],
    optimalOrder: ['app/serializers.py', 'app/services/transfer_service.py'],
    explanation: 'The serializer validates input before it reaches the service — a missing min_value constraint on the amount field lets negative values through. The service then subtracts a negative (adds) from the source balance.',
  },
  {
    question: 'A race condition allows the same transfer to execute twice, doubling the payout. Where do you look for the missing atomicity?',
    correctFiles: ['app/services/transfer_service.py', 'app/models.py'],
    optimalOrder: ['app/services/transfer_service.py', 'app/models.py'],
    explanation: 'The service reads and writes the balance in separate steps without a database lock or atomic update. The model defines the balance field and may offer an F() expression path. Without select_for_update or an atomic decrement, concurrent requests see the same balance.',
  },
  {
    question: 'Sensitive error details including stack traces appear in production API responses. Where are the settings that control this?',
    correctFiles: ['project/settings.py', 'app/views.py'],
    optimalOrder: ['project/settings.py', 'app/views.py'],
    explanation: 'DEBUG = True in settings causes Django to show full stack traces. Views with bare except blocks that re-raise or return str(e) also leak internal details regardless of the DEBUG setting.',
  },
  {
    question: 'The auth middleware skips authentication for paths starting with /api/public, but a new internal endpoint was added under that prefix. Where do you check?',
    correctFiles: ['app/middleware/auth.py', 'project/urls.py'],
    optimalOrder: ['app/middleware/auth.py', 'project/urls.py'],
    explanation: 'The middleware uses a path prefix allowlist — any route under /api/public bypasses authentication. urls.py shows which views are mapped under that prefix, revealing internal endpoints that are unintentionally exposed.',
  },
  {
    question: 'A template renders user-submitted HTML without escaping, causing stored XSS. Where do you trace the data flow?',
    correctFiles: ['templates/base.html', 'app/views.py', 'app/models.py'],
    optimalOrder: ['templates/base.html', 'app/views.py', 'app/models.py'],
    explanation: 'The template may use |safe or {% autoescape off %} to render raw HTML. The view passes the context. The model stores the user input — checking whether it was sanitised on write determines the full exposure.',
  },
  {
    question: 'An npm audit on the front-end script flags a vulnerable library bundled in static files. Where do you assess the risk?',
    correctFiles: ['static/app.js', 'requirements.txt'],
    optimalOrder: ['static/app.js', 'requirements.txt'],
    explanation: 'The static JS file may bundle a vulnerable library inline. requirements.txt shows Python dependencies, but the client-side risk lives in static/app.js. Check whether the vulnerable code path is reachable from user input in the browser.',
  },
  {
    question: 'An API response leaks all model fields including password hashes. Where is the output shaped?',
    correctFiles: ['app/serializers.py', 'app/views.py', 'app/models.py'],
    optimalOrder: ['app/serializers.py', 'app/views.py', 'app/models.py'],
    explanation: 'Serializers with fields = "__all__" expose every model column. The view selects which serializer to use. The model defines which fields exist — comparing the two reveals what leaks.',
  },
  {
    question: 'The Dockerfile copies a .env file containing production database credentials into the image. Where are secrets exposed?',
    correctFiles: ['Dockerfile', 'project/settings.py'],
    optimalOrder: ['Dockerfile', 'project/settings.py'],
    explanation: 'COPY .env in the Dockerfile bakes secrets into an image layer that persists even if deleted later. settings.py may also hardcode fallback values for SECRET_KEY or database passwords when environment variables are not set.',
  },
  {
    question: 'A CSRF attack successfully modifies a user\'s transfer settings. Where is CSRF protection configured?',
    correctFiles: ['project/settings.py', 'app/middleware/auth.py', 'app/views.py'],
    optimalOrder: ['project/settings.py', 'app/middleware/auth.py', 'app/views.py'],
    explanation: 'Settings control the MIDDLEWARE list — CsrfViewMiddleware must be present and ordered correctly. Custom auth middleware that returns early may skip CSRF checks. Views decorated with @csrf_exempt explicitly disable protection for that endpoint.',
  },
];

const EXPRESS_NEW_QUIZ = [
  {
    question: 'An attacker bypasses rate limiting by rotating the X-Forwarded-For header. Where is the trust configured?',
    correctFiles: ['middleware/rateLimiter.js', 'app.js'],
    optimalOrder: ['app.js', 'middleware/rateLimiter.js'],
    explanation: 'app.js sets trust proxy which controls whether Express honours X-Forwarded-For. The rate limiter uses req.ip as the key — if the proxy is trusted, that IP comes from the header the attacker controls.',
  },
  {
    question: 'An avatar upload endpoint allows overwriting files outside the uploads directory. Where is the path constructed?',
    correctFiles: ['services/fileService.js', 'controllers/usersController.js'],
    optimalOrder: ['controllers/usersController.js', 'services/fileService.js'],
    explanation: 'The controller passes the user-supplied filename to the file service. The service joins it to the base path without normalising or checking for ../ sequences. path.join alone does not prevent traversal — path.resolve with a base-directory check is needed.',
  },
  {
    question: 'JWT tokens remain valid indefinitely. Where are the token lifetime and verification options set?',
    correctFiles: ['config/index.js', 'middleware/auth.js'],
    optimalOrder: ['config/index.js', 'middleware/auth.js'],
    explanation: 'config/index.js defines the token secret, algorithm and expiry defaults. middleware/auth.js calls jwt.verify — if it does not pass or enforce the expiresIn option, tokens never expire even if signed with one.',
  },
  {
    question: 'A user can escalate to admin by including {\"role\": \"admin\"} in the settings update body. Where is the input filtered?',
    correctFiles: ['controllers/usersController.js', 'models/user.js', 'routes/users.js'],
    optimalOrder: ['controllers/usersController.js', 'models/user.js', 'routes/users.js'],
    explanation: 'The controller uses Object.assign with the full req.body, allowing any field to be set. The model schema includes a role field. Routes confirm the endpoint exists and which middleware guards it — but no middleware strips dangerous fields from the body.',
  },
  {
    question: 'A security scan flags the application for missing security headers (X-Frame-Options, CSP, etc.). Where are headers set?',
    correctFiles: ['app.js', 'package.json'],
    optimalOrder: ['app.js', 'package.json'],
    explanation: 'app.js is where helmet or manual header middleware is registered. package.json reveals whether helmet is even installed. Missing helmet means no X-Frame-Options, no Content-Security-Policy and no X-Content-Type-Options.',
  },
  {
    question: 'An error response includes the full stack trace and database connection string. Where do you fix information disclosure?',
    correctFiles: ['app.js', 'controllers/usersController.js', 'config/index.js'],
    optimalOrder: ['app.js', 'controllers/usersController.js', 'config/index.js'],
    explanation: 'app.js defines the error-handling middleware — a catch-all that sends err.stack leaks internals. Controllers with try/catch that return err.message also expose details. config/index.js may embed the connection string in an error-friendly format.',
  },
  {
    question: 'Login accepts MongoDB operator injection via {\"password\": {\"$gt\": \"\"}}. Where is the query built?',
    correctFiles: ['controllers/usersController.js', 'models/user.js'],
    optimalOrder: ['controllers/usersController.js', 'models/user.js'],
    explanation: 'The controller passes req.body.password directly into the Mongoose query. The model runs findOne with the unvalidated object. The fix is to cast the input to a string before querying: typeof check or express-mongo-sanitize middleware.',
  },
  {
    question: 'A new route was added to the users router without the authenticate middleware. How do you identify exposed endpoints?',
    correctFiles: ['routes/users.js', 'middleware/auth.js', 'controllers/usersController.js'],
    optimalOrder: ['routes/users.js', 'middleware/auth.js', 'controllers/usersController.js'],
    explanation: 'routes/users.js lists every route and its middleware chain — a route missing authenticate is public. middleware/auth.js confirms what the guard does. The controller shows what data the unprotected handler exposes.',
  },
  {
    question: 'The .env.example file contains what looks like a real JWT secret. Where do you check if it is used in production?',
    correctFiles: ['.env.example', 'config/index.js', 'middleware/auth.js'],
    optimalOrder: ['.env.example', 'config/index.js', 'middleware/auth.js'],
    explanation: '.env.example may hold a real or default secret. config/index.js loads process.env and may fall back to a hardcoded value when the variable is unset. middleware/auth.js uses the secret to verify tokens — a known secret means anyone can forge valid tokens.',
  },
  {
    question: 'A deep merge of user settings pollutes Object.prototype, breaking other users\' sessions. Where does the unsafe merge happen?',
    correctFiles: ['services/settingsService.js', 'controllers/usersController.js', 'package.json'],
    optimalOrder: ['services/settingsService.js', 'controllers/usersController.js', 'package.json'],
    explanation: 'The settings service performs a recursive merge without blocking __proto__ or constructor keys. The controller passes unsanitised req.body into it. package.json may show a vulnerable lodash version whose merge is exploitable.',
  },
];

(function mergeAcademyQuiz() {
  if (typeof ACADEMY_LESSONS === 'undefined') return;
  const extra = { rails: RAILS_NEW_QUIZ, django: DJANGO_NEW_QUIZ, express: EXPRESS_NEW_QUIZ };
  ACADEMY_LESSONS.forEach(lesson => {
    const add = extra[lesson.framework];
    if (add) lesson.quiz = lesson.quiz.concat(add);
  });
})();
