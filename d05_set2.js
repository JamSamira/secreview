const CHALLENGES_D05_SET2 = [
  {
    id: "d05_08",
    day: 5,
    order: 8,
    title: "User Profile Update",
    language: "python",
    difficulty: 1,
    category: "idor",
    code: `from flask import Flask, request, jsonify, g

app = Flask(__name__)

@app.route('/api/users/<int:user_id>/profile', methods=['PUT'])
@login_required
def update_profile(user_id):
    data = request.json

    user = User.query.get_or_404(user_id)

    user.name = data.get('name', user.name)
    user.email = data.get('email', user.email)
    user.bio = data.get('bio', user.bio)
    db.session.commit()

    return jsonify({"message": "Profile updated", "user": user.to_dict()})`,
    vulnerableLine: 10,
    options: [
      { text: "IDOR — any authenticated user can update any other user's profile", correct: true },
      { text: "Mass Assignment — user can set unauthorized fields", correct: false },
      { text: "Missing input validation on email format", correct: false },
      { text: "No vulnerability — login_required protects this endpoint", correct: false }
    ],
    explanation: "The endpoint takes user_id from the URL path and updates that user's profile. It checks that the caller is logged in (@login_required) but never verifies that the logged-in user is the same as the user_id being updated. Any authenticated user can PUT to /api/users/1/profile to modify the admin's name, email, or bio.",
    inputTrace: "URL path user_id -> User.query.get(user_id) -> update fields — no check that g.current_user.id == user_id",
    trap: "The @login_required decorator gives a false sense of security. Authentication (who are you?) is present, but authorization (are you allowed to do this?) is missing. The endpoint correctly fetches the user by ID and handles 404, which makes it look complete.",
    fix: `@app.route('/api/users/<int:user_id>/profile', methods=['PUT'])
@login_required
def update_profile(user_id):
    # Verify the authenticated user owns this profile
    if g.current_user.id != user_id:
        return jsonify({"error": "Forbidden"}), 403

    data = request.json
    user = User.query.get_or_404(user_id)

    user.name = data.get('name', user.name)
    user.email = data.get('email', user.email)
    user.bio = data.get('bio', user.bio)
    db.session.commit()

    return jsonify({"message": "Profile updated", "user": user.to_dict()})`,
    filename: "user_profile",
    impact: `<div class="impact-highlight"><strong>Exploitability:</strong> Trivial — change the user ID in the URL. Any authenticated user can modify any profile. <strong>Business impact:</strong> Account takeover via email change, impersonation, defacement of user profiles, privilege escalation if admin fields are exposed.</div>`,
    prevention: `<div class="prevention-item"><strong>Test:</strong> As user A, send a PUT to user B's profile endpoint and verify it returns 403.</div><div class="prevention-item"><strong>Prevention at scale:</strong> Use the authenticated user's ID from the session, not the URL. Or add ownership checks: if current_user.id != user_id: abort(403). Integration tests should cover cross-user access attempts.</div>`,
  },

  {
    id: "d05_09",
    day: 5,
    order: 9,
    title: "Admin Dashboard Access",
    language: "ruby",
    difficulty: 1,
    category: "access-control",
    code: `class AdminController < ApplicationController
  before_action :authenticate_user!

  def dashboard
    @stats = {
      total_users: User.count,
      active_subscriptions: Subscription.active.count,
      revenue_today: Payment.today.sum(:amount)
    }
  end

  def users
    @users = User.includes(:subscriptions).page(params[:page])
  end

  def update_user_role
    user = User.find(params[:id])
    user.update!(role: params[:role])
    redirect_to admin_users_path, notice: "Role updated"
  end
end

# config/routes.rb
# namespace :admin do
#   get 'dashboard', to: 'admin#dashboard'
#   get 'users', to: 'admin#users'
#   patch 'users/:id/role', to: 'admin#update_user_role'
# end`,
    vulnerableLine: 2,
    options: [
      { text: "Vertical privilege escalation — no admin role check, any authenticated user can access admin functions", correct: true },
      { text: "Mass Assignment in update_user_role", correct: false },
      { text: "Information Disclosure via dashboard statistics", correct: false },
      { text: "No vulnerability — the /admin namespace provides protection", correct: false }
    ],
    explanation: "The controller uses authenticate_user! which only checks if someone is logged in, not if they're an admin. Any authenticated user can visit /admin/dashboard to see revenue data, /admin/users to list all users, or PATCH /admin/users/:id/role to make themselves an admin. The /admin URL namespace is cosmetic — it doesn't enforce authorization.",
    inputTrace: "Any authenticated request -> before_action :authenticate_user! (passes for all logged-in users) -> admin actions accessible",
    trap: "The /admin namespace in routes and the AdminController name create an illusion of access control. URL structure is not authorization. The authenticate_user! callback looks like it's doing security work, but it's checking identity, not permissions.",
    fix: `class AdminController < ApplicationController
  before_action :authenticate_user!
  before_action :require_admin!

  private

  def require_admin!
    unless current_user.admin?
      redirect_to root_path, alert: "Access denied"
    end
  end
end`,
    filename: "admin_controller",
    impact: `<div class="impact-highlight"><strong>Exploitability:</strong> Trivial — navigate to /admin/dashboard while logged in as any user. <strong>Business impact:</strong> Any user can view revenue data, list all users with subscriptions, and promote themselves to admin via the role update endpoint.</div>`,
    prevention: `<div class="prevention-item"><strong>Test:</strong> Log in as a regular user and request every /admin/* route. All should return 403, not 200.</div><div class="prevention-item"><strong>Prevention at scale:</strong> Use a before_action :require_admin! in the base admin controller. Integration tests should verify that non-admin users get 403 on every admin endpoint. Consider a separate admin authentication mechanism.</div>`,
  },

  {
    id: "d05_10",
    day: 5,
    order: 10,
    title: "Invoice Download",
    language: "javascript",
    difficulty: 1,
    category: "idor",
    code: `const express = require('express');
const path = require('path');
const router = express.Router();

router.get('/api/invoices/:invoiceId/download', authenticate, async (req, res) => {
  const invoice = await Invoice.findById(req.params.invoiceId);

  if (!invoice) {
    return res.status(404).json({ error: 'Invoice not found' });
  }

  const filePath = path.join('/invoices', invoice.filename);
  res.setHeader('Content-Disposition', \`attachment; filename="\${invoice.filename}"\`);
  res.sendFile(filePath);
});

router.get('/api/invoices', authenticate, async (req, res) => {
  const invoices = await Invoice.find({ userId: req.user.id });
  res.json({ invoices });
});

module.exports = router;`,
    vulnerableLine: 6,
    options: [
      { text: "IDOR — download endpoint doesn't verify the invoice belongs to the authenticated user", correct: true },
      { text: "Path Traversal via invoice filename", correct: false },
      { text: "Information Disclosure in the invoice listing", correct: false },
      { text: "No vulnerability — the authenticate middleware protects this", correct: false }
    ],
    explanation: "The /api/invoices listing correctly filters by req.user.id, but the download endpoint fetches any invoice by ID without checking ownership. An attacker can enumerate invoice IDs (sequential integers or predictable UUIDs) to download other users' invoices. The list and download endpoints have inconsistent authorization.",
    inputTrace: "req.params.invoiceId -> Invoice.findById() (no userId filter) -> res.sendFile() — any user downloads any invoice",
    trap: "The developer correctly scoped the listing endpoint ({ userId: req.user.id }). This creates confidence that authorization is handled. But the download endpoint was written separately and forgot the ownership check. Inconsistent authorization between related endpoints is a classic IDOR pattern.",
    fix: `router.get('/api/invoices/:invoiceId/download', authenticate, async (req, res) => {
  const invoice = await Invoice.findOne({
    _id: req.params.invoiceId,
    userId: req.user.id  // Verify ownership
  });

  if (!invoice) {
    return res.status(404).json({ error: 'Invoice not found' });
  }

  const filePath = path.join('/invoices', invoice.filename);
  res.setHeader('Content-Disposition', \`attachment; filename="\${invoice.filename}"\`);
  res.sendFile(filePath);
});`,
    filename: "invoice_download",
    impact: `<div class="impact-highlight"><strong>Exploitability:</strong> Easy — increment the invoice ID in the URL. Sequential IDs make enumeration trivial. <strong>Business impact:</strong> Exposure of all customer invoices containing names, addresses, payment amounts, and purchased items. PII/financial data breach.</div>`,
    prevention: `<div class="prevention-item"><strong>Test:</strong> As user A, try to download user B's invoice by ID. Verify it returns 404 (not 403, to avoid confirming the resource exists).</div><div class="prevention-item"><strong>Prevention at scale:</strong> Always include userId in the query filter for resource lookups. Use UUIDs instead of sequential IDs to prevent enumeration. Add integration tests that verify cross-user access returns 404.</div>`,
  },

  {
    id: "d05_11",
    day: 5,
    order: 11,
    title: "User Registration with Role",
    language: "python",
    difficulty: 2,
    category: "mass-assignment",
    code: `from flask import Flask, request, jsonify
from werkzeug.security import generate_password_hash

app = Flask(__name__)

@app.route('/api/register', methods=['POST'])
def register():
    data = request.json

    # Check for existing user
    if User.query.filter_by(email=data.get('email')).first():
        return jsonify({"error": "Email already registered"}), 409

    user = User(
        email=data.get('email'),
        name=data.get('name'),
        password_hash=generate_password_hash(data.get('password')),
        role=data.get('role', 'user'),
        is_active=data.get('is_active', True),
        department=data.get('department', ''),
    )
    db.session.add(user)
    db.session.commit()

    return jsonify({"id": user.id, "email": user.email}), 201`,
    vulnerableLine: 18,
    options: [
      { text: "Mass Assignment — user can set role and is_active via registration payload", correct: true },
      { text: "Weak password hashing with Werkzeug", correct: false },
      { text: "User enumeration via the 409 response", correct: false },
      { text: "Missing email verification", correct: false }
    ],
    explanation: "The registration endpoint reads role and is_active directly from the request body with defaults. An attacker can POST {\"email\":\"hacker@test.com\", \"password\":\"pass\", \"role\":\"admin\", \"is_active\":true} to register as an admin. The developer used .get() with defaults, suggesting they expected only some fields, but didn't prevent extra fields from being set.",
    inputTrace: "request.json -> data.get('role', 'user') -> User(role=...) — attacker sends role='admin' in the registration JSON body",
    trap: "The defaults ('user', True) make it look like the developer thought about authorization. The .get() pattern with fallback values seems safe. But the defaults only apply when the field is missing — if the attacker explicitly includes role='admin', that value is used.",
    fix: `@app.route('/api/register', methods=['POST'])
def register():
    data = request.json

    if User.query.filter_by(email=data.get('email')).first():
        return jsonify({"error": "Email already registered"}), 409

    # Only allow specific fields — never role or is_active
    user = User(
        email=data.get('email'),
        name=data.get('name'),
        password_hash=generate_password_hash(data.get('password')),
        role='user',           # Always hardcode the default role
        is_active=False,       # Require email verification
        department=data.get('department', ''),
    )
    db.session.add(user)
    db.session.commit()

    send_verification_email(user)
    return jsonify({"id": user.id, "email": user.email}), 201`,
    filename: "user_registration",
    impact: `<div class="impact-highlight"><strong>Exploitability:</strong> Trivial — add "role":"admin" to the registration JSON. No special tools needed. <strong>Business impact:</strong> Instant admin access on any new account. Attacker gains full platform control through self-registration.</div>`,
    prevention: `<div class="prevention-item"><strong>Test:</strong> Register with {"role":"admin","is_active":true} in the body and verify the created user has role=user and is_active=false.</div><div class="prevention-item"><strong>Prevention at scale:</strong> Never read privileged fields from user input. Hardcode role and status for registration. Use an explicit allowlist of accepted fields (e.g., Pydantic model with only email/name/password).</div>`,
  },

  {
    id: "d05_12",
    day: 5,
    order: 12,
    title: "Team Member Removal",
    language: "ruby",
    difficulty: 2,
    category: "access-control",
    code: `class TeamMembersController < ApplicationController
  before_action :authenticate_user!

  def destroy
    membership = TeamMembership.find(params[:id])

    if membership.role == 'owner'
      return render json: { error: "Cannot remove team owner" },
             status: :forbidden
    end

    membership.destroy!
    render json: { message: "Member removed" }
  end

  def update_role
    membership = TeamMembership.find(params[:id])
    new_role = params[:role]

    unless %w[member admin].include?(new_role)
      return render json: { error: "Invalid role" }, status: :bad_request
    end

    membership.update!(role: new_role)
    render json: { membership: membership.as_json }
  end
end`,
    vulnerableLine: 4,
    options: [
      { text: "Horizontal privilege escalation — no check that the current user belongs to or manages the team", correct: true },
      { text: "Owner can't be removed but can be demoted via update_role", correct: false },
      { text: "Missing pagination on member listing", correct: false },
      { text: "No vulnerability — owner removal is properly blocked", correct: false }
    ],
    explanation: "Both destroy and update_role fetch memberships by ID without verifying that the authenticated user is an admin or owner of that team. Any authenticated user can remove members from any team or change their roles by guessing membership IDs. The owner check in destroy only prevents removing owners — it doesn't check who is performing the action.",
    inputTrace: "params[:id] -> TeamMembership.find(id) (any team, any membership) -> destroy!/update! — no team-scoped authorization",
    trap: "The owner protection in destroy looks like authorization logic, creating confidence that permissions are considered. But it only checks the target's role, not the requester's authority. The update_role action validates the role value but not whether the caller has permission to set it.",
    fix: `class TeamMembersController < ApplicationController
  before_action :authenticate_user!
  before_action :find_membership
  before_action :authorize_team_admin!

  def destroy
    if @membership.role == 'owner'
      return render json: { error: "Cannot remove team owner" }, status: :forbidden
    end

    @membership.destroy!
    render json: { message: "Member removed" }
  end

  private

  def find_membership
    @membership = TeamMembership.find(params[:id])
    @team = @membership.team
  end

  def authorize_team_admin!
    my_membership = @team.memberships.find_by(user: current_user)
    unless my_membership&.role.in?(%w[admin owner])
      render json: { error: "Forbidden" }, status: :forbidden
    end
  end
end`,
    filename: "team_members_controller",
    impact: `<div class="impact-highlight"><strong>Exploitability:</strong> Easy — enumerate membership IDs and DELETE them. Sequential IDs make this trivial. <strong>Business impact:</strong> Attacker removes all members from competitors' teams, promotes themselves via update_role, and takes over team resources.</div>`,
    prevention: `<div class="prevention-item"><strong>Test:</strong> As a user not in team X, try to remove a member from team X. Verify it returns 403.</div><div class="prevention-item"><strong>Prevention at scale:</strong> Scope all queries through the team, and verify the current user has the required team role before any mutation. Use before_action callbacks for authorization in Rails controllers.</div>`,
  },

  {
    id: "d05_13",
    day: 5,
    order: 13,
    title: "Account Settings API",
    language: "javascript",
    difficulty: 2,
    category: "idor",
    code: `const express = require('express');
const router = express.Router();

router.get('/api/account/settings', authenticate, async (req, res) => {
  const settings = await AccountSettings.findOne({ userId: req.user.id });
  res.json({ settings });
});

router.put('/api/account/settings', authenticate, async (req, res) => {
  const { userId, notifications, theme, language, apiAccess } = req.body;

  const settings = await AccountSettings.findOneAndUpdate(
    { userId: userId },
    {
      notifications,
      theme,
      language,
      apiAccess
    },
    { new: true, upsert: true }
  );

  res.json({ settings });
});

module.exports = router;`,
    vulnerableLine: 12,
    options: [
      { text: "IDOR — PUT endpoint uses userId from request body instead of the authenticated user's ID", correct: true },
      { text: "Mass Assignment — apiAccess field should not be user-settable", correct: false },
      { text: "Upsert creates settings for non-existent users", correct: false },
      { text: "No vulnerability — both endpoints require authentication", correct: false }
    ],
    explanation: "The GET endpoint correctly uses req.user.id from the authenticated session. But the PUT endpoint destructures userId from req.body, allowing an attacker to update any user's settings by sending a different userId. The inconsistency between GET (uses session) and PUT (uses body) is the vulnerability.",
    inputTrace: "req.body.userId (attacker-controlled) -> findOneAndUpdate({ userId: userId }) — attacker changes any user's settings",
    trap: "The GET endpoint does it right: { userId: req.user.id }. The PUT looks similar but reads userId from the body. It's easy to assume both endpoints use the same pattern. The destructuring syntax ({ userId, ... } = req.body) makes it less obvious that userId comes from user input.",
    fix: `router.put('/api/account/settings', authenticate, async (req, res) => {
  const { notifications, theme, language } = req.body;

  const settings = await AccountSettings.findOneAndUpdate(
    { userId: req.user.id },  // Always use authenticated user's ID
    {
      notifications,
      theme,
      language,
      // apiAccess should be admin-only, not user-settable
    },
    { new: true, upsert: true }
  );

  res.json({ settings });
});`,
    filename: "account_settings",
    impact: `<div class="impact-highlight"><strong>Exploitability:</strong> Trivial — send a PUT with another user's ID in the body. <strong>Business impact:</strong> Modify any user's notification settings (disable security alerts), change language to disrupt their experience, enable/disable API access for any account.</div>`,
    prevention: `<div class="prevention-item"><strong>Test:</strong> Send a PUT with userId set to another user's ID and verify the other user's settings are unchanged.</div><div class="prevention-item"><strong>Prevention at scale:</strong> Never accept user/resource IDs from the request body for ownership-scoped operations — always use the authenticated session's user ID. Lint rules should flag userId read from req.body in authenticated endpoints.</div>`,
  },

  {
    id: "d05_14",
    day: 5,
    order: 14,
    title: "Report Viewer Endpoint",
    language: "python",
    difficulty: 1,
    category: "access-control",
    code: `from flask import Flask, request, jsonify, g

app = Flask(__name__)

@app.route('/api/reports/<int:report_id>')
@login_required
def get_report(report_id):
    report = Report.query.get_or_404(report_id)
    return jsonify(report.to_dict())

@app.route('/api/reports/<int:report_id>/export')
@login_required
def export_report(report_id):
    report = Report.query.get_or_404(report_id)
    format = request.args.get('format', 'pdf')
    return generate_export(report, format)

@app.route('/api/reports', methods=['POST'])
@login_required
def create_report():
    data = request.json
    report = Report(
        title=data['title'],
        content=data['content'],
        owner_id=g.current_user.id,
        visibility=data.get('visibility', 'private')
    )
    db.session.add(report)
    db.session.commit()
    return jsonify(report.to_dict()), 201`,
    vulnerableLine: 8,
    options: [
      { text: "Forced browsing — private reports accessible to any authenticated user by ID", correct: true },
      { text: "Missing input validation on report format", correct: false },
      { text: "Visibility field is user-controllable", correct: false },
      { text: "No vulnerability — login_required protects all endpoints", correct: false }
    ],
    explanation: "Reports have a visibility field (default 'private') and an owner_id, but the GET and export endpoints never check either. Any authenticated user can view or export any report by guessing/enumerating report IDs, regardless of whether the report is private and owned by someone else. The access model exists in the data but is never enforced in the routes.",
    inputTrace: "report_id from URL -> Report.query.get(id) -> to_dict() / generate_export() — no visibility or ownership check",
    trap: "The create endpoint carefully sets owner_id and visibility, suggesting the developer designed an access control model. But the read/export endpoints completely ignore these fields. The data model has the right fields; the enforcement is simply missing.",
    fix: `@app.route('/api/reports/<int:report_id>')
@login_required
def get_report(report_id):
    report = Report.query.get_or_404(report_id)

    if report.visibility == 'private' and report.owner_id != g.current_user.id:
        return jsonify({"error": "Not found"}), 404

    return jsonify(report.to_dict())`,
    filename: "report_viewer",
    impact: `<div class="impact-highlight"><strong>Exploitability:</strong> Easy — increment report IDs to access all private reports. <strong>Business impact:</strong> Exposure of confidential reports, internal analytics, financial data, or any sensitive content stored as private reports.</div>`,
    prevention: `<div class="prevention-item"><strong>Test:</strong> Create a private report as user A. As user B, request it by ID and verify you get 404.</div><div class="prevention-item"><strong>Prevention at scale:</strong> Add a visibility/ownership check as a query scope or decorator. Return 404 (not 403) for unauthorized resources to prevent enumeration. Integration tests should cover cross-user access for every CRUD endpoint.</div>`,
  },
];
