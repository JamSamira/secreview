const CHALLENGES_D05 = [
  // Day 5: Authorization & Access Control
  // ============================================================

  {
    id: "d05_01",
    day: 5,
    order: 1,
    title: "Invoice Download",
    language: "python",
    difficulty: 2,
    category: "idor",
    code: `from flask import Flask, request, send_file, abort
from flask_login import login_required, current_user
from models import Invoice

app = Flask(__name__)

@app.route('/api/invoices/<int:invoice_id>/download')
@login_required
def download_invoice(invoice_id):
    """Download an invoice PDF."""
    invoice = Invoice.query.get_or_404(invoice_id)

    # Generate the PDF path
    pdf_path = f"/data/invoices/{invoice.id}.pdf"

    return send_file(pdf_path, as_attachment=True,
                     download_name=f"invoice_{invoice.number}.pdf")`,
    vulnerableLine: 12,
    options: [
      { text: "Insecure Direct Object Reference (IDOR)", correct: true },
      { text: "Path Traversal", correct: false },
      { text: "Missing Authentication", correct: false },
      { text: "No vulnerability present", correct: false }
    ],
    explanation: "The endpoint loads any invoice by ID without checking if it belongs to the current user. A logged-in user can download any other user's invoices by guessing or iterating invoice IDs. The @login_required decorator only checks that SOMEONE is logged in, not that they own the resource.",
    inputTrace: "URL invoice_id → Invoice.query.get(invoice_id) → send_file — any authenticated user can access any invoice by ID",
    trap: "@login_required makes it look like access is controlled. But it only verifies authentication (is the user logged in?), not authorization (does this user own this invoice?). The invoice is loaded solely by ID with no ownership check.",
    fix: `@app.route('/api/invoices/<int:invoice_id>/download')
@login_required
def download_invoice(invoice_id):
    invoice = Invoice.query.get_or_404(invoice_id)

    # Verify the invoice belongs to the current user
    if invoice.user_id != current_user.id:
        abort(403)

    pdf_path = f"/data/invoices/{invoice.id}.pdf"
    return send_file(pdf_path, as_attachment=True,
                     download_name=f"invoice_{invoice.number}.pdf")`,
    filename: "invoice_api",
    impact: `<div class="impact-highlight"><strong>Exploitability:</strong> High. Simply change an ID in the URL or request body. No special tools needed. <strong>Business impact:</strong> Access to other users' data — medical records, financial info, private messages. The #1 most common vulnerability in bug bounty programs. Often leads to mass data scraping.</div>`,
    prevention: `<div class="prevention-item"><strong>Test:</strong> Authenticate as User A, then request User B's resources by ID. Assert 403/404. Test with sequential, UUID, and encoded IDs.</div><div class="prevention-item"><strong>Prevention at scale:</strong> Authorization middleware that scopes all queries to the current user. Use UUIDs instead of sequential IDs. Automated IDOR scanning in integration tests.</div>`,
  },

  {
    id: "d05_02",
    day: 5,
    order: 2,
    title: "User Settings API",
    language: "javascript",
    difficulty: 2,
    category: "mass-assignment",
    code: `const express = require('express');
const router = express.Router();
const { User } = require('../models');
const { authenticate } = require('../middleware/auth');

router.put('/api/settings', authenticate, async (req, res) => {
  const userId = req.user.id;

  // Update user settings
  const user = await User.findByPk(userId);

  // Apply all submitted fields
  Object.assign(user, req.body);
  await user.save();

  res.json({
    message: 'Settings updated',
    user: { name: user.name, email: user.email, theme: user.theme }
  });
});

module.exports = router;`,
    vulnerableLine: 13,
    options: [
      { text: "Mass Assignment (privilege escalation)", correct: true },
      { text: "SQL Injection", correct: false },
      { text: "Information Disclosure", correct: false },
      { text: "No vulnerability present", correct: false }
    ],
    explanation: "Object.assign(user, req.body) copies ALL properties from the request body to the user model. An attacker can send { \"role\": \"admin\", \"is_active\": true, \"email_verified\": true } to escalate privileges. The response only shows safe fields, but the database update applies everything.",
    inputTrace: "req.body (all fields) → Object.assign(user, req.body) → user.save() — every field in the request body overwrites the corresponding database column",
    trap: "The endpoint correctly uses authenticate middleware and loads the user from the session (not from input). The response serialization only shows safe fields, making it look like only those fields are involved. But Object.assign applies ALL input fields to the model before saving.",
    fix: `router.put('/api/settings', authenticate, async (req, res) => {
  const userId = req.user.id;
  const user = await User.findByPk(userId);

  // Only allow specific fields to be updated
  const allowedFields = ['name', 'email', 'theme', 'timezone', 'language'];
  const updates = {};
  for (const field of allowedFields) {
    if (req.body[field] !== undefined) {
      updates[field] = req.body[field];
    }
  }

  Object.assign(user, updates);
  await user.save();

  res.json({
    message: 'Settings updated',
    user: { name: user.name, email: user.email, theme: user.theme }
  });
});`,
    filename: "settings_routes",
    impact: `<div class="impact-highlight"><strong>Exploitability:</strong> High. Add extra fields to a JSON/form payload. <strong>Business impact:</strong> Privilege escalation (setting is_admin=true), bypassing business logic (setting price=0), modifying other users' data. The GitHub/Homakov incident (2012) was mass assignment.</div>`,
    prevention: `<div class="prevention-item"><strong>Test:</strong> Send extra fields (is_admin, role, balance) in create/update requests and verify they're ignored.</div><div class="prevention-item"><strong>Prevention at scale:</strong> Use allowlists (strong_params in Rails, Pydantic models in Python, pick/whitelist in JS). Never pass req.body directly to ORM create/update.</div>`,
  },

  {
    id: "d05_03",
    day: 5,
    order: 3,
    title: "Team Member Management",
    language: "ruby",
    difficulty: 2,
    category: "missing-authz",
    code: `class TeamMembersController < ApplicationController
  before_action :authenticate_user!
  before_action :set_team

  def destroy
    @member = @team.members.find(params[:id])
    @member.destroy

    redirect_to team_path(@team), notice: "Member removed"
  end

  def update_role
    @member = @team.members.find(params[:id])
    @member.update(role: params[:role])

    redirect_to team_path(@team), notice: "Role updated"
  end

  private

  def set_team
    @team = Team.find(params[:team_id])
  end
end`,
    vulnerableLine: 21,
    options: [
      { text: "Missing Authorization (any user can manage any team)", correct: true },
      { text: "Mass Assignment", correct: false },
      { text: "SQL Injection", correct: false },
      { text: "No vulnerability present", correct: false }
    ],
    explanation: "set_team loads any team by ID without checking if the current user is a member or admin of that team. Any authenticated user can remove members from or change roles in ANY team. The before_action ensures the team exists, but never checks the user's relationship to it.",
    inputTrace: "params[:team_id] → Team.find() → @team — any authenticated user can reference any team, then manage its members",
    trap: "The code has authenticate_user! and before_action :set_team, which looks like a proper authorization setup. But set_team only loads the team — it never checks if current_user has permission to manage it. Loading a resource is not the same as authorizing access to it.",
    fix: `private

def set_team
  @team = current_user.teams.find(params[:team_id])
rescue ActiveRecord::RecordNotFound
  head :forbidden
end

# Or with a policy/role check:
def set_team
  @team = Team.find(params[:team_id])
  unless @team.admin?(current_user) || @team.owner?(current_user)
    head :forbidden
  end
end`,
    filename: "team_members_controller",
    impact: `<div class="impact-highlight"><strong>Exploitability:</strong> High. Attacker calls the endpoint directly, bypassing UI-only restrictions. <strong>Business impact:</strong> Privilege escalation — regular users performing admin actions, accessing restricted data, or modifying system configuration. Can cascade into full application compromise.</div>`,
    prevention: `<div class="prevention-item"><strong>Test:</strong> Call every API endpoint with an unprivileged token and verify 403. Test horizontal (same role, different user) and vertical (lower role) access.</div><div class="prevention-item"><strong>Prevention at scale:</strong> Default-deny authorization middleware. Route-level permission decorators. Automated endpoint inventory + auth coverage reports in CI.</div>`,
  },

  {
    id: "d05_04",
    day: 5,
    order: 4,
    title: "User Profile Update",
    language: "python",
    difficulty: 3,
    category: "idor",
    code: `from flask import Flask, request, jsonify
from flask_login import login_required, current_user
from models import db, User

app = Flask(__name__)

@app.route('/api/users/<int:user_id>', methods=['PATCH'])
@login_required
def update_user(user_id):
    """Update user profile. Admins can update anyone."""
    data = request.json

    # Admins can edit any user; regular users edit themselves
    if current_user.role == 'admin':
        user = User.query.get_or_404(user_id)
    else:
        user = User.query.get_or_404(user_id)

    allowed_fields = ['display_name', 'bio', 'avatar_url']
    for field in allowed_fields:
        if field in data:
            setattr(user, field, data[field])

    db.session.commit()
    return jsonify(user.to_dict())`,
    vulnerableLine: 17,
    options: [
      { text: "IDOR (non-admin path loads any user, same as admin)", correct: true },
      { text: "Mass Assignment", correct: false },
      { text: "Missing Authentication", correct: false },
      { text: "No vulnerability present", correct: false }
    ],
    explanation: "The if/else branch is a copy-paste error: both the admin and non-admin paths load User.query.get(user_id) — the same query. A non-admin user can update any other user's profile by changing the user_id in the URL. The else branch should use current_user.id instead.",
    inputTrace: "URL user_id → User.query.get(user_id) in BOTH branches → setattr update — the access control branch doesn't actually restrict anything",
    trap: "The if/else structure LOOKS like it implements different access levels. The comment says 'admins can update anyone'. Your brain reads the branching structure and assumes the else branch is different. But read the code — both branches are identical.",
    fix: `@app.route('/api/users/<int:user_id>', methods=['PATCH'])
@login_required
def update_user(user_id):
    data = request.json

    if current_user.role == 'admin':
        user = User.query.get_or_404(user_id)
    else:
        # Non-admins can only edit themselves
        if user_id != current_user.id:
            abort(403)
        user = current_user

    allowed_fields = ['display_name', 'bio', 'avatar_url']
    for field in allowed_fields:
        if field in data:
            setattr(user, field, data[field])

    db.session.commit()
    return jsonify(user.to_dict())`,
    filename: "user_api",
    impact: `<div class="impact-highlight"><strong>Exploitability:</strong> High. Simply change an ID in the URL or request body. No special tools needed. <strong>Business impact:</strong> Access to other users' data — medical records, financial info, private messages. The #1 most common vulnerability in bug bounty programs. Often leads to mass data scraping.</div>`,
    prevention: `<div class="prevention-item"><strong>Test:</strong> Authenticate as User A, then request User B's resources by ID. Assert 403/404. Test with sequential, UUID, and encoded IDs.</div><div class="prevention-item"><strong>Prevention at scale:</strong> Authorization middleware that scopes all queries to the current user. Use UUIDs instead of sequential IDs. Automated IDOR scanning in integration tests.</div>`,
  },

  {
    id: "d05_05",
    day: 5,
    order: 5,
    title: "Document Sharing",
    language: "javascript",
    difficulty: 2,
    category: "idor",
    code: `const express = require('express');
const router = express.Router();
const { Document, Share } = require('../models');
const { authenticate } = require('../middleware/auth');

router.get('/api/documents/:docId', authenticate, async (req, res) => {
  const doc = await Document.findByPk(req.params.docId, {
    include: ['author', 'shares']
  });

  if (!doc) {
    return res.status(404).json({ error: 'Document not found' });
  }

  // Check if user has access
  const isAuthor = doc.authorId === req.user.id;
  const isShared = doc.shares.some(s => s.userId === req.user.id);

  if (!isAuthor && !isShared) {
    return res.status(404).json({ error: 'Document not found' });
  }

  res.json(doc);
});

// Delete a document
router.delete('/api/documents/:docId', authenticate, async (req, res) => {
  const doc = await Document.findByPk(req.params.docId);

  if (!doc) {
    return res.status(404).json({ error: 'Document not found' });
  }

  await doc.destroy();
  res.json({ status: 'deleted' });
});

module.exports = router;`,
    vulnerableLine: 28,
    options: [
      { text: "Missing Authorization on DELETE (any user can delete any doc)", correct: true },
      { text: "Information Disclosure via includes", correct: false },
      { text: "IDOR on the GET endpoint", correct: false },
      { text: "No vulnerability present", correct: false }
    ],
    explanation: "The GET endpoint correctly checks if the user is the author or a shared user. But the DELETE endpoint only checks if the document exists — it never verifies that the requesting user owns or has permission to delete it. Any authenticated user can delete any document.",
    inputTrace: "DELETE /api/documents/:docId → Document.findByPk() → doc.destroy() — no ownership or permission check before deletion",
    trap: "The GET endpoint has a thorough access control check (isAuthor || isShared), which makes the entire file look security-aware. You might assume the same pattern is applied to DELETE. But the DELETE handler was written separately and the authorization check was simply omitted.",
    fix: `router.delete('/api/documents/:docId', authenticate, async (req, res) => {
  const doc = await Document.findByPk(req.params.docId);

  if (!doc) {
    return res.status(404).json({ error: 'Document not found' });
  }

  // Only the author can delete
  if (doc.authorId !== req.user.id) {
    return res.status(404).json({ error: 'Document not found' });
  }

  await doc.destroy();
  res.json({ status: 'deleted' });
});`,
    filename: "documents_routes",
    impact: `<div class="impact-highlight"><strong>Exploitability:</strong> High. Simply change an ID in the URL or request body. No special tools needed. <strong>Business impact:</strong> Access to other users' data — medical records, financial info, private messages. The #1 most common vulnerability in bug bounty programs. Often leads to mass data scraping.</div>`,
    prevention: `<div class="prevention-item"><strong>Test:</strong> Authenticate as User A, then request User B's resources by ID. Assert 403/404. Test with sequential, UUID, and encoded IDs.</div><div class="prevention-item"><strong>Prevention at scale:</strong> Authorization middleware that scopes all queries to the current user. Use UUIDs instead of sequential IDs. Automated IDOR scanning in integration tests.</div>`,
  },

  {
    id: "d05_06",
    day: 5,
    order: 6,
    title: "Account Registration",
    language: "ruby",
    difficulty: 2,
    category: "mass-assignment",
    code: `class RegistrationsController < ApplicationController
  def create
    @user = User.new(user_params)
    @user.role = "member"  # Default role for new users

    if @user.save
      sign_in(@user)
      redirect_to dashboard_path
    else
      render :new
    end
  end

  private

  def user_params
    params.require(:user).permit(
      :name, :email, :password, :password_confirmation,
      :avatar, :bio, :role
    )
  end
end`,
    vulnerableLine: 18,
    options: [
      { text: "Mass Assignment (role in permitted params)", correct: true },
      { text: "Missing Password Validation", correct: false },
      { text: "CSRF Vulnerability", correct: false },
      { text: "No vulnerability present", correct: false }
    ],
    explanation: "The strong parameters permit :role, allowing a user to set their own role during registration. Even though line 4 sets role to 'member', the user_params assignment happens first (via User.new(user_params)), and the subsequent @user.role = 'member' would override it. BUT — if the params include role, it goes into User.new(), and if the form resubmits on validation failure, the role persists. More critically, :role should NEVER be in the permit list for registration.",
    inputTrace: "params[:user][:role] → user_params → User.new(user_params) — the 'role' field is explicitly permitted, letting users set their own role",
    trap: "Line 4 sets role to 'member' as a default, which makes it look safe. You think 'even if they submit role=admin, it gets overwritten'. And in this exact flow, that's true. But :role in permit() is a code smell — any other action using user_params (like an update action) would allow role escalation.",
    fix: `def user_params
  params.require(:user).permit(
    :name, :email, :password, :password_confirmation,
    :avatar, :bio
    # Never permit :role in user-facing params
  )
end`,
    filename: "registrations_controller",
    impact: `<div class="impact-highlight"><strong>Exploitability:</strong> High. Add extra fields to a JSON/form payload. <strong>Business impact:</strong> Privilege escalation (setting is_admin=true), bypassing business logic (setting price=0), modifying other users' data. The GitHub/Homakov incident (2012) was mass assignment.</div>`,
    prevention: `<div class="prevention-item"><strong>Test:</strong> Send extra fields (is_admin, role, balance) in create/update requests and verify they're ignored.</div><div class="prevention-item"><strong>Prevention at scale:</strong> Use allowlists (strong_params in Rails, Pydantic models in Python, pick/whitelist in JS). Never pass req.body directly to ORM create/update.</div>`,
  },

  {
    id: "d05_07",
    day: 5,
    order: 7,
    title: "Admin API Endpoint",
    language: "python",
    difficulty: 3,
    category: "missing-authz",
    code: `from flask import Flask, request, jsonify
from flask_login import login_required
from models import db, User

app = Flask(__name__)

def admin_required(f):
    """Decorator to restrict access to admin users."""
    def decorated(*args, **kwargs):
        return f(*args, **kwargs)
    return decorated

@app.route('/api/admin/users', methods=['GET'])
@login_required
@admin_required
def list_all_users():
    """List all users (admin only)."""
    users = User.query.all()
    return jsonify([u.to_dict() for u in users])

@app.route('/api/admin/users/<int:user_id>/disable', methods=['POST'])
@login_required
@admin_required
def disable_user(user_id):
    user = User.query.get_or_404(user_id)
    user.is_active = False
    db.session.commit()
    return jsonify({"status": "user disabled"})`,
    vulnerableLine: 10,
    options: [
      { text: "Authorization Bypass (admin_required does nothing)", correct: true },
      { text: "Missing CSRF Protection", correct: false },
      { text: "SQL Injection", correct: false },
      { text: "No vulnerability present", correct: false }
    ],
    explanation: "The admin_required decorator is a no-op — it wraps the function but never checks if the user is an admin. It just calls and returns f(*args, **kwargs) without any role validation. Any logged-in user can access admin endpoints, list all users, and disable accounts.",
    inputTrace: "Any authenticated request → admin_required (no check) → function executes — the decorator provides no actual authorization",
    trap: "The decorator is NAMED admin_required and is APPLIED to the routes. The structure looks correct: @login_required then @admin_required. Reading the route declarations, everything looks properly protected. You have to read the decorator's implementation to see it does nothing.",
    fix: `from functools import wraps
from flask_login import current_user

def admin_required(f):
    @wraps(f)
    def decorated(*args, **kwargs):
        if not current_user.is_authenticated or current_user.role != 'admin':
            abort(403)
        return f(*args, **kwargs)
    return decorated`,
    filename: "admin_api",
    impact: `<div class="impact-highlight"><strong>Exploitability:</strong> High. Attacker calls the endpoint directly, bypassing UI-only restrictions. <strong>Business impact:</strong> Privilege escalation — regular users performing admin actions, accessing restricted data, or modifying system configuration. Can cascade into full application compromise.</div>`,
    prevention: `<div class="prevention-item"><strong>Test:</strong> Call every API endpoint with an unprivileged token and verify 403. Test horizontal (same role, different user) and vertical (lower role) access.</div><div class="prevention-item"><strong>Prevention at scale:</strong> Default-deny authorization middleware. Route-level permission decorators. Automated endpoint inventory + auth coverage reports in CI.</div>`,
  },

  // ============================================================
];
