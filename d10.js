const CHALLENGES_D10 = [
  // Day 10: Race Conditions & Logic Bugs
  // ============================================================

  {
    id: "d10_01",
    day: 10,
    order: 1,
    title: "Coupon Redemption",
    language: "python",
    difficulty: 3,
    category: "race-condition",
    code: `from flask import Flask, request, jsonify
from models import db, Coupon, Order

app = Flask(__name__)

@app.route("/api/coupons/redeem", methods=["POST"])
def redeem_coupon():
    code = request.json.get("code")
    order_id = request.json.get("order_id")

    coupon = Coupon.query.filter_by(code=code).first()
    if not coupon:
        return jsonify({"error": "Invalid coupon"}), 404

    if coupon.used:
        return jsonify({"error": "Coupon already used"}), 409

    order = Order.query.get(order_id)
    if not order:
        return jsonify({"error": "Order not found"}), 404

    # Apply discount
    order.total -= coupon.discount_amount
    order.coupon_id = coupon.id
    coupon.used = True

    db.session.commit()
    return jsonify({"new_total": order.total})`,
    vulnerableLine: 16,
    options: [
      { text: "Race Condition (Double-Spend)", correct: true },
      { text: "Insecure Direct Object Reference", correct: false },
      { text: "Business Logic Flaw", correct: false },
      { text: "No vulnerability present", correct: false }
    ],
    explanation: "There's a Time-of-Check-Time-of-Use (TOCTOU) race between checking coupon.used (line 16) and setting coupon.used = True (line 24). Two concurrent requests with the same coupon code will both see used=False, both apply the discount, and both set used=True — the coupon is redeemed twice.",
    inputTrace: "Two concurrent requests → both read coupon.used=False → both apply discount → both write coupon.used=True — no locking between check and update",
    trap: "The code looks correct in a single-threaded mental model: check if used, apply if not, mark as used. The logic is right, but it assumes no other request is running the same code at the same time. With concurrent web requests, this is a classic double-spend vulnerability.",
    fix: `@app.route("/api/coupons/redeem", methods=["POST"])
def redeem_coupon():
    code = request.json.get("code")
    order_id = request.json.get("order_id")

    # Use SELECT ... FOR UPDATE to lock the row
    coupon = Coupon.query.filter_by(code=code).with_for_update().first()
    if not coupon:
        return jsonify({"error": "Invalid coupon"}), 404

    if coupon.used:
        return jsonify({"error": "Coupon already used"}), 409

    order = Order.query.get(order_id)
    if not order:
        return jsonify({"error": "Order not found"}), 404

    order.total -= coupon.discount_amount
    order.coupon_id = coupon.id
    coupon.used = True

    db.session.commit()
    return jsonify({"new_total": order.total})`,
    filename: "coupon_redeem",
    impact: `<div class="impact-highlight"><strong>Exploitability:</strong> Medium. Requires precise timing, but tools like Turbo Intruder and race-the-web automate it. <strong>Business impact:</strong> Double-spending, inventory manipulation, bonus abuse, privilege escalation during role changes. Financial applications are prime targets.</div>`,
    prevention: `<div class="prevention-item"><strong>Test:</strong> Send 10-50 concurrent identical requests (Turbo Intruder, threading). Verify the operation only succeeds once (idempotency).</div><div class="prevention-item"><strong>Prevention at scale:</strong> Database-level constraints (UNIQUE, CHECK). SELECT FOR UPDATE or advisory locks. Idempotency keys for financial operations. Optimistic locking with version columns.</div>`,
  },

  {
    id: "d10_02",
    day: 10,
    order: 2,
    title: "Transfer Funds",
    language: "ruby",
    difficulty: 4,
    category: "race-condition",
    code: `class TransfersController < ApplicationController
  before_action :authenticate_user!

  def create
    amount = params[:amount].to_d
    recipient_id = params[:recipient_id]

    sender = current_user.account
    recipient = Account.find(recipient_id)

    if amount <= 0
      return render json: { error: "Invalid amount" }, status: :unprocessable_entity
    end

    if sender.balance < amount
      return render json: { error: "Insufficient funds" }, status: :unprocessable_entity
    end

    ActiveRecord::Base.transaction do
      sender.update!(balance: sender.balance - amount)
      recipient.update!(balance: recipient.balance + amount)

      Transfer.create!(
        sender: sender,
        recipient: recipient,
        amount: amount
      )
    end

    render json: { balance: sender.reload.balance }
  end
end`,
    vulnerableLine: 15,
    options: [
      { text: "Race Condition (Double-Spend)", correct: true },
      { text: "SQL Injection", correct: false },
      { text: "Insecure Direct Object Reference", correct: false },
      { text: "No vulnerability present", correct: false }
    ],
    explanation: "The balance check on line 15 reads the balance outside the transaction. Two concurrent transfers can both read a sufficient balance, then both debit the account inside their respective transactions. Even though the updates are wrapped in a transaction, the check happens before it. Using sender.balance - amount is also vulnerable to stale reads.",
    inputTrace: "sender.balance read → compared to amount → transaction starts → sender.balance - amount written — the read and the write are not atomic; another request can interleave between them",
    trap: "The code has a transaction block, which looks like it protects against concurrency issues. But the balance CHECK is outside the transaction, and the UPDATE uses the in-memory balance value (sender.balance) rather than a database-level atomic operation. The transaction only guarantees the two updates are committed together, not that the balance check was current.",
    fix: `def create
    amount = params[:amount].to_d
    recipient_id = params[:recipient_id]

    if amount <= 0
      return render json: { error: "Invalid amount" }, status: :unprocessable_entity
    end

    ActiveRecord::Base.transaction do
      # Lock the row for the duration of the transaction
      sender = current_user.account.lock!
      recipient = Account.lock.find(recipient_id)

      if sender.balance < amount
        return render json: { error: "Insufficient funds" }, status: :unprocessable_entity
      end

      sender.update!(balance: sender.balance - amount)
      recipient.update!(balance: recipient.balance + amount)

      Transfer.create!(sender: sender, recipient: recipient, amount: amount)
    end

    render json: { balance: current_user.account.reload.balance }
  end`,
    filename: "transfers_controller",
    impact: `<div class="impact-highlight"><strong>Exploitability:</strong> Medium. Requires precise timing, but tools like Turbo Intruder and race-the-web automate it. <strong>Business impact:</strong> Double-spending, inventory manipulation, bonus abuse, privilege escalation during role changes. Financial applications are prime targets.</div>`,
    prevention: `<div class="prevention-item"><strong>Test:</strong> Send 10-50 concurrent identical requests (Turbo Intruder, threading). Verify the operation only succeeds once (idempotency).</div><div class="prevention-item"><strong>Prevention at scale:</strong> Database-level constraints (UNIQUE, CHECK). SELECT FOR UPDATE or advisory locks. Idempotency keys for financial operations. Optimistic locking with version columns.</div>`,
  },

  {
    id: "d10_03",
    day: 10,
    order: 3,
    title: "Vote Counter",
    language: "javascript",
    difficulty: 3,
    category: "race-condition",
    code: `const express = require('express');
const router = express.Router();
const db = require('../db');

router.post('/api/polls/:pollId/vote', async (req, res) => {
  const { pollId } = req.params;
  const { optionId } = req.body;
  const userId = req.user.id;

  // Check if user already voted
  const existing = await db.query(
    'SELECT id FROM votes WHERE poll_id = $1 AND user_id = $2',
    [pollId, userId]
  );

  if (existing.rows.length > 0) {
    return res.status(409).json({ error: 'Already voted' });
  }

  // Record the vote
  await db.query(
    'INSERT INTO votes (poll_id, user_id, option_id) VALUES ($1, $2, $3)',
    [pollId, userId, optionId]
  );

  // Update the count
  await db.query(
    'UPDATE poll_options SET vote_count = vote_count + 1 WHERE id = $1',
    [optionId]
  );

  res.json({ status: 'voted' });
});

module.exports = router;`,
    vulnerableLine: 12,
    options: [
      { text: "Race Condition (Double-Vote)", correct: true },
      { text: "SQL Injection", correct: false },
      { text: "Broken Access Control", correct: false },
      { text: "No vulnerability present", correct: false }
    ],
    explanation: "The 'check if already voted' SELECT and the INSERT are separate queries with no transaction or locking. Two rapid requests from the same user can both pass the existence check (both see 0 rows) and both insert a vote. This is a classic TOCTOU race allowing multiple votes per user.",
    inputTrace: "Two concurrent requests → both SELECT returns 0 rows → both INSERT a vote → both UPDATE the count — no atomicity between the check and the insert",
    trap: "The parameterized queries prevent SQL injection, and the duplicate check logic is correct for a single-threaded model. But in a concurrent Node.js environment with async/await, multiple requests are processed interleaved, and there's no database-level uniqueness constraint to serve as a safety net.",
    fix: `// Add a UNIQUE constraint on (poll_id, user_id) in the database
// ALTER TABLE votes ADD CONSTRAINT unique_vote UNIQUE (poll_id, user_id);

router.post('/api/polls/:pollId/vote', async (req, res) => {
  const { pollId } = req.params;
  const { optionId } = req.body;
  const userId = req.user.id;

  try {
    await db.query('BEGIN');
    // INSERT with ON CONFLICT to handle race atomically
    const result = await db.query(
      \`INSERT INTO votes (poll_id, user_id, option_id)
       VALUES ($1, $2, $3)
       ON CONFLICT (poll_id, user_id) DO NOTHING
       RETURNING id\`,
      [pollId, userId, optionId]
    );

    if (result.rows.length === 0) {
      await db.query('ROLLBACK');
      return res.status(409).json({ error: 'Already voted' });
    }

    await db.query(
      'UPDATE poll_options SET vote_count = vote_count + 1 WHERE id = $1',
      [optionId]
    );
    await db.query('COMMIT');
    res.json({ status: 'voted' });
  } catch (err) {
    await db.query('ROLLBACK');
    throw err;
  }
});`,
    filename: "vote_router",
    impact: `<div class="impact-highlight"><strong>Exploitability:</strong> Medium. Requires precise timing, but tools like Turbo Intruder and race-the-web automate it. <strong>Business impact:</strong> Double-spending, inventory manipulation, bonus abuse, privilege escalation during role changes. Financial applications are prime targets.</div>`,
    prevention: `<div class="prevention-item"><strong>Test:</strong> Send 10-50 concurrent identical requests (Turbo Intruder, threading). Verify the operation only succeeds once (idempotency).</div><div class="prevention-item"><strong>Prevention at scale:</strong> Database-level constraints (UNIQUE, CHECK). SELECT FOR UPDATE or advisory locks. Idempotency keys for financial operations. Optimistic locking with version columns.</div>`,
  },

  {
    id: "d10_04",
    day: 10,
    order: 4,
    title: "Password Reset Flow",
    language: "python",
    difficulty: 4,
    category: "logic-bug",
    code: `import secrets
import time
from flask import Flask, request, jsonify
from models import db, User, PasswordResetToken

app = Flask(__name__)

@app.route("/api/auth/reset-password", methods=["POST"])
def reset_password():
    token_value = request.json.get("token")
    new_password = request.json.get("password")

    token = PasswordResetToken.query.filter_by(token=token_value).first()
    if not token:
        return jsonify({"error": "Invalid token"}), 400

    # Check expiration (1 hour)
    if time.time() - token.created_at.timestamp() > 3600:
        db.session.delete(token)
        db.session.commit()
        return jsonify({"error": "Token expired"}), 400

    user = User.query.get(token.user_id)
    user.password_hash = hash_password(new_password)
    db.session.commit()

    # Note: token is not deleted, so user can retry if something went wrong
    return jsonify({"status": "password_updated"})`,
    vulnerableLine: 28,
    options: [
      { text: "Business Logic Flaw (Token Reuse)", correct: true },
      { text: "Race Condition", correct: false },
      { text: "Broken Authentication", correct: false },
      { text: "Information Disclosure", correct: false }
    ],
    explanation: "The reset token is not deleted after a successful password reset. The comment even says this is intentional ('so user can retry'). But this means anyone who obtains the token (from email logs, URL history, or a compromised mail server) can reset the password again within the 1-hour window, even after the legitimate user has already changed it.",
    inputTrace: "token value → lookup → password changed → token NOT deleted — a used token remains valid for reuse within its expiry window",
    trap: "The developer left a helpful comment explaining why the token isn't deleted. The reasoning sounds considerate (let the user retry). But single-use tokens are a fundamental security property of password reset flows. A token that works more than once is a vulnerability, regardless of the developer's intent.",
    fix: `@app.route("/api/auth/reset-password", methods=["POST"])
def reset_password():
    token_value = request.json.get("token")
    new_password = request.json.get("password")

    token = PasswordResetToken.query.filter_by(token=token_value).first()
    if not token:
        return jsonify({"error": "Invalid token"}), 400

    if time.time() - token.created_at.timestamp() > 3600:
        db.session.delete(token)
        db.session.commit()
        return jsonify({"error": "Token expired"}), 400

    user = User.query.get(token.user_id)
    user.password_hash = hash_password(new_password)

    # Always delete the token after use — single-use is a security requirement
    db.session.delete(token)
    db.session.commit()

    return jsonify({"status": "password_updated"})`,
    filename: "password_reset",
    impact: `<div class="impact-highlight"><strong>Exploitability:</strong> Varies. Business logic flaws often require understanding the application flow. <strong>Business impact:</strong> Financial loss (negative quantities, price manipulation), privilege escalation, bypassing security controls. Harder to detect with scanners — requires manual review.</div>`,
    prevention: `<div class="prevention-item"><strong>Test:</strong> Test boundary conditions: zero, negative, maximum values. Test out-of-order operations. Test with expired/revoked entities.</div><div class="prevention-item"><strong>Prevention at scale:</strong> State machine validation (don't allow invalid transitions). Property-based testing for business rules. Code review focused on "what happens if" scenarios.</div>`,
  },

  {
    id: "d10_05",
    day: 10,
    order: 5,
    title: "Inventory Reservation",
    language: "javascript",
    difficulty: 4,
    category: "race-condition",
    code: `const express = require('express');
const router = express.Router();
const { Product, Reservation } = require('../models');

router.post('/api/products/:id/reserve', async (req, res) => {
  const { id } = req.params;
  const { quantity } = req.body;
  const userId = req.user.id;

  const product = await Product.findByPk(id);
  if (!product) {
    return res.status(404).json({ error: 'Product not found' });
  }

  const availableStock = product.stock - product.reserved;
  if (quantity > availableStock) {
    return res.status(409).json({ error: 'Insufficient stock' });
  }

  product.reserved += quantity;
  await product.save();

  const reservation = await Reservation.create({
    productId: id,
    userId,
    quantity,
    expiresAt: new Date(Date.now() + 15 * 60 * 1000)
  });

  res.json({ reservationId: reservation.id });
});

module.exports = router;`,
    vulnerableLine: 15,
    options: [
      { text: "Race Condition (Over-Reservation)", correct: true },
      { text: "Business Logic Flaw", correct: false },
      { text: "Insecure Direct Object Reference", correct: false },
      { text: "No vulnerability present", correct: false }
    ],
    explanation: "The stock check and the reservation update are not atomic. Multiple concurrent requests read the same available stock, all pass the check, and all increment the reserved count. If 10 units are available and 20 concurrent requests each try to reserve 1, all 20 may succeed — over-reserving the inventory.",
    inputTrace: "product.stock read → product.reserved read → availability check passes → product.reserved += quantity → save() — no row-level lock between the read and the write",
    trap: "The availability check is logically correct: available = stock - reserved. The code reads cleanly and handles the 404 case. But product.reserved += quantity uses the in-memory value from the initial read, not the current database value. By the time save() runs, another request may have already incremented reserved.",
    fix: `const { sequelize } = require('../models');

router.post('/api/products/:id/reserve', async (req, res) => {
  const { id } = req.params;
  const { quantity } = req.body;
  const userId = req.user.id;

  const result = await sequelize.transaction(async (t) => {
    // Lock the row for the duration of the transaction
    const product = await Product.findByPk(id, {
      lock: t.LOCK.UPDATE,
      transaction: t
    });
    if (!product) throw new Error('not_found');

    const available = product.stock - product.reserved;
    if (quantity > available) throw new Error('insufficient');

    product.reserved += quantity;
    await product.save({ transaction: t });

    return Reservation.create({
      productId: id, userId, quantity,
      expiresAt: new Date(Date.now() + 15 * 60 * 1000)
    }, { transaction: t });
  });

  res.json({ reservationId: result.id });
});`,
    filename: "reservation_router",
    impact: `<div class="impact-highlight"><strong>Exploitability:</strong> Medium. Requires precise timing, but tools like Turbo Intruder and race-the-web automate it. <strong>Business impact:</strong> Double-spending, inventory manipulation, bonus abuse, privilege escalation during role changes. Financial applications are prime targets.</div>`,
    prevention: `<div class="prevention-item"><strong>Test:</strong> Send 10-50 concurrent identical requests (Turbo Intruder, threading). Verify the operation only succeeds once (idempotency).</div><div class="prevention-item"><strong>Prevention at scale:</strong> Database-level constraints (UNIQUE, CHECK). SELECT FOR UPDATE or advisory locks. Idempotency keys for financial operations. Optimistic locking with version columns.</div>`,
  },

  {
    id: "d10_06",
    day: 10,
    order: 6,
    title: "Promo Code Application",
    language: "ruby",
    difficulty: 3,
    category: "logic-bug",
    code: `class CheckoutsController < ApplicationController
  before_action :authenticate_user!

  def apply_promo
    promo = PromoCode.find_by(code: params[:code])
    return render json: { error: "Invalid code" }, status: :not_found unless promo

    cart = current_user.cart
    return render json: { error: "Cart is empty" }, status: :bad_request if cart.items.empty?

    # Can't stack promos
    if cart.promo_code_id.present?
      return render json: { error: "Promo already applied" }, status: :conflict
    end

    discount = if promo.discount_type == "percentage"
      cart.subtotal * (promo.discount_value / 100.0)
    else
      promo.discount_value
    end

    cart.update!(
      promo_code_id: promo.id,
      discount_amount: discount,
      total: cart.subtotal - discount
    )

    render json: { total: cart.total, discount: cart.discount_amount }
  end
end`,
    vulnerableLine: 23,
    options: [
      { text: "Business Logic Flaw (Negative Total)", correct: true },
      { text: "Race Condition", correct: false },
      { text: "Mass Assignment", correct: false },
      { text: "No vulnerability present", correct: false }
    ],
    explanation: "There's no check that the discount doesn't exceed the cart subtotal. A fixed-value promo code for $50 on a $10 cart produces a negative total (total = 10 - 50 = -40). Depending on the payment integration, a negative charge might issue a refund or credit to the user. Even percentage codes above 100% would work.",
    inputTrace: "promo.discount_value → subtracted from cart.subtotal → cart.total can go negative — no floor/cap on the discount amount",
    trap: "The developer handled promo stacking, empty carts, and two discount types. The logic looks complete and well-structured. But there's no validation that the final total stays non-negative. The discount is computed and applied unconditionally.",
    fix: `discount = if promo.discount_type == "percentage"
      cart.subtotal * ([promo.discount_value, 100].min / 100.0)
    else
      promo.discount_value
    end

    # Cap discount at the cart subtotal
    discount = [discount, cart.subtotal].min

    cart.update!(
      promo_code_id: promo.id,
      discount_amount: discount,
      total: cart.subtotal - discount
    )`,
    filename: "checkouts_controller",
    impact: `<div class="impact-highlight"><strong>Exploitability:</strong> Varies. Business logic flaws often require understanding the application flow. <strong>Business impact:</strong> Financial loss (negative quantities, price manipulation), privilege escalation, bypassing security controls. Harder to detect with scanners — requires manual review.</div>`,
    prevention: `<div class="prevention-item"><strong>Test:</strong> Test boundary conditions: zero, negative, maximum values. Test out-of-order operations. Test with expired/revoked entities.</div><div class="prevention-item"><strong>Prevention at scale:</strong> State machine validation (don't allow invalid transitions). Property-based testing for business rules. Code review focused on "what happens if" scenarios.</div>`,
  },

  {
    id: "d10_07",
    day: 10,
    order: 7,
    title: "File Lock Check",
    language: "python",
    difficulty: 4,
    category: "race-condition",
    code: `import os
from flask import Flask, request, jsonify

app = Flask(__name__)
UPLOAD_DIR = "/var/app/uploads"

@app.route("/api/files/<file_id>/process", methods=["POST"])
def process_file(file_id):
    """Process an uploaded file if it's not currently locked."""
    filepath = os.path.join(UPLOAD_DIR, f"{file_id}.dat")
    lockpath = filepath + ".lock"

    if not os.path.exists(filepath):
        return jsonify({"error": "File not found"}), 404

    # Check if another process is working on this file
    if os.path.exists(lockpath):
        return jsonify({"error": "File is locked"}), 409

    # Create lock file
    with open(lockpath, "w") as f:
        f.write(str(os.getpid()))

    try:
        result = do_heavy_processing(filepath)
        return jsonify({"result": result})
    finally:
        os.unlink(lockpath)`,
    vulnerableLine: 18,
    options: [
      { text: "Race Condition (TOCTOU)", correct: true },
      { text: "Path Traversal", correct: false },
      { text: "Command Injection", correct: false },
      { text: "Denial of Service", correct: false }
    ],
    explanation: "There's a TOCTOU race between checking os.path.exists(lockpath) and creating the lock file. Two concurrent requests can both see the lock doesn't exist, both create it, and both proceed to process the file simultaneously. The lock file doesn't actually lock anything.",
    inputTrace: "Two concurrent requests → both os.path.exists(lockpath) returns False → both create lock file → both process the file — the filesystem check and file creation are not atomic",
    trap: "The code implements a sensible locking pattern: check lock, create lock, process, release lock. It even writes the PID for debugging and uses a finally block to clean up. But os.path.exists() + open() is not an atomic operation. The correct approach uses os.open with O_CREAT | O_EXCL, which atomically creates-or-fails.",
    fix: `import os, errno

@app.route("/api/files/<file_id>/process", methods=["POST"])
def process_file(file_id):
    filepath = os.path.join(UPLOAD_DIR, f"{file_id}.dat")
    lockpath = filepath + ".lock"

    if not os.path.exists(filepath):
        return jsonify({"error": "File not found"}), 404

    # Atomically create lock file — O_CREAT | O_EXCL fails if it exists
    try:
        fd = os.open(lockpath, os.O_CREAT | os.O_EXCL | os.O_WRONLY)
        os.write(fd, str(os.getpid()).encode())
        os.close(fd)
    except OSError as e:
        if e.errno == errno.EEXIST:
            return jsonify({"error": "File is locked"}), 409
        raise

    try:
        result = do_heavy_processing(filepath)
        return jsonify({"result": result})
    finally:
        os.unlink(lockpath)`,
    filename: "file_processor",
    impact: `<div class="impact-highlight"><strong>Exploitability:</strong> Medium. Requires precise timing, but tools like Turbo Intruder and race-the-web automate it. <strong>Business impact:</strong> Double-spending, inventory manipulation, bonus abuse, privilege escalation during role changes. Financial applications are prime targets.</div>`,
    prevention: `<div class="prevention-item"><strong>Test:</strong> Send 10-50 concurrent identical requests (Turbo Intruder, threading). Verify the operation only succeeds once (idempotency).</div><div class="prevention-item"><strong>Prevention at scale:</strong> Database-level constraints (UNIQUE, CHECK). SELECT FOR UPDATE or advisory locks. Idempotency keys for financial operations. Optimistic locking with version columns.</div>`,
  },

  // ============================================================
];
