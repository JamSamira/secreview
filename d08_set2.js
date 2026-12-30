const CHALLENGES_D08_SET2 = [
  {
    id: "d08_08",
    day: 8,
    order: 8,
    title: "File Upload with Duplicate Check",
    language: "python",
    difficulty: 2,
    category: "race-condition",
    code: `import os
from flask import Flask, request, jsonify
from werkzeug.utils import secure_filename

app = Flask(__name__)
UPLOAD_DIR = '/var/uploads'

@app.route('/api/files/upload', methods=['POST'])
def upload_file():
    file = request.files['file']
    filename = secure_filename(file.filename)
    filepath = os.path.join(UPLOAD_DIR, filename)

    if os.path.exists(filepath):
        return jsonify({"error": "File already exists"}), 409

    file.save(filepath)
    os.chmod(filepath, 0o644)

    return jsonify({"uploaded": True, "path": filename})`,
    vulnerableLine: 14,
    options: [
      { text: "TOCTOU race condition between exists check and file.save", correct: true },
      { text: "Path Traversal via filename manipulation", correct: false },
      { text: "Insecure file permissions after upload", correct: false },
      { text: "Missing file type validation", correct: false }
    ],
    explanation: "There is a Time-of-Check to Time-of-Use (TOCTOU) gap between os.path.exists() and file.save(). Two concurrent requests with the same filename can both pass the existence check before either writes. If the file is a symlink planted between check and save, the attacker can overwrite arbitrary files.",
    inputTrace: "request.files → os.path.exists(filepath) [check] → gap → file.save(filepath) [use] — another process can create a symlink at filepath in the gap",
    trap: "secure_filename() makes the path look safe, and the existence check appears to handle duplicates. But the gap between check and use is exploitable: an attacker racing uploads, or a local attacker creating symlinks, can bypass the check.",
    fix: `import os
import tempfile
from flask import Flask, request, jsonify
from werkzeug.utils import secure_filename

app = Flask(__name__)
UPLOAD_DIR = '/var/uploads'

@app.route('/api/files/upload', methods=['POST'])
def upload_file():
    file = request.files['file']
    filename = secure_filename(file.filename)
    filepath = os.path.join(UPLOAD_DIR, filename)

    try:
        fd = os.open(filepath, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o644)
        with os.fdopen(fd, 'wb') as f:
            file.save(f)
    except FileExistsError:
        return jsonify({"error": "File already exists"}), 409

    return jsonify({"uploaded": True, "path": filename})`,
    filename: "file_upload",
    impact: `<div class="impact-highlight"><strong>Exploitability:</strong> Medium — requires precise timing or a local attacker. Symlink attacks can overwrite config files or plant web shells. <strong>Business impact:</strong> Arbitrary file overwrite on the server, potential RCE via overwriting application code or config.</div>`,
    prevention: `<div class="prevention-item"><strong>Test:</strong> Send two concurrent upload requests with the same filename and verify only one succeeds.</div><div class="prevention-item"><strong>Prevention at scale:</strong> Use O_CREAT | O_EXCL flags for atomic create-or-fail. Alternatively, use tempfile.mkstemp() and rename. Never use check-then-act patterns for file operations.</div>`,
  },

  {
    id: "d08_09",
    day: 8,
    order: 9,
    title: "Wallet Transfer Endpoint",
    language: "javascript",
    difficulty: 1,
    category: "double-spend",
    code: `const express = require('express');
const db = require('./db');
const router = express.Router();

router.post('/api/wallet/transfer', auth, async (req, res) => {
  const { toUserId, amount } = req.body;
  const fromUserId = req.user.id;

  const sender = await db.query(
    'SELECT balance FROM wallets WHERE user_id = $1', [fromUserId]
  );

  if (sender.rows[0].balance < amount) {
    return res.status(400).json({ error: 'Insufficient funds' });
  }

  await db.query(
    'UPDATE wallets SET balance = balance - $1 WHERE user_id = $2',
    [amount, fromUserId]
  );
  await db.query(
    'UPDATE wallets SET balance = balance + $1 WHERE user_id = $2',
    [amount, toUserId]
  );

  res.json({ success: true, transferred: amount });
});

module.exports = router;`,
    vulnerableLine: 9,
    options: [
      { text: "Double-spend race condition — balance check is not atomic with the deduction", correct: true },
      { text: "Missing input validation on transfer amount", correct: false },
      { text: "SQL Injection via parameterized queries", correct: false },
      { text: "No vulnerability — balance is checked before transfer", correct: false }
    ],
    explanation: "The balance SELECT and the UPDATE are separate queries without a transaction or row lock. Two concurrent transfers can both read the same balance, both pass the check, and both deduct — spending the balance twice. With $100, two simultaneous $80 transfers both succeed, creating $60 from nothing.",
    inputTrace: "Two concurrent POST requests → both SELECT balance (see $100) → both pass check → both UPDATE → balance goes to -$60",
    trap: "The balance check looks correct for a single request. The parameterized queries prevent SQL injection. But financial operations must be atomic — checking and deducting in separate queries opens a classic double-spend window.",
    fix: `router.post('/api/wallet/transfer', auth, async (req, res) => {
  const { toUserId, amount } = req.body;
  const fromUserId = req.user.id;

  if (!amount || amount <= 0) {
    return res.status(400).json({ error: 'Invalid amount' });
  }

  const client = await db.pool.connect();
  try {
    await client.query('BEGIN');

    // SELECT FOR UPDATE locks the row until commit
    const sender = await client.query(
      'SELECT balance FROM wallets WHERE user_id = $1 FOR UPDATE',
      [fromUserId]
    );

    if (sender.rows[0].balance < amount) {
      await client.query('ROLLBACK');
      return res.status(400).json({ error: 'Insufficient funds' });
    }

    await client.query(
      'UPDATE wallets SET balance = balance - $1 WHERE user_id = $2',
      [amount, fromUserId]
    );
    await client.query(
      'UPDATE wallets SET balance = balance + $1 WHERE user_id = $2',
      [amount, toUserId]
    );

    await client.query('COMMIT');
    res.json({ success: true, transferred: amount });
  } catch (err) {
    await client.query('ROLLBACK');
    res.status(500).json({ error: 'Transfer failed' });
  } finally {
    client.release();
  }
});`,
    filename: "wallet_transfer",
    impact: `<div class="impact-highlight"><strong>Exploitability:</strong> High — send multiple concurrent requests with a simple script. Works reliably under load. <strong>Business impact:</strong> Direct financial loss. Users can drain wallets to negative balances, creating money from nothing.</div>`,
    prevention: `<div class="prevention-item"><strong>Test:</strong> Send 10 concurrent $90 transfers from a $100 wallet and verify only one succeeds.</div><div class="prevention-item"><strong>Prevention at scale:</strong> Wrap financial operations in a database transaction with SELECT FOR UPDATE to lock the row. Alternatively, use an optimistic locking pattern with version checks. Add a database CHECK constraint: balance >= 0.</div>`,
  },

  {
    id: "d08_10",
    day: 8,
    order: 10,
    title: "Promo Code Redemption",
    language: "ruby",
    difficulty: 1,
    category: "coupon-reuse",
    code: `class PromotionsController < ApplicationController
  before_action :authenticate_user!

  def redeem
    code = params[:promo_code]
    promo = Promotion.find_by(code: code)

    return render json: { error: 'Invalid code' }, status: :not_found unless promo
    return render json: { error: 'Expired' }, status: :gone if promo.expired?

    redemption = Redemption.find_by(user: current_user, promotion: promo)
    return render json: { error: 'Already redeemed' }, status: :conflict if redemption

    current_user.update!(credits: current_user.credits + promo.credit_amount)
    Redemption.create!(user: current_user, promotion: promo)

    render json: { credits: current_user.credits, added: promo.credit_amount }
  end
end`,
    vulnerableLine: 10,
    options: [
      { text: "Race condition allows multiple redemptions — check and create are not atomic", correct: true },
      { text: "No vulnerability — redemption record prevents reuse", correct: false },
      { text: "Insecure Direct Object Reference on promotion lookup", correct: false },
      { text: "Missing rate limiting on redemption attempts", correct: false }
    ],
    explanation: "The redemption check (find_by) and the credit grant + record creation are separate operations. Two concurrent requests both find no Redemption record, both pass the check, both add credits, and both create Redemption records. The user gets double (or more) credits.",
    inputTrace: "Two concurrent POST requests → both Redemption.find_by returns nil → both pass check → both update credits → both create Redemption rows",
    trap: "The code checks for existing redemptions and creates a record after, which looks like proper one-time-use logic. But without a transaction and lock, concurrent requests bypass the check. The Redemption record is created after the credits are already applied.",
    fix: `class PromotionsController < ApplicationController
  before_action :authenticate_user!

  def redeem
    code = params[:promo_code]
    promo = Promotion.find_by(code: code)

    return render json: { error: 'Invalid code' }, status: :not_found unless promo
    return render json: { error: 'Expired' }, status: :gone if promo.expired?

    ActiveRecord::Base.transaction do
      # Unique constraint on [user_id, promotion_id] prevents double-create
      redemption = Redemption.create!(user: current_user, promotion: promo)
      current_user.with_lock do
        current_user.update!(credits: current_user.credits + promo.credit_amount)
      end
    end

    render json: { credits: current_user.reload.credits, added: promo.credit_amount }
  rescue ActiveRecord::RecordNotUnique
    render json: { error: 'Already redeemed' }, status: :conflict
  end
end`,
    filename: "promotions_controller",
    impact: `<div class="impact-highlight"><strong>Exploitability:</strong> High — a simple script sending 20 concurrent requests can redeem a code 20 times. <strong>Business impact:</strong> Direct financial loss through unlimited promo credit multiplication. A $10 code becomes $200 in seconds.</div>`,
    prevention: `<div class="prevention-item"><strong>Test:</strong> Send 10 concurrent redemption requests for the same code and user; verify exactly one succeeds.</div><div class="prevention-item"><strong>Prevention at scale:</strong> Add a unique database constraint on [user_id, promotion_id]. Create the redemption record first (inside a transaction) so the constraint catches duplicates. Apply credits only after the record is committed.</div>`,
  },

  {
    id: "d08_11",
    day: 8,
    order: 11,
    title: "Inventory Reservation System",
    language: "python",
    difficulty: 2,
    category: "inventory-oversell",
    code: `from flask import Flask, request, jsonify
from models import db, Product, Order

app = Flask(__name__)

@app.route('/api/orders', methods=['POST'])
@login_required
def create_order():
    product_id = request.json['product_id']
    quantity = request.json['quantity']

    product = Product.query.get(product_id)
    if not product:
        return jsonify({"error": "Product not found"}), 404

    if product.stock < quantity:
        return jsonify({"error": "Insufficient stock"}), 400

    order = Order(
        user_id=current_user.id,
        product_id=product_id,
        quantity=quantity,
        total=product.price * quantity
    )
    db.session.add(order)

    product.stock -= quantity
    db.session.commit()

    return jsonify({"order_id": order.id, "total": order.total})`,
    vulnerableLine: 16,
    options: [
      { text: "Race condition allows overselling — stock check and decrement are not atomic", correct: true },
      { text: "Missing input validation on quantity allows negative values", correct: false },
      { text: "No vulnerability — stock is checked and decremented in the same request", correct: false },
      { text: "SQL Injection via product_id parameter", correct: false }
    ],
    explanation: "The stock check reads the current value, then a separate UPDATE decrements it. Two concurrent orders for the last item both read stock=1, both pass the check, and both decrement — resulting in stock=-1. This is the classic inventory oversell race condition.",
    inputTrace: "Two concurrent POST requests → both read product.stock=1 → both pass stock >= quantity → both decrement → stock becomes -1",
    trap: "The stock check and decrement appear to be in the same request and even the same transaction. But SQLAlchemy's default isolation level allows both transactions to read the stale value. The ORM's in-memory update (product.stock -= quantity) doesn't lock the row.",
    fix: `from sqlalchemy import text

@app.route('/api/orders', methods=['POST'])
@login_required
def create_order():
    product_id = request.json['product_id']
    quantity = request.json['quantity']

    if not isinstance(quantity, int) or quantity <= 0:
        return jsonify({"error": "Invalid quantity"}), 400

    # Atomic decrement with check — returns 0 rows if stock insufficient
    result = db.session.execute(
        text('''
            UPDATE products SET stock = stock - :qty
            WHERE id = :pid AND stock >= :qty
            RETURNING stock
        '''),
        {"qty": quantity, "pid": product_id}
    )
    row = result.fetchone()

    if not row:
        db.session.rollback()
        return jsonify({"error": "Insufficient stock"}), 400

    order = Order(
        user_id=current_user.id,
        product_id=product_id,
        quantity=quantity,
        total=Product.query.get(product_id).price * quantity
    )
    db.session.add(order)
    db.session.commit()

    return jsonify({"order_id": order.id, "total": order.total})`,
    filename: "order_service",
    impact: `<div class="impact-highlight"><strong>Exploitability:</strong> High — automated bots can oversell limited inventory in milliseconds. <strong>Business impact:</strong> Overselling leads to order cancellations, customer compensation, and reputational damage. For high-value items (concert tickets, limited editions), financial loss can be significant.</div>`,
    prevention: `<div class="prevention-item"><strong>Test:</strong> With stock=1, send 10 concurrent order requests and verify only one succeeds.</div><div class="prevention-item"><strong>Prevention at scale:</strong> Use atomic UPDATE with WHERE stock >= quantity instead of read-then-write. Add a database CHECK constraint (stock >= 0). For high-contention items, use a reservation queue or distributed lock.</div>`,
  },

  {
    id: "d08_12",
    day: 8,
    order: 12,
    title: "Order Status Machine",
    language: "javascript",
    difficulty: 2,
    category: "state-machine-bypass",
    code: `const express = require('express');
const db = require('./db');
const router = express.Router();

const TRANSITIONS = {
  pending: ['confirmed', 'cancelled'],
  confirmed: ['shipped', 'cancelled'],
  shipped: ['delivered'],
  delivered: ['refund_requested'],
  refund_requested: ['refunded', 'refund_denied'],
};

router.patch('/api/orders/:id/status', auth, async (req, res) => {
  const { status: newStatus } = req.body;
  const order = await db.query(
    'SELECT * FROM orders WHERE id = $1 AND user_id = $2',
    [req.params.id, req.user.id]
  );

  if (!order.rows[0]) return res.status(404).json({ error: 'Not found' });

  const currentStatus = order.rows[0].status;
  const allowed = TRANSITIONS[currentStatus] || [];

  if (!allowed.includes(newStatus)) {
    return res.status(400).json({ error: 'Invalid transition' });
  }

  await db.query('UPDATE orders SET status = $1 WHERE id = $2', [newStatus, req.params.id]);

  if (newStatus === 'refunded') {
    await db.query(
      'UPDATE wallets SET balance = balance + $1 WHERE user_id = $2',
      [order.rows[0].total, req.user.id]
    );
  }

  res.json({ status: newStatus });
});

module.exports = router;`,
    vulnerableLine: 16,
    options: [
      { text: "Race condition allows double refund — status read and update are not atomic", correct: true },
      { text: "No vulnerability — the state machine properly validates transitions", correct: false },
      { text: "IDOR — users can update other users' orders", correct: false },
      { text: "Missing admin-only restriction on refund status", correct: false }
    ],
    explanation: "The state machine logic is correct but not atomic. Two concurrent requests to transition refund_requested → refunded both read the current status as refund_requested, both pass the transition check, and both execute the refund — doubling the refund amount. The SELECT and UPDATE have no lock between them.",
    inputTrace: "Two concurrent PATCH requests → both SELECT status='refund_requested' → both pass transition check → both UPDATE to 'refunded' → both add balance",
    trap: "The state machine with valid transitions looks well-designed. The check prevents going from pending to refunded directly. But the race window between reading the current status and updating it means the same transition can execute twice.",
    fix: `router.patch('/api/orders/:id/status', auth, async (req, res) => {
  const { status: newStatus } = req.body;
  const client = await db.pool.connect();

  try {
    await client.query('BEGIN');

    const order = await client.query(
      'SELECT * FROM orders WHERE id = $1 AND user_id = $2 FOR UPDATE',
      [req.params.id, req.user.id]
    );

    if (!order.rows[0]) {
      await client.query('ROLLBACK');
      return res.status(404).json({ error: 'Not found' });
    }

    const currentStatus = order.rows[0].status;
    const allowed = TRANSITIONS[currentStatus] || [];

    if (!allowed.includes(newStatus)) {
      await client.query('ROLLBACK');
      return res.status(400).json({ error: 'Invalid transition' });
    }

    await client.query(
      'UPDATE orders SET status = $1 WHERE id = $2',
      [newStatus, req.params.id]
    );

    if (newStatus === 'refunded') {
      await client.query(
        'UPDATE wallets SET balance = balance + $1 WHERE user_id = $2',
        [order.rows[0].total, req.user.id]
      );
    }

    await client.query('COMMIT');
    res.json({ status: newStatus });
  } catch (err) {
    await client.query('ROLLBACK');
    res.status(500).json({ error: 'Update failed' });
  } finally {
    client.release();
  }
});`,
    filename: "order_status",
    impact: `<div class="impact-highlight"><strong>Exploitability:</strong> High — automated concurrent requests reliably trigger double refunds. <strong>Business impact:</strong> Direct financial loss via double refund. For high-value orders, a single exploit can cost thousands.</div>`,
    prevention: `<div class="prevention-item"><strong>Test:</strong> With an order in refund_requested status, send 10 concurrent status updates to 'refunded' and verify the wallet balance increases only once.</div><div class="prevention-item"><strong>Prevention at scale:</strong> Use SELECT FOR UPDATE inside a transaction for all state machine transitions. Add an idempotency key to refund operations. Consider an optimistic locking column (version number checked in the UPDATE WHERE clause).</div>`,
  },

  {
    id: "d08_13",
    day: 8,
    order: 13,
    title: "Voting System",
    language: "ruby",
    difficulty: 1,
    category: "race-condition",
    code: `class VotesController < ApplicationController
  before_action :authenticate_user!

  def create
    poll = Poll.find(params[:poll_id])
    option = poll.options.find(params[:option_id])

    existing = Vote.find_by(user: current_user, poll: poll)
    if existing
      return render json: { error: 'Already voted' }, status: :conflict
    end

    Vote.create!(user: current_user, poll: poll, option: option)
    option.update!(vote_count: option.vote_count + 1)

    render json: {
      voted: true,
      option: option.name,
      count: option.vote_count
    }
  end
end`,
    vulnerableLine: 7,
    options: [
      { text: "Race condition allows multiple votes — check and create are not atomic", correct: true },
      { text: "IDOR — users can vote in polls they don't have access to", correct: false },
      { text: "No vulnerability — the existing vote check prevents duplicates", correct: false },
      { text: "Mass Assignment on the Vote model", correct: false }
    ],
    explanation: "The vote existence check and vote creation are separate operations. Rapid concurrent requests all pass the find_by check (all see no existing vote), and all create Vote records. Additionally, vote_count is read and written non-atomically, so concurrent increments can lose counts.",
    inputTrace: "Multiple concurrent POST requests → all Vote.find_by returns nil → all pass check → all create Vote + increment count",
    trap: "The pattern of check-then-create looks correct. The developer even increments the counter after creating the record. But both operations are non-atomic, allowing vote stuffing via concurrency.",
    fix: `class VotesController < ApplicationController
  before_action :authenticate_user!

  def create
    poll = Poll.find(params[:poll_id])
    option = poll.options.find(params[:option_id])

    ActiveRecord::Base.transaction do
      Vote.create!(user: current_user, poll: poll, option: option)
      # Atomic increment avoids lost-update on the counter
      PollOption.where(id: option.id).update_all('vote_count = vote_count + 1')
    end

    render json: {
      voted: true,
      option: option.name,
      count: option.reload.vote_count
    }
  rescue ActiveRecord::RecordNotUnique
    render json: { error: 'Already voted' }, status: :conflict
  end
end

# Migration: add_index :votes, [:user_id, :poll_id], unique: true`,
    filename: "votes_controller",
    impact: `<div class="impact-highlight"><strong>Exploitability:</strong> High — a script sending 50 concurrent votes can stuff a poll trivially. <strong>Business impact:</strong> Manipulated poll results, undermined trust in the voting system. For governance or feature-priority votes, this can drive wrong business decisions.</div>`,
    prevention: `<div class="prevention-item"><strong>Test:</strong> Send 20 concurrent vote requests for the same user and poll; verify exactly one Vote record exists.</div><div class="prevention-item"><strong>Prevention at scale:</strong> Add a unique database constraint on [user_id, poll_id]. Use atomic SQL increments (update_all with SQL expression) instead of read-modify-write. Catch RecordNotUnique instead of pre-checking.</div>`,
  },

  {
    id: "d08_14",
    day: 8,
    order: 14,
    title: "Gift Card Activation",
    language: "python",
    difficulty: 2,
    category: "business-logic",
    code: `from flask import Flask, request, jsonify
from models import db, GiftCard, UserAccount

app = Flask(__name__)

@app.route('/api/giftcards/activate', methods=['POST'])
@login_required
def activate_gift_card():
    code = request.json.get('code')
    card = GiftCard.query.filter_by(code=code).first()

    if not card:
        return jsonify({"error": "Invalid code"}), 404

    if card.status != 'active':
        return jsonify({"error": "Card not active"}), 400

    if card.balance <= 0:
        return jsonify({"error": "Card has no balance"}), 400

    account = UserAccount.query.filter_by(user_id=current_user.id).first()
    account.balance += card.balance
    card.balance = 0
    card.status = 'redeemed'
    card.redeemed_by = current_user.id

    db.session.commit()
    return jsonify({"credited": True, "new_balance": account.balance})`,
    vulnerableLine: 20,
    options: [
      { text: "Race condition — card balance can be credited to multiple accounts simultaneously", correct: true },
      { text: "No vulnerability — card status is set to redeemed after use", correct: false },
      { text: "Missing CSRF protection on the activation endpoint", correct: false },
      { text: "Brute force risk on gift card codes", correct: false }
    ],
    explanation: "The card read, balance check, credit, and status update are not protected by a row lock. Two users (or the same user in two requests) activating the same card simultaneously both read status='active' and balance > 0, both credit their accounts, and both set balance=0. The last commit wins for the card, but both accounts keep the credits.",
    inputTrace: "Two concurrent POST requests with same code → both read card.status='active', card.balance=$100 → both credit account → both set card.balance=0 → $200 credited from a $100 card",
    trap: "The code looks thorough — it checks status, checks balance, zeros the card, and marks it redeemed. But all of this happens in a read-modify-write cycle without row locking, so concurrent requests duplicate the credit.",
    fix: `from sqlalchemy import text

@app.route('/api/giftcards/activate', methods=['POST'])
@login_required
def activate_gift_card():
    code = request.json.get('code')

    # Atomic: claim the card in one statement
    result = db.session.execute(
        text('''
            UPDATE gift_cards
            SET status = 'redeemed',
                redeemed_by = :user_id,
                balance = 0
            WHERE code = :code
              AND status = 'active'
              AND balance > 0
            RETURNING balance
        '''),
        {"code": code, "user_id": current_user.id}
    )
    row = result.fetchone()

    if not row:
        db.session.rollback()
        return jsonify({"error": "Card invalid, already redeemed, or empty"}), 400

    credited_amount = row[0]
    db.session.execute(
        text('UPDATE user_accounts SET balance = balance + :amt WHERE user_id = :uid'),
        {"amt": credited_amount, "uid": current_user.id}
    )
    db.session.commit()

    return jsonify({"credited": True, "amount": credited_amount})`,
    filename: "giftcard_service",
    impact: `<div class="impact-highlight"><strong>Exploitability:</strong> High — automated concurrent activation reliably doubles the credit. <strong>Business impact:</strong> Direct financial loss. A $500 gift card activated 10 times yields $5,000 in fraudulent credits.</div>`,
    prevention: `<div class="prevention-item"><strong>Test:</strong> Send 10 concurrent activation requests for a $100 card and verify total credits added across all accounts equal exactly $100.</div><div class="prevention-item"><strong>Prevention at scale:</strong> Use an atomic UPDATE with WHERE conditions (status='active' AND balance > 0) that doubles as the check and the mutation. The first request claims the card; subsequent ones get zero rows affected. Add an idempotency key to the API.</div>`,
  },
];
