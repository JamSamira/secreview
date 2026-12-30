const EXERCISE_03 = {
  id: 3,
  framework: 'django',
  title: 'Payment Webhook Handler',
  difficulty: 2,
  briefing: '<p>You are reviewing a Django payment service that receives Stripe webhooks to mark payments as completed. The webhook endpoint is exempt from normal authentication and CSRF protection. A scanner flagged the signature verification logic. Investigate whether an attacker could forge a webhook event.</p>',
  hasVuln: true,
  files: {
    'urls.py': {
      language: 'python',
      content: `from django.urls import path

from views import payments, webhook

urlpatterns = [
    # Customer-facing payment API
    path('api/payments/', payments.list_payments, name='payment-list'),
    path('api/payments/<int:payment_id>/', payments.payment_detail, name='payment-detail'),

    # Inbound events from Stripe
    path('webhooks/stripe/', webhook.stripe_webhook, name='stripe-webhook'),
]
`
    },
    'views/webhook.py': {
      language: 'python',
      content: `import json
import logging

from django.http import HttpResponse, HttpResponseBadRequest
from django.views.decorators.csrf import csrf_exempt
from django.views.decorators.http import require_POST

from models.payment import Payment
from utils.crypto import verify_signature

logger = logging.getLogger(__name__)


@csrf_exempt
@require_POST
def stripe_webhook(request):
    # Stripe cannot send a CSRF token, so authenticity comes from the signature
    if not verify_signature(request):
        logger.warning('Rejected webhook with invalid signature')
        return HttpResponse(status=401)

    try:
        event = json.loads(request.body)
    except json.JSONDecodeError:
        return HttpResponseBadRequest('Malformed payload')

    event_type = event.get('type')
    data = event.get('data', {}).get('object', {})

    if event_type == 'payment_intent.succeeded':
        Payment.objects.filter(stripe_id=data.get('id')).update(
            status=Payment.Status.COMPLETED
        )
    elif event_type == 'payment_intent.payment_failed':
        Payment.objects.filter(stripe_id=data.get('id')).update(
            status=Payment.Status.FAILED
        )
    else:
        logger.info('Ignoring event type %s', event_type)

    return HttpResponse(status=200)
`
    },
    'views/payments.py': {
      language: 'python',
      content: `from django.contrib.auth.decorators import login_required
from django.http import JsonResponse, Http404
from django.views.decorators.http import require_GET

from models.payment import Payment


@login_required
@require_GET
def list_payments(request):
    payments = Payment.objects.filter(user=request.user).order_by('-created_at')[:50]
    return JsonResponse({
        'payments': [
            {
                'id': p.id,
                'amount_cents': p.amount_cents,
                'currency': p.currency,
                'status': p.status,
            }
            for p in payments
        ]
    })


@login_required
@require_GET
def payment_detail(request, payment_id):
    try:
        payment = Payment.objects.get(id=payment_id, user=request.user)
    except Payment.DoesNotExist:
        raise Http404('Payment not found')

    return JsonResponse({
        'id': payment.id,
        'amount_cents': payment.amount_cents,
        'currency': payment.currency,
        'status': payment.status,
        'created_at': payment.created_at.isoformat(),
    })
`
    },
    'models/payment.py': {
      language: 'python',
      content: `from django.conf import settings
from django.db import models


class Payment(models.Model):
    class Status(models.TextChoices):
        PENDING = 'pending', 'Pending'
        COMPLETED = 'completed', 'Completed'
        FAILED = 'failed', 'Failed'
        REFUNDED = 'refunded', 'Refunded'

    user = models.ForeignKey(
        settings.AUTH_USER_MODEL,
        on_delete=models.PROTECT,
        related_name='payments',
    )
    stripe_id = models.CharField(max_length=64, unique=True)
    amount_cents = models.PositiveIntegerField()
    currency = models.CharField(max_length=3, default='cad')
    status = models.CharField(
        max_length=16,
        choices=Status.choices,
        default=Status.PENDING,
    )
    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)

    class Meta:
        indexes = [models.Index(fields=['stripe_id'])]

    def __str__(self):
        return f'Payment {self.stripe_id} ({self.status})'
`
    },
    'services/stripe_client.py': {
      language: 'python',
      content: `import stripe
from django.conf import settings

stripe.api_key = settings.STRIPE_API_KEY


def create_payment_intent(user, amount_cents, currency='cad'):
    """Create a PaymentIntent tied to the given user."""
    return stripe.PaymentIntent.create(
        amount=amount_cents,
        currency=currency,
        metadata={'user_id': str(user.id)},
        automatic_payment_methods={'enabled': True},
    )


def refund_payment(stripe_id, reason='requested_by_customer'):
    """Refund a payment in full."""
    return stripe.Refund.create(payment_intent=stripe_id, reason=reason)


def retrieve_payment_intent(stripe_id):
    return stripe.PaymentIntent.retrieve(stripe_id)
`
    },
    'middleware/auth.py': {
      language: 'python',
      content: `import jwt
from django.conf import settings
from django.http import JsonResponse

# Paths authenticated by other means (e.g. signed webhooks)
EXEMPT_PREFIXES = ('/webhooks/', '/health/')


class JWTAuthMiddleware:
    def __init__(self, get_response):
        self.get_response = get_response

    def __call__(self, request):
        if request.path.startswith(EXEMPT_PREFIXES):
            return self.get_response(request)

        header = request.META.get('HTTP_AUTHORIZATION', '')
        if not header.startswith('Bearer '):
            return JsonResponse({'error': 'Authentication required'}, status=401)

        token = header[len('Bearer '):]
        try:
            claims = jwt.decode(token, settings.JWT_SECRET, algorithms=['HS256'])
        except jwt.InvalidTokenError:
            return JsonResponse({'error': 'Invalid token'}, status=401)

        request.jwt_claims = claims
        return self.get_response(request)
`
    },
    'utils/crypto.py': {
      language: 'python',
      content: `import hashlib
import hmac
import time

from django.conf import settings

# Reject events older than five minutes to limit replay
TOLERANCE_SECONDS = 300


def verify_signature(request):
    """Validate the Stripe-Signature header against the raw request body."""
    header = request.META.get('HTTP_STRIPE_SIGNATURE', '')
    parts = dict(item.split('=', 1) for item in header.split(',') if '=' in item)

    timestamp = parts.get('t')
    provided = parts.get('v1')
    if not timestamp or not provided:
        return False

    if abs(time.time() - int(timestamp)) > TOLERANCE_SECONDS:
        return False

    signed_payload = timestamp.encode() + b'.' + request.body
    expected = hmac.new(
        settings.STRIPE_WEBHOOK_SECRET.encode(),
        signed_payload,
        hashlib.sha256,
    ).hexdigest()

    return expected == provided
`
    },
    'settings.py': {
      language: 'python',
      content: `import os
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent

SECRET_KEY = os.environ['DJANGO_SECRET_KEY']
DEBUG = os.environ.get('DJANGO_DEBUG', '0') == '1'
ALLOWED_HOSTS = os.environ.get('ALLOWED_HOSTS', '').split(',')

MIDDLEWARE = [
    'django.middleware.security.SecurityMiddleware',
    'django.middleware.csrf.CsrfViewMiddleware',
    'middleware.auth.JWTAuthMiddleware',
]

JWT_SECRET = os.environ['JWT_SECRET']

# Stripe credentials are injected by the secrets manager
STRIPE_API_KEY = os.environ['STRIPE_API_KEY']
STRIPE_WEBHOOK_SECRET = os.environ['STRIPE_WEBHOOK_SECRET']
`
    },
  },
  fileTree: [
    { name: 'middleware', type: 'dir', children: [
      { name: 'auth.py', type: 'file', language: 'python' }
    ]},
    { name: 'models', type: 'dir', children: [
      { name: 'payment.py', type: 'file', language: 'python' }
    ]},
    { name: 'services', type: 'dir', children: [
      { name: 'stripe_client.py', type: 'file', language: 'python' }
    ]},
    { name: 'utils', type: 'dir', children: [
      { name: 'crypto.py', type: 'file', language: 'python' }
    ]},
    { name: 'views', type: 'dir', children: [
      { name: 'payments.py', type: 'file', language: 'python' },
      { name: 'webhook.py', type: 'file', language: 'python' }
    ]},
    { name: 'settings.py', type: 'file', language: 'python' },
    { name: 'urls.py', type: 'file', language: 'python' }
  ],
  requiredFiles: [
    'views/webhook.py',
    'utils/crypto.py'
  ],
  optimalOrder: [
    'urls.py',
    'views/webhook.py',
    'utils/crypto.py',
    'middleware/auth.py'
  ],
  expertVerdict: 'Vulnerable',
  expertAnalysis: {
    summary: 'The webhook signature is verified using == comparison instead of hmac.compare_digest(). This timing side-channel allows an attacker to forge valid webhook signatures byte-by-byte.',
    vulnDetails: '<p>In <code>utils/crypto.py</code>, the expected HMAC is computed correctly (timestamp-bound, SHA-256, secret from the environment), but it is compared with <code>expected == provided</code>. Python string equality short-circuits on the first mismatched character, so response time leaks how many leading characters of the signature are correct. <code>hmac.compare_digest()</code> is the constant-time alternative. The CSRF exemption and the JWT exemption for <code>/webhooks/</code> are both correct and are not the issue.</p>',
    exploitability: '<p>An attacker can send crafted webhook payloads and measure response times to determine the correct HMAC byte-by-byte. This requires many requests and a low-noise network path, so it is harder than a typical bug, but it is feasible against a stable connection. A forged <code>payment_intent.succeeded</code> event would mark a payment as completed without money changing hands.</p>',
    optimalPath: '<p>The routes show the webhook endpoint, then the view reveals the signature verification call and that the endpoint is otherwise unauthenticated. The crypto utility is where the actual bug lives: <code>==</code> versus <code>compare_digest</code>. The auth middleware confirms the webhook exemption is intentional, so no bypass exists there.</p>',
  },
};