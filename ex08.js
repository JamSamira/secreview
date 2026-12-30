const EXERCISE_08 = {
  id: 8,
  framework: 'django',
  title: 'Reporting and Dashboard System',
  difficulty: 5,
  briefing: '<p>An internal Django application lets authenticated staff generate date-range reports and save customised dashboard widgets. Widget configuration is cached so dashboards load quickly.</p><p>Review both flows. There may be more than one problem, and each one needs to be found for a complete review.</p>',
  hasVuln: true,
  files: {
    'urls.py': {
      language: 'python',
      content: `from django.urls import path

from views import dashboard, reports

urlpatterns = [
    path("api/reports/", reports.generate_report, name="generate-report"),
    path("api/reports/<int:report_id>/", reports.report_detail, name="report-detail"),
    path("api/dashboard/", dashboard.load_dashboard, name="load-dashboard"),
    path("api/dashboard/widgets/", dashboard.save_widget, name="save-widget"),
]
`,
    },
    'views/reports.py': {
      language: 'python',
      content: `import json
from datetime import datetime

from django.http import JsonResponse, HttpResponseBadRequest
from django.views.decorators.http import require_http_methods

from models.report import Report
from services import report_generator


@require_http_methods(["GET"])
def generate_report(request):
    start_date = request.GET.get("start_date")
    end_date = request.GET.get("end_date")

    if not start_date or not end_date:
        return HttpResponseBadRequest("start_date and end_date are required")

    rows = report_generator.generate(start_date, end_date)

    report = Report.objects.create(
        owner=request.user,
        title=f"Activity {start_date} to {end_date}",
        row_count=len(rows),
        generated_at=datetime.utcnow(),
    )
    return JsonResponse({"report_id": report.id, "rows": rows})


@require_http_methods(["GET"])
def report_detail(request, report_id):
    try:
        report = Report.objects.get(id=report_id, owner=request.user)
    except Report.DoesNotExist:
        return JsonResponse({"error": "Not found"}, status=404)
    return JsonResponse({"id": report.id, "title": report.title, "rows": report.row_count})
`,
    },
    'views/dashboard.py': {
      language: 'python',
      content: `import json

from django.http import JsonResponse, HttpResponseBadRequest
from django.views.decorators.csrf import csrf_exempt
from django.views.decorators.http import require_http_methods

from services import cache_service


@csrf_exempt
@require_http_methods(["POST"])
def save_widget(request):
    try:
        payload = json.loads(request.body)
    except json.JSONDecodeError:
        return HttpResponseBadRequest("Invalid JSON")

    widget_id = payload.get("widget_id")
    widget_data = payload.get("config")
    if not widget_id or widget_data is None:
        return HttpResponseBadRequest("widget_id and config are required")

    # Namespace by user so widgets don't collide
    key = f"widget:{request.user.id}:{widget_id}"
    cache_service.set(key, widget_data)
    return JsonResponse({"saved": True, "key": key})


@require_http_methods(["GET"])
def load_dashboard(request):
    widget_ids = request.GET.getlist("widget")
    widgets = {}
    for widget_id in widget_ids:
        key = f"widget:{request.user.id}:{widget_id}"
        widgets[widget_id] = cache_service.get(key)
    return JsonResponse({"widgets": widgets})
`,
    },
    'models/report.py': {
      language: 'python',
      content: `from django.conf import settings
from django.db import models


class Report(models.Model):
    owner = models.ForeignKey(settings.AUTH_USER_MODEL, on_delete=models.CASCADE)
    title = models.CharField(max_length=255)
    row_count = models.PositiveIntegerField(default=0)
    generated_at = models.DateTimeField()

    class Meta:
        ordering = ["-generated_at"]

    def __str__(self):
        return self.title
`,
    },
    'models/cache_entry.py': {
      language: 'python',
      content: `from django.db import models


class CacheEntry(models.Model):
    key = models.CharField(max_length=255, unique=True, db_index=True)
    data = models.TextField()  # serialized payload
    updated_at = models.DateTimeField(auto_now=True)

    class Meta:
        db_table = "dashboard_cache"
`,
    },
    'services/report_generator.py': {
      language: 'python',
      content: `import logging

from django.db import connection

logger = logging.getLogger(__name__)

COLUMNS = ["id", "actor", "action", "created_at"]


def generate(start, end):
    """Return audit activity rows between two dates (YYYY-MM-DD)."""
    query = (
        "SELECT id, actor, action, created_at FROM activity_log "
        f"WHERE created_at BETWEEN '{start}' AND '{end}' "
        "ORDER BY created_at DESC LIMIT 5000"
    )
    logger.debug("Running report query for %s - %s", start, end)

    with connection.cursor() as cursor:
        cursor.execute(query)
        rows = cursor.fetchall()

    return [dict(zip(COLUMNS, row)) for row in rows]
`,
    },
    'services/cache_service.py': {
      language: 'python',
      content: `from models.cache_entry import CacheEntry
from utils import serialization


def get(key):
    """Fetch and deserialize a cached value, or None when missing."""
    try:
        entry = CacheEntry.objects.get(key=key)
    except CacheEntry.DoesNotExist:
        return None
    return serialization.deserialize(entry.data)


def set(key, value):
    """Serialize and store a value under the given key."""
    CacheEntry.objects.update_or_create(
        key=key,
        defaults={"data": serialization.serialize(value)},
    )


def delete(key):
    CacheEntry.objects.filter(key=key).delete()
`,
    },
    'middleware/auth.py': {
      language: 'python',
      content: `import jwt
from django.conf import settings
from django.http import JsonResponse

from django.contrib.auth import get_user_model

User = get_user_model()


class JWTAuthMiddleware:
    def __init__(self, get_response):
        self.get_response = get_response

    def __call__(self, request):
        header = request.headers.get("Authorization", "")
        if not header.startswith("Bearer "):
            return JsonResponse({"error": "Authentication required"}, status=401)

        try:
            payload = jwt.decode(header[7:], settings.SECRET_KEY, algorithms=["HS256"])
            request.user = User.objects.get(pk=payload["sub"])
        except (jwt.InvalidTokenError, User.DoesNotExist, KeyError):
            return JsonResponse({"error": "Invalid token"}, status=401)

        return self.get_response(request)
`,
    },
    'utils/serialization.py': {
      language: 'python',
      content: `import base64
import pickle


def serialize(data):
    """Serialize arbitrary Python data to a text-safe string."""
    return base64.b64encode(pickle.dumps(data)).decode("ascii")


def deserialize(data):
    """Reverse of serialize()."""
    return pickle.loads(base64.b64decode(data))
`,
    },
    'settings.py': {
      language: 'python',
      content: `import os
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent

SECRET_KEY = os.environ["DJANGO_SECRET_KEY"]
DEBUG = os.environ.get("DJANGO_DEBUG", "false") == "true"
ALLOWED_HOSTS = os.environ.get("ALLOWED_HOSTS", "").split(",")

INSTALLED_APPS = [
    "django.contrib.auth",
    "django.contrib.contenttypes",
    "models",
]

MIDDLEWARE = [
    "django.middleware.security.SecurityMiddleware",
    "middleware.auth.JWTAuthMiddleware",
]

ROOT_URLCONF = "urls"

DATABASES = {
    "default": {
        "ENGINE": "django.db.backends.postgresql",
        "NAME": os.environ.get("DB_NAME", "reporting"),
    }
}
`,
    },
  },
  fileTree: [
    { name: 'urls.py', type: 'file', language: 'python' },
    { name: 'settings.py', type: 'file', language: 'python' },
    { name: 'views', type: 'dir', children: [
      { name: 'reports.py', type: 'file', language: 'python' },
      { name: 'dashboard.py', type: 'file', language: 'python' },
    ] },
    { name: 'models', type: 'dir', children: [
      { name: 'report.py', type: 'file', language: 'python' },
      { name: 'cache_entry.py', type: 'file', language: 'python' },
    ] },
    { name: 'services', type: 'dir', children: [
      { name: 'report_generator.py', type: 'file', language: 'python' },
      { name: 'cache_service.py', type: 'file', language: 'python' },
    ] },
    { name: 'middleware', type: 'dir', children: [
      { name: 'auth.py', type: 'file', language: 'python' },
    ] },
    { name: 'utils', type: 'dir', children: [
      { name: 'serialization.py', type: 'file', language: 'python' },
    ] },
  ],
  requiredFiles: ['services/report_generator.py', 'services/cache_service.py', 'utils/serialization.py'],
  optimalOrder: ['urls.py', 'views/reports.py', 'services/report_generator.py', 'views/dashboard.py', 'services/cache_service.py', 'utils/serialization.py'],
  expertVerdict: 'Vulnerable',
  expertAnalysis: {
    summary: 'Two independent vulnerabilities: (1) SQL injection in the report generator via f-string formatting of date parameters, and (2) unsafe pickle deserialization of user-controlled cache data, enabling remote code execution.',
    vulnDetails: 'Bug 1: `report_generator.py` uses f-strings in raw SQL, so the date parameters allow classic SQL injection. Bug 2: `serialization.py` uses `pickle.loads` on data that an authenticated user can store via the dashboard widget endpoint. Pickle deserialization of untrusted data is RCE.',
    exploitability: 'Bug 1: Any authenticated user can inject SQL through date range parameters. Bug 2: An authenticated user stores a crafted pickle payload as a dashboard widget; when the dashboard is loaded, the payload executes arbitrary code on the server.',
    optimalPath: 'Trace both request flows separately. Reports flow: views, then generator (find the f-string SQL). Dashboard flow: views, then cache_service, then serialization (find the pickle.loads). Both are independent and both must be found for a complete review.',
  },
};