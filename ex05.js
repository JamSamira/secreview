const EXERCISE_05 = {
  id: 5,
  framework: 'fastapi',
  title: 'Report Export Service',
  difficulty: 3,
  briefing: '<p>A reporting service lets authenticated users export reports that embed data from external sources. The user supplies a <code>source_url</code> and the service fetches it server-side. The team added a URL validator to keep requests limited to approved data vendors.</p><p>Review the export flow and decide whether the feature is safe.</p>',
  hasVuln: true,
  files: {
    'main.py': {
      language: 'python',
      content: `from fastapi import FastAPI

from routers import reports
from config import settings

app = FastAPI(title="Reporting Service", version="1.4.0")

app.include_router(reports.router, prefix="/reports", tags=["reports"])


@app.get("/health")
async def health():
    return {"status": "ok", "env": settings.environment}
`,
    },
    'routers/reports.py': {
      language: 'python',
      content: `from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel
from sqlalchemy.orm import Session

from database import get_db
from middleware.auth import get_current_user
from models.report import Report
from services import export_service
from utils.url_validator import validate_url

router = APIRouter()


class ExportRequest(BaseModel):
    source_url: str
    include_charts: bool = True


@router.post("/{report_id}/export")
async def export_report(
    report_id: int,
    body: ExportRequest,
    db: Session = Depends(get_db),
    user=Depends(get_current_user),
):
    report = db.query(Report).filter(Report.id == report_id).first()
    if report is None or report.owner_id != user["sub"]:
        raise HTTPException(status_code=404, detail="Report not found")

    # Only allow data from approved vendors
    if not validate_url(body.source_url):
        raise HTTPException(status_code=400, detail="Source URL not allowed")

    result = await export_service.fetch_and_include(
        body.source_url, report_id, include_charts=body.include_charts
    )
    return {"report_id": report_id, "export": result}
`,
    },
    'services/export_service.py': {
      language: 'python',
      content: `import logging

import httpx

from config import settings

logger = logging.getLogger(__name__)

FETCH_TIMEOUT = 10.0
MAX_BYTES = 5 * 1024 * 1024


async def fetch_and_include(url: str, report_id: int, include_charts: bool = True) -> dict:
    """Fetch external data and embed it in the report export."""
    async with httpx.AsyncClient(timeout=FETCH_TIMEOUT, follow_redirects=True) as client:
        response = await client.get(url, headers={"User-Agent": settings.user_agent})
        response.raise_for_status()

    body = response.text[:MAX_BYTES]
    logger.info("Fetched %d bytes for report %s", len(body), report_id)

    return {
        "source": url,
        "content_type": response.headers.get("content-type", "text/plain"),
        "data": body,
        "charts": include_charts,
    }
`,
    },
    'utils/url_validator.py': {
      language: 'python',
      content: `from urllib.parse import urlparse

# Vendors we have data-sharing agreements with
ALLOWED_HOSTS = ["api.datavendor.com", "feeds.market.io"]


def validate_url(url: str) -> bool:
    """Return True when the URL points at an approved data vendor."""
    try:
        parsed = urlparse(url)
    except ValueError:
        return False

    hostname = parsed.hostname
    if not hostname:
        return False

    return hostname.lower() in ALLOWED_HOSTS
`,
    },
    'models/report.py': {
      language: 'python',
      content: `from datetime import datetime

from sqlalchemy import Column, DateTime, Integer, String, Text

from database import Base


class Report(Base):
    __tablename__ = "reports"

    id = Column(Integer, primary_key=True, index=True)
    owner_id = Column(String(64), nullable=False, index=True)
    title = Column(String(255), nullable=False)
    body = Column(Text, default="")
    created_at = Column(DateTime, default=datetime.utcnow)
`,
    },
    'middleware/auth.py': {
      language: 'python',
      content: `import jwt
from fastapi import Depends, HTTPException
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer

from config import settings

bearer = HTTPBearer()


def get_current_user(creds: HTTPAuthorizationCredentials = Depends(bearer)) -> dict:
    try:
        payload = jwt.decode(
            creds.credentials,
            settings.jwt_secret,
            algorithms=["HS256"],
        )
    except jwt.ExpiredSignatureError:
        raise HTTPException(status_code=401, detail="Token expired")
    except jwt.InvalidTokenError:
        raise HTTPException(status_code=401, detail="Invalid token")
    return payload
`,
    },
    'config.py': {
      language: 'python',
      content: `from pydantic_settings import BaseSettings


class Settings(BaseSettings):
    environment: str = "development"
    database_url: str = "sqlite:///./reports.db"
    jwt_secret: str
    user_agent: str = "report-exporter/1.4"

    class Config:
        env_file = ".env"


settings = Settings()
`,
    },
    'requirements.txt': {
      language: 'text',
      content: `fastapi==0.110.0
uvicorn[standard]==0.29.0
httpx==0.27.0
sqlalchemy==2.0.29
pyjwt==2.8.0
pydantic==2.6.4
pydantic-settings==2.2.1
python-dotenv==1.0.1
`,
    },
  },
  fileTree: [
    { name: 'main.py', type: 'file', language: 'python' },
    { name: 'config.py', type: 'file', language: 'python' },
    { name: 'requirements.txt', type: 'file', language: 'text' },
    { name: 'routers', type: 'dir', children: [
      { name: 'reports.py', type: 'file', language: 'python' },
    ] },
    { name: 'services', type: 'dir', children: [
      { name: 'export_service.py', type: 'file', language: 'python' },
    ] },
    { name: 'utils', type: 'dir', children: [
      { name: 'url_validator.py', type: 'file', language: 'python' },
    ] },
    { name: 'models', type: 'dir', children: [
      { name: 'report.py', type: 'file', language: 'python' },
    ] },
    { name: 'middleware', type: 'dir', children: [
      { name: 'auth.py', type: 'file', language: 'python' },
    ] },
  ],
  requiredFiles: ['routers/reports.py', 'utils/url_validator.py', 'services/export_service.py'],
  optimalOrder: ['routers/reports.py', 'utils/url_validator.py', 'services/export_service.py', 'config.py'],
  expertVerdict: 'Vulnerable',
  expertAnalysis: {
    summary: 'The URL validator checks the hostname against an allowlist but doesn\'t handle URL authority confusion (`user@host`), alternative IP representations, or non-HTTP schemes. An attacker can bypass the check to reach internal services.',
    vulnDetails: '`https://api.datavendor.com@127.0.0.1/admin` passes the hostname check in some parsers (the userinfo portion looks like an approved host), but the actual request goes to `127.0.0.1`. Alternative IP encodings such as `0x7f000001` and DNS rebinding also defeat a string-based check, and `file:///etc/passwd` or `gopher://` URLs are never rejected on scheme. The export service also follows redirects, so an allowed host that redirects internally is enough.',
    exploitability: 'Any authenticated user can reach internal services, read local files, or probe the internal network through the report export feature.',
    optimalPath: 'Start with the reports router to see the URL input path. The validator is the crux: check what it validates AND what it misses (schemes, IP formats, authority section). Confirm the export service makes a raw request.',
  },
};