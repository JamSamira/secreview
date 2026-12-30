const SCENARIO_04 = {
  id: 4,
  title: 'CVE-2023-ReDoS: Catastrophic Backtracking in Email Validation',
  difficulty: 3,
  cve: {
    id: 'CVE-2023-ReDoS',
    severity: 'HIGH',
    cvss: 7.5,
    description: '<p><code>email-validator</code> 1.3.0 uses a regular expression for the local part of an address that is susceptible to catastrophic backtracking. A crafted email string of roughly 1000 or more characters can consume CPU for seconds to minutes per request, causing denial of service.</p>',
    affectedPackage: 'email-validator',
    affectedVersions: 'email-validator == 1.3.0',
    exploitationDetails: 'Public PoC shows validation time growing super-linearly with input length. Noticeable slowdown requires inputs of about 1000+ characters.',
  },
  framework: 'fastapi',
  files: {
    'main.py': {
      language: 'python',
      content: `from fastapi import FastAPI

from config import settings
from middleware.validators import StringLengthMiddleware
from routers import users

app = FastAPI(title=settings.app_name)

# Applied globally: runs before any route handler
app.add_middleware(StringLengthMiddleware, max_length=settings.max_string_length)

app.include_router(users.router, prefix='/api/users', tags=['users'])


@app.get('/health')
async def health():
    return {'status': 'ok'}
`
    },
    'requirements.txt': {
      language: 'python',
      content: `fastapi==0.104.1
uvicorn==0.24.0
pydantic==2.5.2
email-validator==1.3.0
sqlalchemy==2.0.23
asyncpg==0.29.0
passlib[bcrypt]==1.7.4
python-multipart==0.0.6
`
    },
    'routers/users.py': {
      language: 'python',
      content: `from email_validator import EmailNotValidError, validate_email
from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from database import get_db
from models.user import User
from schemas.user import UserCreate, UserOut
from security import hash_password

router = APIRouter()


@router.post('/register', response_model=UserOut, status_code=status.HTTP_201_CREATED)
async def register(data: UserCreate, db: AsyncSession = Depends(get_db)):
    try:
        valid = validate_email(data.email, check_deliverability=False)
    except EmailNotValidError as exc:
        raise HTTPException(status_code=422, detail=str(exc))

    email = valid.email.lower()
    existing = await db.execute(select(User).where(User.email == email))
    if existing.scalar_one_or_none():
        raise HTTPException(status_code=409, detail='Email already registered')

    user = User(email=email, password_hash=hash_password(data.password))
    db.add(user)
    await db.commit()
    await db.refresh(user)
    return user
`
    },
    'schemas/user.py': {
      language: 'python',
      content: `from pydantic import BaseModel


class UserCreate(BaseModel):
    email: str
    password: str


class UserOut(BaseModel):
    id: int
    email: str

    model_config = {'from_attributes': True}
`
    },
    'middleware/validators.py': {
      language: 'python',
      content: `import json

from starlette.middleware.base import BaseHTTPMiddleware
from starlette.responses import JSONResponse


def _too_long(value, limit):
    """Recursively check every string in a JSON payload."""
    if isinstance(value, str):
        return len(value) > limit
    if isinstance(value, dict):
        return any(_too_long(v, limit) for v in value.values())
    if isinstance(value, list):
        return any(_too_long(v, limit) for v in value)
    return False


class StringLengthMiddleware(BaseHTTPMiddleware):
    def __init__(self, app, max_length=254):
        super().__init__(app)
        self.max_length = max_length

    async def dispatch(self, request, call_next):
        if request.method in ('POST', 'PUT', 'PATCH'):
            raw = await request.body()
            try:
                payload = json.loads(raw) if raw else {}
            except ValueError:
                return JSONResponse({'detail': 'Invalid JSON'}, status_code=400)
            if _too_long(payload, self.max_length):
                return JSONResponse({'detail': 'Field too long'}, status_code=413)
        return await call_next(request)
`
    },
    'models/user.py': {
      language: 'python',
      content: `from datetime import datetime

from sqlalchemy import DateTime, String, func
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column


class Base(DeclarativeBase):
    pass


class User(Base):
    __tablename__ = 'users'

    id: Mapped[int] = mapped_column(primary_key=True)
    email: Mapped[str] = mapped_column(String(254), unique=True, index=True)
    password_hash: Mapped[str] = mapped_column(String(128))
    created_at: Mapped[datetime] = mapped_column(DateTime, server_default=func.now())
`
    },
    'config.py': {
      language: 'python',
      content: `from pydantic_settings import BaseSettings


class Settings(BaseSettings):
    app_name: str = 'accounts-api'
    database_url: str
    max_string_length: int = 254
    debug: bool = False


settings = Settings()
`
    },
  },
  fileTree: [
    { name: 'main.py', type: 'file', language: 'python' },
    { name: 'config.py', type: 'file', language: 'python' },
    { name: 'requirements.txt', type: 'file', language: 'python' },
    { name: 'middleware', type: 'dir', children: [
      { name: 'validators.py', type: 'file', language: 'python' }
    ]},
    { name: 'models', type: 'dir', children: [
      { name: 'user.py', type: 'file', language: 'python' }
    ]},
    { name: 'routers', type: 'dir', children: [
      { name: 'users.py', type: 'file', language: 'python' }
    ]},
    { name: 'schemas', type: 'dir', children: [
      { name: 'user.py', type: 'file', language: 'python' }
    ]}
  ],
  expertConditions: [
    { title: 'Vulnerable regex version installed', detail: 'requirements.txt shows email-validator 1.3.0 which contains the vulnerable regex pattern' },
    { title: 'User input reaches the vulnerable regex', detail: 'routers/users.py passes the email field directly to validate_email()' },
    { title: 'Input length exceeds backtracking threshold (~1000+ chars)', detail: 'NOT MET — middleware/validators.py caps all string fields at 254 characters, well below the ~1000 char threshold needed for noticeable backtracking' },
  ],
  expertVerdict: 'Not Exploitable',
  expertConfidence: 'HIGH',
  expertAnalysis: {
    summary: '<p>The email validation library has a vulnerable regex, and user input reaches it. However, the application-level string length middleware caps all fields at 254 characters, which is far below the ~1000 character threshold needed to trigger catastrophic backtracking.</p>',
    vulnDetails: '<p>email-validator 1.3.0 uses a regex pattern susceptible to catastrophic backtracking with long inputs. The <code>middleware/validators.py</code> file applies a 254-character limit on all string fields before they reach any validation logic.</p>',
    exploitability: '<p>Not exploitable in this deployment. The 254-char middleware limit is enforced globally before any route handler runs. An attacker cannot supply the ~1000+ character input needed for measurable backtracking.</p>',
    optimalPath: '<p>Check requirements for the vulnerable version. Trace the email input through the router. Find the middleware validators — the 254-char cap is the key. Confirm it is applied globally (middleware, not per-route).</p>',
    conditionTable: [
      { condition: 'Vulnerable regex version installed', met: true, evidence: 'email-validator==1.3.0 in requirements.txt' },
      { condition: 'User input reaches the vulnerable regex', met: true, evidence: 'register() calls validate_email(data.email)' },
      { condition: 'Input length exceeds backtracking threshold (~1000+ chars)', met: false, evidence: 'StringLengthMiddleware rejects any string over 254 chars (HTTP 413), registered globally in main.py' },
    ],
  },
  requiredFiles: ['requirements.txt', 'routers/users.py', 'middleware/validators.py'],
  optimalOrder: ['requirements.txt', 'routers/users.py', 'middleware/validators.py', 'schemas/user.py'],
};
