import os
import secrets
from datetime import timedelta

basedir = os.path.abspath(os.path.dirname(__file__))


def _env_flag(name, default=False):
    value = os.environ.get(name, '').strip().lower()
    if not value:
        return default
    return value in {'1', 'true', 'yes', 'on'}


def _load_secret_key():
    """Use an environment secret or create a private random key for local runs."""
    configured_key = os.environ.get('SECRET_KEY')
    if configured_key:
        return configured_key

    instance_dir = os.path.join(basedir, 'instance')
    os.makedirs(instance_dir, mode=0o700, exist_ok=True)
    key_path = os.path.join(instance_dir, '.secret_key')

    try:
        with open(key_path, 'r', encoding='utf-8') as key_file:
            key = key_file.read().strip()
        if key:
            return key
    except FileNotFoundError:
        pass

    key = secrets.token_hex(32)
    try:
        descriptor = os.open(key_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    except FileExistsError:
        with open(key_path, 'r', encoding='utf-8') as key_file:
            return key_file.read().strip()

    with os.fdopen(descriptor, 'w', encoding='utf-8') as key_file:
        key_file.write(key + '\n')
    return key


_DATABASE_URI = os.environ.get('DATABASE_URL') or \
    'sqlite:///' + os.path.join(basedir, 'instance', 'secureshop.db')

# SQLite needs a busy timeout so concurrent checkouts queue for the write
# lock instead of failing straight away with "database is locked".
_ENGINE_OPTIONS = {}
if _DATABASE_URI.startswith('sqlite'):
    _ENGINE_OPTIONS = {'connect_args': {'timeout': 15}}


class Config:
    # Never ship a known signing key; set SECRET_KEY explicitly for deployment.
    SECRET_KEY = _load_secret_key()

    # Database
    SQLALCHEMY_DATABASE_URI = _DATABASE_URI
    SQLALCHEMY_TRACK_MODIFICATIONS = False
    SQLALCHEMY_ENGINE_OPTIONS = _ENGINE_OPTIONS

    # Session security (important for Phase 1)
    SESSION_COOKIE_HTTPONLY = True          # Prevents JavaScript access to session cookie
    SESSION_COOKIE_SAMESITE = 'Lax'         # Helps against CSRF
    SESSION_COOKIE_SECURE = _env_flag('SESSION_COOKIE_SECURE')   # Set true when served over HTTPS
    PERMANENT_SESSION_LIFETIME = timedelta(hours=2)
    REMEMBER_COOKIE_DURATION = timedelta(days=7)
    REMEMBER_COOKIE_HTTPONLY = True
    REMEMBER_COOKIE_SAMESITE = 'Lax'
    # Server-side session tokens (app/models.py:SessionToken). A Flask session
    # cookie is signed, not stored, so a copy taken before logout used to stay
    # valid until it expired. Each sign-in writes a row and logout revokes it;
    # this is how long a sign-in may last before it has to be renewed.
    SESSION_TOKEN_LIFETIME = 14 * 24 * 60 * 60      # seconds (14 days)

    # Trust X-Forwarded-* only when a reverse proxy sets them. This is what
    # makes request.is_secure (and therefore HSTS) work behind HTTPS.
    TRUST_PROXY_HEADERS = _env_flag('TRUST_PROXY_HEADERS')

    # WTF / CSRF
    WTF_CSRF_ENABLED = True
    WTF_CSRF_TIME_LIMIT = 3600              # 1 hour

    # Request size cap: the app accepts no uploads, so 1 MB is plenty and
    # stops a huge form body from being parsed into memory.
    MAX_CONTENT_LENGTH = 1 * 1024 * 1024

    # App settings
    PRODUCTS_PER_PAGE = 12
    STORE_CREDIT_DEFAULT = 1000.00          # New users get 1000 store credit (demo)

    # Phase 2 coupons: issued once per account, never re-issued on later logins.
    SIGNUP_COUPON_CODE = 'SIGNUP30'
    FIRST_LOGIN_COUPON_CODE = 'WELCOME10'
