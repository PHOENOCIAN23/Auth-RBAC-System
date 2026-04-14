"""
Authentication & RBAC System
==============================
A robust authentication service with role-based access control,
JWT access/refresh tokens, rate limiting, and immutable audit logging.

Demonstrates: security-first design critical for banking applications.
"""

from flask import Flask, request, jsonify, g
from flask_sqlalchemy import SQLAlchemy
from functools import wraps
from datetime import datetime, timezone, timedelta
from enum import Enum
import uuid
import hashlib
import hmac
import json
import os
import re
import secrets
import time

# JWT-like token handling (minimal, no external dep)
import base64

app = Flask(__name__)
app.config["SQLALCHEMY_DATABASE_URI"] = os.getenv("DATABASE_URL", "sqlite:///auth.db")
app.config["SQLALCHEMY_TRACK_MODIFICATIONS"] = False
app.config["SECRET_KEY"] = os.getenv("SECRET_KEY", "dev-secret-change-in-production")
app.config["ACCESS_TOKEN_EXPIRY"] = 900       # 15 minutes
app.config["REFRESH_TOKEN_EXPIRY"] = 604800   # 7 days

db = SQLAlchemy(app)


# =============================================================================
# Models
# =============================================================================

class Permission(str, Enum):
    READ_ACCOUNTS = "read:accounts"
    WRITE_ACCOUNTS = "write:accounts"
    READ_TRANSACTIONS = "read:transactions"
    WRITE_TRANSACTIONS = "write:transactions"
    READ_USERS = "read:users"
    WRITE_USERS = "write:users"
    READ_AUDIT = "read:audit"
    MANAGE_ROLES = "manage:roles"


# Default role-permission mapping
ROLE_PERMISSIONS = {
    "admin": [p.value for p in Permission],
    "manager": [
        Permission.READ_ACCOUNTS.value, Permission.WRITE_ACCOUNTS.value,
        Permission.READ_TRANSACTIONS.value, Permission.WRITE_TRANSACTIONS.value,
        Permission.READ_USERS.value, Permission.READ_AUDIT.value,
    ],
    "teller": [
        Permission.READ_ACCOUNTS.value,
        Permission.READ_TRANSACTIONS.value, Permission.WRITE_TRANSACTIONS.value,
    ],
    "viewer": [
        Permission.READ_ACCOUNTS.value, Permission.READ_TRANSACTIONS.value,
    ],
}


class User(db.Model):
    __tablename__ = "users"

    id = db.Column(db.String(36), primary_key=True, default=lambda: str(uuid.uuid4()))
    email = db.Column(db.String(255), unique=True, nullable=False, index=True)
    password_hash = db.Column(db.String(128), nullable=False)
    salt = db.Column(db.String(32), nullable=False)
    full_name = db.Column(db.String(200), nullable=False)
    role = db.Column(db.String(20), nullable=False, default="viewer")
    is_active = db.Column(db.Boolean, default=True)
    failed_login_attempts = db.Column(db.Integer, default=0)
    locked_until = db.Column(db.DateTime, nullable=True)
    created_at = db.Column(db.DateTime, default=lambda: datetime.now(timezone.utc))
    updated_at = db.Column(db.DateTime, default=lambda: datetime.now(timezone.utc),
                           onupdate=lambda: datetime.now(timezone.utc))

    def set_password(self, password):
        self.salt = secrets.token_hex(16)
        self.password_hash = hashlib.pbkdf2_hmac(
            "sha256", password.encode(), self.salt.encode(), 100000
        ).hex()

    def check_password(self, password):
        computed = hashlib.pbkdf2_hmac(
            "sha256", password.encode(), self.salt.encode(), 100000
        ).hex()
        return hmac.compare_digest(computed, self.password_hash)

    @property
    def is_locked(self):
        if self.locked_until:
            locked = self.locked_until.replace(tzinfo=timezone.utc) if self.locked_until.tzinfo is None else self.locked_until
            if datetime.now(timezone.utc) < locked:
                return True
        return False

    @property
    def permissions(self):
        return ROLE_PERMISSIONS.get(self.role, [])

    def to_dict(self):
        return {
            "id": self.id,
            "email": self.email,
            "full_name": self.full_name,
            "role": self.role,
            "permissions": self.permissions,
            "is_active": self.is_active,
            "created_at": self.created_at.isoformat(),
        }


class RefreshToken(db.Model):
    __tablename__ = "refresh_tokens"

    id = db.Column(db.String(36), primary_key=True, default=lambda: str(uuid.uuid4()))
    token_hash = db.Column(db.String(64), unique=True, nullable=False, index=True)
    user_id = db.Column(db.String(36), db.ForeignKey("users.id"), nullable=False)
    expires_at = db.Column(db.DateTime, nullable=False)
    revoked = db.Column(db.Boolean, default=False)
    created_at = db.Column(db.DateTime, default=lambda: datetime.now(timezone.utc))

    user = db.relationship("User", backref="refresh_tokens")


class AuditLog(db.Model):
    __tablename__ = "audit_logs"

    id = db.Column(db.String(36), primary_key=True, default=lambda: str(uuid.uuid4()))
    user_id = db.Column(db.String(36), nullable=True)
    action = db.Column(db.String(50), nullable=False)
    resource = db.Column(db.String(100), nullable=True)
    details = db.Column(db.Text, nullable=True)
    ip_address = db.Column(db.String(45), nullable=True)
    success = db.Column(db.Boolean, default=True)
    created_at = db.Column(db.DateTime, default=lambda: datetime.now(timezone.utc))

    def to_dict(self):
        return {
            "id": self.id,
            "user_id": self.user_id,
            "action": self.action,
            "resource": self.resource,
            "details": self.details,
            "ip_address": self.ip_address,
            "success": self.success,
            "created_at": self.created_at.isoformat(),
        }


# =============================================================================
# Token Helpers (lightweight JWT alternative)
# =============================================================================

def _b64encode(data):
    return base64.urlsafe_b64encode(data.encode()).decode().rstrip("=")


def _b64decode(data):
    padding = 4 - len(data) % 4
    data += "=" * padding
    return base64.urlsafe_b64decode(data).decode()


def create_access_token(user_id, role, permissions):
    """Create a signed access token."""
    payload = {
        "sub": user_id,
        "role": role,
        "permissions": permissions,
        "exp": int(time.time()) + app.config["ACCESS_TOKEN_EXPIRY"],
        "iat": int(time.time()),
        "jti": str(uuid.uuid4()),
    }
    payload_str = _b64encode(json.dumps(payload))
    signature = hmac.new(
        app.config["SECRET_KEY"].encode(), payload_str.encode(), hashlib.sha256
    ).hexdigest()
    return f"{payload_str}.{signature}"


def verify_access_token(token):
    """Verify and decode an access token."""
    try:
        parts = token.split(".")
        if len(parts) != 2:
            return None

        payload_str, signature = parts
        expected_sig = hmac.new(
            app.config["SECRET_KEY"].encode(), payload_str.encode(), hashlib.sha256
        ).hexdigest()

        if not hmac.compare_digest(signature, expected_sig):
            return None

        payload = json.loads(_b64decode(payload_str))
        if payload["exp"] < int(time.time()):
            return None

        return payload
    except Exception:
        return None


def create_refresh_token(user_id):
    """Create and store a refresh token."""
    raw_token = secrets.token_urlsafe(48)
    token_hash = hashlib.sha256(raw_token.encode()).hexdigest()

    rt = RefreshToken(
        token_hash=token_hash,
        user_id=user_id,
        expires_at=datetime.now(timezone.utc) + timedelta(seconds=app.config["REFRESH_TOKEN_EXPIRY"]),
    )
    db.session.add(rt)
    return raw_token


# =============================================================================
# Rate Limiting (in-memory, per-IP)
# =============================================================================

_rate_limit_store = {}


def check_rate_limit(key, max_requests=10, window_seconds=60):
    """Simple sliding window rate limiter."""
    now = time.time()
    if key not in _rate_limit_store:
        _rate_limit_store[key] = []

    # Remove expired entries
    _rate_limit_store[key] = [t for t in _rate_limit_store[key] if now - t < window_seconds]

    if len(_rate_limit_store[key]) >= max_requests:
        return False

    _rate_limit_store[key].append(now)
    return True


def reset_rate_limits():
    """Reset rate limits (for testing)."""
    global _rate_limit_store
    _rate_limit_store = {}


# =============================================================================
# Decorators
# =============================================================================

def log_audit(action, resource=None, details=None, success=True, user_id=None):
    entry = AuditLog(
        user_id=user_id or getattr(g, "user_id", None),
        action=action,
        resource=resource,
        details=details,
        ip_address=request.remote_addr,
        success=success,
    )
    db.session.add(entry)


def require_auth(f):
    """Require a valid access token."""
    @wraps(f)
    def decorated(*args, **kwargs):
        auth_header = request.headers.get("Authorization", "")
        if not auth_header.startswith("Bearer "):
            return jsonify({"error": "Missing or invalid Authorization header"}), 401

        token = auth_header[7:]
        payload = verify_access_token(token)
        if not payload:
            return jsonify({"error": "Invalid or expired token"}), 401

        g.user_id = payload["sub"]
        g.user_role = payload["role"]
        g.user_permissions = payload["permissions"]
        return f(*args, **kwargs)
    return decorated


def require_permission(permission):
    """Require a specific permission."""
    def decorator(f):
        @wraps(f)
        def decorated(*args, **kwargs):
            if permission not in g.user_permissions:
                log_audit("ACCESS_DENIED", permission, f"User {g.user_id} lacks {permission}", success=False)
                db.session.commit()
                return jsonify({"error": "Forbidden", "message": f"Missing permission: {permission}"}), 403
            return f(*args, **kwargs)
        return decorated
    return decorator


# =============================================================================
# Validation
# =============================================================================

def validate_password(password):
    """Enforce password policy."""
    errors = []
    if len(password) < 8:
        errors.append("Password must be at least 8 characters")
    if not re.search(r"[A-Z]", password):
        errors.append("Password must contain an uppercase letter")
    if not re.search(r"[a-z]", password):
        errors.append("Password must contain a lowercase letter")
    if not re.search(r"\d", password):
        errors.append("Password must contain a digit")
    return errors


def validate_email(email):
    return re.match(r"^[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}$", email) is not None


# =============================================================================
# Error Handlers
# =============================================================================

@app.errorhandler(404)
def not_found(e):
    return jsonify({"error": "Not Found"}), 404


@app.errorhandler(429)
def rate_limited(e):
    return jsonify({"error": "Too Many Requests", "message": "Rate limit exceeded"}), 429


# =============================================================================
# Routes — Health
# =============================================================================

@app.route("/health", methods=["GET"])
def health():
    return jsonify({"status": "healthy", "service": "auth-rbac-system", "version": "1.0.0"})


# =============================================================================
# Routes — Auth
# =============================================================================

@app.route("/api/v1/auth/register", methods=["POST"])
def register():
    """Register a new user."""
    if not check_rate_limit(f"register:{request.remote_addr}", max_requests=5, window_seconds=300):
        return jsonify({"error": "Too many registration attempts"}), 429

    data = request.get_json()
    if not data:
        return jsonify({"error": "Request body required"}), 400

    email = data.get("email", "").strip().lower()
    password = data.get("password", "")
    full_name = data.get("full_name", "").strip()

    if not email or not password or not full_name:
        return jsonify({"error": "email, password, and full_name are required"}), 400

    if not validate_email(email):
        return jsonify({"error": "Invalid email format"}), 400

    pw_errors = validate_password(password)
    if pw_errors:
        return jsonify({"error": "Password does not meet requirements", "details": pw_errors}), 400

    if User.query.filter_by(email=email).first():
        return jsonify({"error": "Email already registered"}), 409

    user = User(email=email, full_name=full_name, role="viewer")
    user.set_password(password)
    db.session.add(user)
    db.session.flush()

    log_audit("USER_REGISTERED", "User", f"New user: {email}", user_id=user.id)
    db.session.commit()

    return jsonify({"message": "User registered successfully", "data": user.to_dict()}), 201


@app.route("/api/v1/auth/login", methods=["POST"])
def login():
    """Authenticate and receive access + refresh tokens."""
    if not check_rate_limit(f"login:{request.remote_addr}", max_requests=10, window_seconds=60):
        return jsonify({"error": "Too many login attempts. Try again later."}), 429

    data = request.get_json()
    if not data:
        return jsonify({"error": "Request body required"}), 400

    email = data.get("email", "").strip().lower()
    password = data.get("password", "")

    user = User.query.filter_by(email=email).first()

    if not user:
        log_audit("LOGIN_FAILED", "Auth", f"Unknown email: {email}", success=False)
        db.session.commit()
        return jsonify({"error": "Invalid credentials"}), 401

    if user.is_locked:
        log_audit("LOGIN_BLOCKED", "Auth", f"Account locked: {email}", success=False, user_id=user.id)
        db.session.commit()
        return jsonify({"error": "Account is temporarily locked. Try again later."}), 423

    if not user.is_active:
        return jsonify({"error": "Account is deactivated"}), 403

    if not user.check_password(password):
        user.failed_login_attempts += 1
        if user.failed_login_attempts >= 5:
            user.locked_until = datetime.now(timezone.utc) + timedelta(minutes=15)
            log_audit("ACCOUNT_LOCKED", "Auth", f"Too many failed attempts: {email}",
                      success=False, user_id=user.id)
        else:
            log_audit("LOGIN_FAILED", "Auth", f"Wrong password for: {email}",
                      success=False, user_id=user.id)
        db.session.commit()
        return jsonify({"error": "Invalid credentials"}), 401

    # Successful login — reset counters
    user.failed_login_attempts = 0
    user.locked_until = None

    access_token = create_access_token(user.id, user.role, user.permissions)
    refresh_token = create_refresh_token(user.id)

    log_audit("LOGIN_SUCCESS", "Auth", f"Login: {email}", user_id=user.id)
    db.session.commit()

    return jsonify({
        "message": "Login successful",
        "data": {
            "access_token": access_token,
            "refresh_token": refresh_token,
            "token_type": "Bearer",
            "expires_in": app.config["ACCESS_TOKEN_EXPIRY"],
            "user": user.to_dict(),
        }
    })


@app.route("/api/v1/auth/refresh", methods=["POST"])
def refresh():
    """Exchange a refresh token for a new access token."""
    data = request.get_json()
    if not data or not data.get("refresh_token"):
        return jsonify({"error": "refresh_token is required"}), 400

    raw_token = data["refresh_token"]
    token_hash = hashlib.sha256(raw_token.encode()).hexdigest()

    rt = RefreshToken.query.filter_by(token_hash=token_hash).first()

    if not rt:
        return jsonify({"error": "Invalid refresh token"}), 401

    if rt.revoked:
        return jsonify({"error": "Refresh token has been revoked"}), 401

    if rt.expires_at.replace(tzinfo=timezone.utc) < datetime.now(timezone.utc):
        return jsonify({"error": "Refresh token has expired"}), 401

    user = db.session.get(User, rt.user_id)
    if not user or not user.is_active:
        return jsonify({"error": "User account is inactive"}), 403

    # Rotate: revoke old, issue new
    rt.revoked = True
    access_token = create_access_token(user.id, user.role, user.permissions)
    new_refresh = create_refresh_token(user.id)

    log_audit("TOKEN_REFRESHED", "Auth", user_id=user.id)
    db.session.commit()

    return jsonify({
        "data": {
            "access_token": access_token,
            "refresh_token": new_refresh,
            "token_type": "Bearer",
            "expires_in": app.config["ACCESS_TOKEN_EXPIRY"],
        }
    })


@app.route("/api/v1/auth/logout", methods=["POST"])
@require_auth
def logout():
    """Revoke all refresh tokens for the user."""
    RefreshToken.query.filter_by(user_id=g.user_id, revoked=False).update({"revoked": True})
    log_audit("LOGOUT", "Auth", user_id=g.user_id)
    db.session.commit()
    return jsonify({"message": "Logged out successfully"})


@app.route("/api/v1/auth/me", methods=["GET"])
@require_auth
def get_me():
    """Get current user profile."""
    user = db.session.get(User, g.user_id)
    if not user:
        return jsonify({"error": "User not found"}), 404
    return jsonify({"data": user.to_dict()})


# =============================================================================
# Routes — User Management (admin)
# =============================================================================

@app.route("/api/v1/users", methods=["GET"])
@require_auth
@require_permission(Permission.READ_USERS.value)
def list_users():
    """List all users (requires read:users permission)."""
    page = request.args.get("page", 1, type=int)
    per_page = min(request.args.get("per_page", 20, type=int), 100)

    pagination = User.query.order_by(User.created_at.desc()).paginate(
        page=page, per_page=per_page, error_out=False
    )

    return jsonify({
        "data": [u.to_dict() for u in pagination.items],
        "meta": {
            "page": pagination.page,
            "per_page": pagination.per_page,
            "total": pagination.total,
        }
    })


@app.route("/api/v1/users/<user_id>/role", methods=["PUT"])
@require_auth
@require_permission(Permission.MANAGE_ROLES.value)
def update_role(user_id):
    """Update a user's role (requires manage:roles permission)."""
    data = request.get_json()
    new_role = data.get("role", "").lower() if data else ""

    if new_role not in ROLE_PERMISSIONS:
        return jsonify({"error": f"Invalid role. Must be one of: {', '.join(ROLE_PERMISSIONS.keys())}"}), 400

    user = db.session.get(User, user_id)
    if not user:
        return jsonify({"error": "User not found"}), 404

    old_role = user.role
    user.role = new_role

    log_audit("ROLE_UPDATED", "User", f"Changed {user.email} from {old_role} to {new_role}")
    db.session.commit()

    return jsonify({"message": "Role updated", "data": user.to_dict()})


@app.route("/api/v1/users/<user_id>/deactivate", methods=["POST"])
@require_auth
@require_permission(Permission.WRITE_USERS.value)
def deactivate_user(user_id):
    """Deactivate a user account."""
    user = db.session.get(User, user_id)
    if not user:
        return jsonify({"error": "User not found"}), 404

    if user.id == g.user_id:
        return jsonify({"error": "Cannot deactivate your own account"}), 400

    user.is_active = False
    # Revoke all tokens
    RefreshToken.query.filter_by(user_id=user_id, revoked=False).update({"revoked": True})

    log_audit("USER_DEACTIVATED", "User", f"Deactivated: {user.email}")
    db.session.commit()

    return jsonify({"message": "User deactivated", "data": user.to_dict()})


# =============================================================================
# Routes — Roles & Permissions
# =============================================================================

@app.route("/api/v1/roles", methods=["GET"])
@require_auth
def list_roles():
    """List all available roles and their permissions."""
    return jsonify({
        "data": {role: perms for role, perms in ROLE_PERMISSIONS.items()}
    })


# =============================================================================
# Routes — Audit Logs
# =============================================================================

@app.route("/api/v1/audit-logs", methods=["GET"])
@require_auth
@require_permission(Permission.READ_AUDIT.value)
def list_audit_logs():
    """List audit logs (requires read:audit permission)."""
    page = request.args.get("page", 1, type=int)
    per_page = min(request.args.get("per_page", 50, type=int), 100)
    action = request.args.get("action")
    user_id = request.args.get("user_id")

    query = AuditLog.query

    if action:
        query = query.filter(AuditLog.action == action)
    if user_id:
        query = query.filter(AuditLog.user_id == user_id)

    pagination = query.order_by(AuditLog.created_at.desc()).paginate(
        page=page, per_page=per_page, error_out=False
    )

    return jsonify({
        "data": [log.to_dict() for log in pagination.items],
        "meta": {
            "page": pagination.page,
            "per_page": pagination.per_page,
            "total": pagination.total,
        }
    })


# =============================================================================
# Database Initialization
# =============================================================================

def init_db():
    with app.app_context():
        db.create_all()


if __name__ == "__main__":
    init_db()
    app.run(debug=True, port=5002)
