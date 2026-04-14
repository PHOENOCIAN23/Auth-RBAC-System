"""
Test Suite for Auth & RBAC System
==================================
Covers: registration, login, tokens, refresh, RBAC permissions,
account lockout, rate limiting, audit logging, and user management.
"""

import pytest
import json
import time
from app import (app, db, User, RefreshToken, AuditLog,
                 create_access_token, ROLE_PERMISSIONS, reset_rate_limits)


VALID_PASSWORD = "SecurePass1"


@pytest.fixture(autouse=True)
def clean_rate_limits():
    reset_rate_limits()
    yield
    reset_rate_limits()


@pytest.fixture
def client():
    app.config["SQLALCHEMY_DATABASE_URI"] = "sqlite:///:memory:"
    app.config["TESTING"] = True
    app.config["SECRET_KEY"] = "test-secret"
    app.config["ACCESS_TOKEN_EXPIRY"] = 300

    with app.test_client() as client:
        with app.app_context():
            db.create_all()
        yield client
        with app.app_context():
            db.drop_all()


@pytest.fixture
def registered_user(client):
    """Register and return a viewer user."""
    resp = client.post("/api/v1/auth/register", json={
        "email": "user@test.com", "password": VALID_PASSWORD, "full_name": "Test User"
    }, content_type="application/json")
    return json.loads(resp.data)["data"]


@pytest.fixture
def auth_tokens(client, registered_user):
    """Login and return tokens."""
    resp = client.post("/api/v1/auth/login", json={
        "email": "user@test.com", "password": VALID_PASSWORD
    }, content_type="application/json")
    return json.loads(resp.data)["data"]


@pytest.fixture
def admin_tokens(client):
    """Create an admin user and return tokens."""
    client.post("/api/v1/auth/register", json={
        "email": "admin@test.com", "password": VALID_PASSWORD, "full_name": "Admin"
    }, content_type="application/json")

    with app.app_context():
        user = User.query.filter_by(email="admin@test.com").first()
        user.role = "admin"
        db.session.commit()

    resp = client.post("/api/v1/auth/login", json={
        "email": "admin@test.com", "password": VALID_PASSWORD
    }, content_type="application/json")
    return json.loads(resp.data)["data"]


def auth_header(token):
    return {"Authorization": f"Bearer {token}", "Content-Type": "application/json"}


# =============================================================================
# Health
# =============================================================================

class TestHealth:
    def test_health(self, client):
        resp = client.get("/health")
        assert resp.status_code == 200


# =============================================================================
# Registration
# =============================================================================

class TestRegistration:
    def test_register_success(self, client):
        resp = client.post("/api/v1/auth/register", json={
            "email": "new@test.com", "password": VALID_PASSWORD, "full_name": "New User"
        }, content_type="application/json")
        assert resp.status_code == 201
        data = json.loads(resp.data)["data"]
        assert data["email"] == "new@test.com"
        assert data["role"] == "viewer"

    def test_register_duplicate_email(self, client, registered_user):
        resp = client.post("/api/v1/auth/register", json={
            "email": "user@test.com", "password": VALID_PASSWORD, "full_name": "Dupe"
        }, content_type="application/json")
        assert resp.status_code == 409

    def test_register_weak_password(self, client):
        resp = client.post("/api/v1/auth/register", json={
            "email": "weak@test.com", "password": "short", "full_name": "Weak"
        }, content_type="application/json")
        assert resp.status_code == 400
        assert "details" in json.loads(resp.data)

    def test_register_invalid_email(self, client):
        resp = client.post("/api/v1/auth/register", json={
            "email": "not-an-email", "password": VALID_PASSWORD, "full_name": "Bad Email"
        }, content_type="application/json")
        assert resp.status_code == 400

    def test_register_missing_fields(self, client):
        resp = client.post("/api/v1/auth/register", json={
            "email": "only@email.com"
        }, content_type="application/json")
        assert resp.status_code == 400


# =============================================================================
# Login
# =============================================================================

class TestLogin:
    def test_login_success(self, client, registered_user):
        resp = client.post("/api/v1/auth/login", json={
            "email": "user@test.com", "password": VALID_PASSWORD
        }, content_type="application/json")
        assert resp.status_code == 200
        data = json.loads(resp.data)["data"]
        assert "access_token" in data
        assert "refresh_token" in data
        assert data["token_type"] == "Bearer"

    def test_login_wrong_password(self, client, registered_user):
        resp = client.post("/api/v1/auth/login", json={
            "email": "user@test.com", "password": "WrongPass1"
        }, content_type="application/json")
        assert resp.status_code == 401

    def test_login_nonexistent_user(self, client):
        resp = client.post("/api/v1/auth/login", json={
            "email": "nobody@test.com", "password": VALID_PASSWORD
        }, content_type="application/json")
        assert resp.status_code == 401

    def test_account_lockout_after_5_failures(self, client, registered_user):
        for _ in range(5):
            client.post("/api/v1/auth/login", json={
                "email": "user@test.com", "password": "WrongPass1"
            }, content_type="application/json")

        # 6th attempt should be locked even with correct password
        resp = client.post("/api/v1/auth/login", json={
            "email": "user@test.com", "password": VALID_PASSWORD
        }, content_type="application/json")
        assert resp.status_code == 423

    def test_failed_attempts_reset_on_success(self, client, registered_user):
        # Fail 3 times
        for _ in range(3):
            client.post("/api/v1/auth/login", json={
                "email": "user@test.com", "password": "WrongPass1"
            }, content_type="application/json")

        # Succeed
        resp = client.post("/api/v1/auth/login", json={
            "email": "user@test.com", "password": VALID_PASSWORD
        }, content_type="application/json")
        assert resp.status_code == 200

        # Should be able to fail again without lockout
        for _ in range(3):
            client.post("/api/v1/auth/login", json={
                "email": "user@test.com", "password": "WrongPass1"
            }, content_type="application/json")

        resp = client.post("/api/v1/auth/login", json={
            "email": "user@test.com", "password": VALID_PASSWORD
        }, content_type="application/json")
        assert resp.status_code == 200


# =============================================================================
# Token Verification
# =============================================================================

class TestTokens:
    def test_access_protected_endpoint(self, client, auth_tokens):
        resp = client.get("/api/v1/auth/me", headers=auth_header(auth_tokens["access_token"]))
        assert resp.status_code == 200
        assert json.loads(resp.data)["data"]["email"] == "user@test.com"

    def test_no_token_rejected(self, client):
        resp = client.get("/api/v1/auth/me")
        assert resp.status_code == 401

    def test_invalid_token_rejected(self, client):
        resp = client.get("/api/v1/auth/me", headers=auth_header("invalid.token"))
        assert resp.status_code == 401

    def test_expired_token_rejected(self, client, registered_user):
        with app.app_context():
            user = User.query.filter_by(email="user@test.com").first()
            # Create token that expires immediately
            app.config["ACCESS_TOKEN_EXPIRY"] = -1
            token = create_access_token(user.id, user.role, user.permissions)
            app.config["ACCESS_TOKEN_EXPIRY"] = 300

        resp = client.get("/api/v1/auth/me", headers=auth_header(token))
        assert resp.status_code == 401


# =============================================================================
# Refresh Tokens
# =============================================================================

class TestRefresh:
    def test_refresh_token(self, client, auth_tokens):
        resp = client.post("/api/v1/auth/refresh", json={
            "refresh_token": auth_tokens["refresh_token"]
        }, content_type="application/json")
        assert resp.status_code == 200
        data = json.loads(resp.data)["data"]
        assert "access_token" in data
        assert "refresh_token" in data

    def test_old_refresh_token_revoked(self, client, auth_tokens):
        """After refresh, the old token should be revoked."""
        old_refresh = auth_tokens["refresh_token"]

        # Use it once
        client.post("/api/v1/auth/refresh", json={
            "refresh_token": old_refresh
        }, content_type="application/json")

        # Try again with old token
        resp = client.post("/api/v1/auth/refresh", json={
            "refresh_token": old_refresh
        }, content_type="application/json")
        assert resp.status_code == 401

    def test_invalid_refresh_token(self, client):
        resp = client.post("/api/v1/auth/refresh", json={
            "refresh_token": "fake-token"
        }, content_type="application/json")
        assert resp.status_code == 401


# =============================================================================
# RBAC Permissions
# =============================================================================

class TestRBAC:
    def test_viewer_cannot_list_users(self, client, auth_tokens):
        """Viewer role lacks read:users permission."""
        resp = client.get("/api/v1/users", headers=auth_header(auth_tokens["access_token"]))
        assert resp.status_code == 403

    def test_admin_can_list_users(self, client, admin_tokens):
        resp = client.get("/api/v1/users", headers=auth_header(admin_tokens["access_token"]))
        assert resp.status_code == 200

    def test_viewer_cannot_read_audit(self, client, auth_tokens):
        resp = client.get("/api/v1/audit-logs", headers=auth_header(auth_tokens["access_token"]))
        assert resp.status_code == 403

    def test_admin_can_read_audit(self, client, admin_tokens):
        resp = client.get("/api/v1/audit-logs", headers=auth_header(admin_tokens["access_token"]))
        assert resp.status_code == 200

    def test_anyone_can_view_roles(self, client, auth_tokens):
        resp = client.get("/api/v1/roles", headers=auth_header(auth_tokens["access_token"]))
        assert resp.status_code == 200
        data = json.loads(resp.data)["data"]
        assert "admin" in data
        assert "viewer" in data


# =============================================================================
# User Management
# =============================================================================

class TestUserManagement:
    def test_admin_can_change_role(self, client, admin_tokens, registered_user):
        user_id = registered_user["id"]
        resp = client.put(f"/api/v1/users/{user_id}/role",
                          headers=auth_header(admin_tokens["access_token"]),
                          json={"role": "manager"})
        assert resp.status_code == 200
        assert json.loads(resp.data)["data"]["role"] == "manager"

    def test_viewer_cannot_change_role(self, client, auth_tokens, registered_user):
        resp = client.put(f"/api/v1/users/{registered_user['id']}/role",
                          headers=auth_header(auth_tokens["access_token"]),
                          json={"role": "admin"})
        assert resp.status_code == 403

    def test_invalid_role_rejected(self, client, admin_tokens, registered_user):
        resp = client.put(f"/api/v1/users/{registered_user['id']}/role",
                          headers=auth_header(admin_tokens["access_token"]),
                          json={"role": "superuser"})
        assert resp.status_code == 400

    def test_admin_can_deactivate_user(self, client, admin_tokens, registered_user):
        resp = client.post(f"/api/v1/users/{registered_user['id']}/deactivate",
                           headers=auth_header(admin_tokens["access_token"]))
        assert resp.status_code == 200
        assert json.loads(resp.data)["data"]["is_active"] is False

    def test_cannot_deactivate_self(self, client, admin_tokens):
        user_id = admin_tokens["user"]["id"]
        resp = client.post(f"/api/v1/users/{user_id}/deactivate",
                           headers=auth_header(admin_tokens["access_token"]))
        assert resp.status_code == 400


# =============================================================================
# Logout
# =============================================================================

class TestLogout:
    def test_logout_revokes_tokens(self, client, auth_tokens):
        resp = client.post("/api/v1/auth/logout",
                           headers=auth_header(auth_tokens["access_token"]))
        assert resp.status_code == 200

        # Refresh token should now be revoked
        resp = client.post("/api/v1/auth/refresh", json={
            "refresh_token": auth_tokens["refresh_token"]
        }, content_type="application/json")
        assert resp.status_code == 401


# =============================================================================
# Audit Logging
# =============================================================================

class TestAuditLogs:
    def test_login_creates_audit_entry(self, client, admin_tokens):
        resp = client.get("/api/v1/audit-logs",
                          headers=auth_header(admin_tokens["access_token"]))
        logs = json.loads(resp.data)["data"]
        actions = [log["action"] for log in logs]
        assert "LOGIN_SUCCESS" in actions

    def test_failed_login_logged(self, client, admin_tokens, registered_user):
        client.post("/api/v1/auth/login", json={
            "email": "user@test.com", "password": "WrongPass1"
        }, content_type="application/json")

        resp = client.get("/api/v1/audit-logs?action=LOGIN_FAILED",
                          headers=auth_header(admin_tokens["access_token"]))
        logs = json.loads(resp.data)["data"]
        assert len(logs) >= 1

    def test_registration_logged(self, client, admin_tokens):
        resp = client.get("/api/v1/audit-logs?action=USER_REGISTERED",
                          headers=auth_header(admin_tokens["access_token"]))
        logs = json.loads(resp.data)["data"]
        assert len(logs) >= 1


if __name__ == "__main__":
    pytest.main([__file__, "-v"])
