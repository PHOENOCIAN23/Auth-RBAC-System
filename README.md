# Authentication & RBAC System

A security-first authentication service with role-based access control, JWT-style tokens, refresh token rotation, account lockout, rate limiting, and immutable audit logging. Built for banking and fintech applications.

## Features

- **User Registration** — Email validation, password policy enforcement
- **JWT-Style Tokens** — Signed access tokens with configurable expiry
- **Refresh Token Rotation** — Old tokens revoked on refresh (prevents replay)
- **Role-Based Access Control** — 4 roles (admin, manager, teller, viewer) with granular permissions
- **Account Lockout** — Auto-lock after 5 failed login attempts (15-minute cooldown)
- **Rate Limiting** — Per-IP sliding window on login and registration endpoints
- **Password Security** — PBKDF2-SHA256 hashing with unique salts
- **Immutable Audit Trail** — Every auth event logged with timestamps and IPs
- **User Management** — Role assignment, account deactivation

## Roles & Permissions

| Role | Permissions |
|------|-------------|
| **admin** | Full access — all read/write, role management, audit logs |
| **manager** | Read/write accounts & transactions, read users & audit |
| **teller** | Read accounts, read/write transactions |
| **viewer** | Read-only access to accounts and transactions |

## Tech Stack

- **Python 3.10+** / **Flask** / **SQLAlchemy**
- **Pytest** — 32 tests covering auth flows, RBAC, lockout, and audit

## Quick Start

```bash
git clone https://github.com/yourusername/auth-rbac-system.git
cd auth-rbac-system
python -m venv venv && source venv/bin/activate
pip install -r requirements.txt
python app.py        # Runs on :5002
pytest test_app.py -v
```

## API Reference

### Authentication

| Method | Endpoint | Auth | Description |
|--------|----------|------|-------------|
| `POST` | `/api/v1/auth/register` | No | Register new user |
| `POST` | `/api/v1/auth/login` | No | Login, receive tokens |
| `POST` | `/api/v1/auth/refresh` | No | Refresh access token |
| `POST` | `/api/v1/auth/logout` | Yes | Revoke all refresh tokens |
| `GET` | `/api/v1/auth/me` | Yes | Get current user profile |

### User Management (requires permissions)

| Method | Endpoint | Permission | Description |
|--------|----------|------------|-------------|
| `GET` | `/api/v1/users` | `read:users` | List all users |
| `PUT` | `/api/v1/users/:id/role` | `manage:roles` | Change user role |
| `POST` | `/api/v1/users/:id/deactivate` | `write:users` | Deactivate account |

### Other

| Method | Endpoint | Permission | Description |
|--------|----------|------------|-------------|
| `GET` | `/api/v1/roles` | Any auth | List roles & permissions |
| `GET` | `/api/v1/audit-logs` | `read:audit` | View audit trail |

## Example Flow

```bash
# Register
curl -X POST http://localhost:5002/api/v1/auth/register \
  -H "Content-Type: application/json" \
  -d '{"email": "alice@bank.com", "password": "SecurePass1", "full_name": "Alice Okoro"}'

# Login
curl -X POST http://localhost:5002/api/v1/auth/login \
  -H "Content-Type: application/json" \
  -d '{"email": "alice@bank.com", "password": "SecurePass1"}'
# Returns: { access_token, refresh_token, ... }

# Access protected resource
curl http://localhost:5002/api/v1/auth/me \
  -H "Authorization: Bearer <access_token>"

# Refresh when token expires
curl -X POST http://localhost:5002/api/v1/auth/refresh \
  -H "Content-Type: application/json" \
  -d '{"refresh_token": "<refresh_token>"}'
```

## Security Design Decisions

- **PBKDF2 with unique salts**: Each password is hashed with 100,000 iterations and a unique 16-byte salt, making rainbow table attacks infeasible.
- **Refresh token rotation**: Each refresh creates a new token and revokes the old one. If a stolen token is used after the legitimate user refreshes, it fails — detecting compromise.
- **Constant-time comparison**: All secret comparisons use `hmac.compare_digest` to prevent timing attacks.
- **Account lockout**: 5 failed attempts triggers a 15-minute lock. Counter resets on successful login.
- **Separation of access/refresh tokens**: Short-lived access tokens (15 min) limit damage from token theft. Long-lived refresh tokens (7 days) are stored hashed in the database.

## License

MIT
