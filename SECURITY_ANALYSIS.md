# Security Analysis Report

**Project:** Infrastructure Control Panel
**Date:** 2026-02-23
**Scope:** Full-stack application (Express.js backend, React frontend, SQLite database)

---

## Executive Summary

This report identifies **22 security findings** across the Infrastructure Control Panel application. The application implements some positive security practices (parameterized SQL queries, bcrypt password hashing, input validation via express-validator, role-based access control), but has several critical and high-severity gaps that must be addressed before production deployment.

| Severity | Count |
|----------|-------|
| CRITICAL | 4     |
| HIGH     | 6     |
| MEDIUM   | 7     |
| LOW      | 5     |

---

## CRITICAL Severity

### C1: AWS Credentials Exposed in Client-Side Bundle

**Files:**
- `src/store/services.ts:159-162`
- `src/components/AddSecretModal.tsx:18-21`
- `src/components/LogGroups.tsx` (AWS client initialization)

**Issue:** AWS SDK clients are instantiated in frontend code using `VITE_`-prefixed environment variables. Vite embeds all `VITE_*` variables directly into the JavaScript bundle served to browsers.

```typescript
credentials: {
  accessKeyId: import.meta.env.VITE_AWS_ACCESS_KEY_ID || "123",
  secretAccessKey: import.meta.env.VITE_AWS_SECRET_ACCESS_KEY || "123",
}
```

**Impact:** Any user with browser DevTools can extract AWS credentials from the JavaScript source, network requests, or application memory. These credentials grant access to EC2, ECS, ALB, Secrets Manager, and CloudWatch.

**Recommendation:** Move all AWS SDK calls to backend API endpoints. The frontend should call your Express server, which makes AWS calls using server-side credentials that are never exposed to the client.

---

### C2: No Authentication Middleware on Protected Endpoints

**File:** `src/server.ts`

**Issue:** Multiple endpoints that expose sensitive data have zero authentication checks:

| Endpoint | Line | Data Exposed |
|----------|------|-------------|
| `GET /api/users` | 530 | All user accounts (usernames, emails, roles) |
| `GET /api/invitations` | 389 | All invitation tokens and metadata |
| `GET /api/approval-requests` | 548 | All pending registration requests |
| `GET /api/user-logs` | 629 | Full audit trail of all user actions |

**Impact:** Any unauthenticated HTTP client can enumerate all users, read audit logs, and obtain pending invitation tokens. There is no session token, JWT, or any form of request authentication on these routes.

**Recommendation:** Implement JWT-based authentication middleware. Issue tokens on login, validate on every protected route, and enforce role-based access (admin-only for user management endpoints).

---

### C3: Spoofable Admin Authorization

**File:** `src/server.ts:485-497, 680-691`

**Issue:** Admin-only destructive operations (`DELETE /api/invitations/:id`, `DELETE /api/users/:id`) accept `adminId` from the request body and trust it without authentication:

```typescript
app.delete("/api/users/:id", (req, res) => {
  const { adminId } = req.body
  const admin = db.prepare("SELECT id, role, username FROM users WHERE id = ?").get(adminId)
  if (admin.role !== "admin") { ... }
})
```

Any attacker who knows (or guesses) an admin user ID can pass it in the request body to authorize destructive operations.

**Impact:** Complete bypass of admin authorization for user and invitation deletion.

**Recommendation:** Derive the authenticated user's identity from a verified JWT or session token, never from client-supplied request body fields.

---

### C4: Unauthenticated Audit Log Injection

**File:** `src/server.ts:647-675`

**Issue:** `POST /api/log-action` accepts `userId`, `username`, `action`, `resource`, and `details` from the request body with no authentication. Any client can inject arbitrary audit log entries impersonating any user.

```typescript
app.post("/api/log-action",
  body("userId").isNumeric(),
  body("username").isString(),
  // ... no auth check
)
```

**Impact:** The audit trail, which is relied upon for security monitoring, can be poisoned with false entries or used to frame other users.

**Recommendation:** Authenticate the request and derive `userId`/`username` from the verified session, not from client input.

---

## HIGH Severity

### H1: Unrestricted CORS Policy

**File:** `src/server.ts:63`

```typescript
app.use(cors())
```

**Issue:** CORS is enabled with default settings, allowing requests from **any origin**. Combined with the lack of authentication (C2), any website on the internet can make API requests to this server using a visitor's browser.

**Recommendation:** Configure CORS with an explicit allowlist of trusted origins:
```typescript
app.use(cors({ origin: ['https://your-app.example.com'], credentials: true }))
```

---

### H2: Missing Security Headers

**File:** `src/server.ts`

**Issue:** No HTTP security headers are configured. The following protections are absent:

- `Content-Security-Policy` (XSS mitigation)
- `X-Frame-Options` (clickjacking)
- `X-Content-Type-Options` (MIME sniffing)
- `Strict-Transport-Security` (HTTPS enforcement)
- `Referrer-Policy` (information leakage)
- `Permissions-Policy` (feature restrictions)

**Recommendation:** Add the `helmet` middleware:
```typescript
import helmet from 'helmet';
app.use(helmet());
```

---

### H3: No Rate Limiting

**File:** `src/server.ts`

**Issue:** No rate limiting on any endpoint, including authentication routes (`/api/login`, `/api/register`, `/api/accept-invitation`).

**Impact:** Enables brute-force password attacks, credential stuffing, and denial of service.

**Recommendation:** Add `express-rate-limit`, with stricter limits on auth endpoints:
```typescript
import rateLimit from 'express-rate-limit';
app.use('/api/login', rateLimit({ windowMs: 15 * 60 * 1000, max: 10 }));
```

---

### H4: Default Admin Credentials

**File:** `src/server.ts:146-155`

```typescript
const hashedPassword = bcrypt.hashSync(PASSWORD_PEPPER + "admin", 10)
db.prepare(`INSERT INTO users ...`).run("admin", hashedPassword, "admin@example.com", "admin", 1, now)
console.log("Default admin user created with username: admin, password: admin")
```

**Issue:** A default admin account is created with `admin`/`admin` credentials on first startup. The plaintext password is logged to console.

**Impact:** If the default password is not changed, any attacker can gain full admin access.

**Recommendation:** Generate a random initial password, display it once, require a forced password change on first login, and never log credentials.

---

### H5: No HTTPS Enforcement

**Issue:** The server listens on plain HTTP with no TLS configuration or HTTPS redirect. No HSTS header is set.

**Impact:** Credentials, session data, and AWS operations are transmitted in plaintext, vulnerable to interception.

**Recommendation:** Terminate TLS at a reverse proxy (nginx, ALB) or configure Node.js HTTPS. Add HSTS headers via helmet.

---

### H6: No CSRF Protection

**Issue:** No CSRF tokens are implemented on any state-changing endpoints (POST, DELETE). Combined with the permissive CORS (H1), cross-site request forgery attacks are feasible.

**Recommendation:** Implement CSRF protection using the double-submit cookie pattern or a dedicated CSRF middleware.

---

## MEDIUM Severity

### M1: Weak Password Policy

**File:** `src/server.ts:263`

```typescript
body("password").isString().isLength({ min: 6 })
```

Only a 6-character minimum length is enforced. No requirements for uppercase, lowercase, digits, or special characters.

**Recommendation:** Enforce a minimum of 12 characters, or integrate a password strength library (e.g., `zxcvbn`).

---

### M2: No Request Body Size Limit

**File:** `src/server.ts:64`

```typescript
app.use(express.json())
```

No `limit` option is set, defaulting to 100kb. While Express has a default, explicitly setting a conservative limit protects against payload-based DoS.

**Recommendation:** `app.use(express.json({ limit: '10kb' }))`

---

### M3: Invitation Token in API Response

**File:** `src/server.ts:376-380`

Invitation tokens are returned directly in the HTTP response body. If responses are logged or intercepted, tokens can be stolen.

**Recommendation:** Send invitation tokens only via secure email links, not in API responses visible to the frontend.

---

### M4: Missing URL Parameter Validation

**File:** `src/server.ts:485-486, 567, 680`

`DELETE /api/invitations/:id`, `POST /api/approval-requests/:id`, and `DELETE /api/users/:id` do not validate the `:id` URL parameter with express-validator. While parameterized queries prevent SQL injection, unexpected input could cause unintended behavior.

**Recommendation:** Add `param("id").isInt()` validation to all parameterized routes.

---

### M5: Password Pepper Empty in Development

**File:** `src/server.ts:41`

```typescript
const PASSWORD_PEPPER = process.env.PASSWORD_PEPPER || ""
```

In development, `PASSWORD_PEPPER` defaults to an empty string. Passwords hashed in development are not portable to production (where a pepper is required), and the empty pepper provides no additional security.

**Recommendation:** Require a pepper in all environments or remove the pepper mechanism and rely solely on bcrypt's built-in salt.

---

### M6: SQLite Database File in Application Directory

**File:** `infrastructure_manager.db` (project root)

The database file sits in the application directory with no encryption. If filesystem access is compromised, the entire database (including password hashes) is exposed.

**Recommendation:** Store the database outside the web-accessible directory, apply strict file permissions, and consider SQLite encryption extensions for production.

---

### M7: Mock Data Fallback Without Indication

**File:** `src/store/services.ts` (multiple locations)

When AWS API calls fail, the application silently falls back to mock/test data. Operators may believe they are viewing real infrastructure state when they are not.

**Recommendation:** Display clear error indicators when real data is unavailable. Never silently substitute test data in a production context.

---

## LOW Severity

### L1: Health Check Leaks Error Details

**File:** `src/server.ts:185-188`

```typescript
message: error instanceof Error ? error.message : "Unknown error"
```

Error messages from failed health checks are returned directly to the client, potentially revealing internal implementation details.

**Recommendation:** Return generic error messages to clients; log details server-side only.

---

### L2: Console Logging of Sensitive Information

**File:** `src/server.ts:155` and various locations

Plaintext credentials and environment details are logged to stdout:
- `"Default admin user created with username: admin, password: admin"`
- `"Secrets loaded into environment variables"`

**Recommendation:** Remove credential logging. Gate debug-level output behind `NODE_ENV` checks.

---

### L3: Inconsistent AWS SDK Dependency Versions

**File:** `package.json:16-21`

AWS SDK packages use a mix of versions (`^3.529.1` and `^3.782.0`). Version inconsistencies can lead to unexpected behavior and missed security patches.

**Recommendation:** Align all `@aws-sdk/*` packages to the same version.

---

### L4: No Docker Health Check

**File:** `Dockerfile`

No `HEALTHCHECK` instruction is defined. Container orchestrators cannot automatically detect if the application is unresponsive.

**Recommendation:** Add a health check:
```dockerfile
HEALTHCHECK --interval=30s --timeout=3s CMD node -e "require('http').get('http://localhost:3000/health', (r) => { if (r.statusCode !== 200) process.exit(1) })"
```

---

### L5: `@types/*` Packages in Production Dependencies

**File:** `package.json:22-23`

`@types/cors` and `@types/express` are listed under `dependencies` instead of `devDependencies`. These add unnecessary weight to the production image.

**Recommendation:** Move type definition packages to `devDependencies`.

---

## Positive Security Practices Observed

| Practice | Details |
|----------|---------|
| Parameterized SQL queries | All database queries use prepared statements with parameter binding (no string concatenation) |
| Password hashing | bcrypt with cost factor 10, plus optional pepper |
| Input validation | express-validator used on POST endpoints for type/format checking |
| Role-based access control | Three roles (admin, write, readonly) with backend enforcement on some endpoints |
| Invitation token generation | `crypto.randomBytes(32)` produces cryptographically secure tokens |
| Token expiration | Invitation tokens expire after 7 days with server-side enforcement |
| Audit logging | User actions logged to `user_logs` table with timestamps |
| Non-root Docker user | Production container runs as `appuser`, not root |
| `.env` in `.gitignore` | Environment file excluded from version control |
| Password excluded from API responses | User queries explicitly select columns, omitting `password` |
| Database transactions | Atomic operations for multi-step user creation flows |

---

## Recommended Priority Actions

1. **Implement JWT authentication middleware** - Issue tokens on login, validate on all protected routes (addresses C2, C3, C4)
2. **Move AWS operations to backend** - Remove all `VITE_AWS_*` credentials from frontend code (addresses C1)
3. **Restrict CORS origins** - Configure explicit allowlist (addresses H1)
4. **Add helmet middleware** - Security headers with one line of code (addresses H2)
5. **Add rate limiting** - Protect auth endpoints from brute force (addresses H3)
6. **Change default admin flow** - Random password, forced change on first login (addresses H4)
7. **Add CSRF protection** - Prevent cross-site request forgery (addresses H6)
8. **Enforce HTTPS** - TLS termination at proxy or application level (addresses H5)
9. **Strengthen password policy** - Minimum 12 chars with complexity requirements (addresses M1)
10. **Run `npm audit`** - Check for known dependency vulnerabilities (addresses L3)
