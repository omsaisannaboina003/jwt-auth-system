# JWT Authentication System (Java + Spring Boot)

A RESTful backend for the machine test: user sign-up with OTP verification and a country restriction, JWT login and logout, Administrator-only Settings, and Product CRUD on PostgreSQL with pagination, sorting and filtering.

## Tech stack

- Java 17, Spring Boot 3.3 (Web, Security, Data JPA, Validation)
- PostgreSQL (H2 in-memory profile for running without a database)
- JJWT 0.12 (HS256 signed tokens)
- BCrypt password hashing
- springdoc-openapi (Swagger UI)
- JUnit 5 + MockMvc integration tests, plus a Postman collection

## Run it

Prerequisites: Java 17+, Maven 3.9+, and Docker (Docker Desktop, Rancher Desktop or Colima) for PostgreSQL.

**Option A — with PostgreSQL**

```bash
docker compose up -d                  # or: docker-compose up -d
mvn spring-boot:run
```

The container listens on host port **5433**, not 5432, so it doesn't clash with a PostgreSQL already installed on the machine. Connection settings can be changed with `DB_URL`, `DB_USERNAME` and `DB_PASSWORD`.

**Option B — without a database (H2 in memory)**

```bash
mvn spring-boot:run -Dspring-boot.run.profiles=h2
```

**Tests**

```bash
mvn test
```

- Swagger UI: http://localhost:8080/swagger-ui.html (click **Authorize** and paste the `accessToken`; with or without the `Bearer ` prefix both work)
- OpenAPI JSON: http://localhost:8080/v3/api-docs
- Postman: import `postman/JWT-Auth-System.postman_collection.json` and run the folders in order

## Endpoints

| Method | URL | Access | Purpose |
|---|---|---|---|
| POST | `/api/auth/signup` | Public | Register (validation, country check, OTP sent) |
| POST | `/api/auth/verify-otp` | Public | Activate the account with the 6-digit OTP |
| POST | `/api/auth/resend-otp` | Public | Issue a new OTP |
| POST | `/api/auth/login` | Public | Returns a JWT; a failed login redirects to `/api/error` |
| GET | `/api/error` | Public | Error endpoint → `"Login Failed"` |
| GET | `/api/dashboard` | Logged in | `"Welcome <Username>"` |
| GET | `/api/settings` | Administrator only | Standard User gets 403 |
| POST | `/api/auth/logout` | Logged in | `"<Username> Logged Out"`, token revoked |
| GET | `/api/products` | Logged in | List with filters, sorting and paging |
| POST | `/api/products` | Logged in | Create |
| GET | `/api/products/{id}` | Logged in | Read |
| PUT | `/api/products/{id}` | Logged in | Update |
| DELETE | `/api/products/{id}` | Logged in | Delete |

Product listing parameters: `name` (contains, case-insensitive), `category` (exact, case-insensitive), `minPrice`, `maxPrice`, `page` (0-based), `size` (1–100), `sortBy` (`id`, `name`, `price`, `category`, `quantity`, `createdAt`, `updatedAt`), `direction` (`asc`/`desc`).

## How each requirement is met

**Sign-up validation** (`SignupRequest`)
- Username: 8–50 characters (letters, digits, `.`, `_`, `-`).
- Email: valid email format and must contain `@` and `_`.
- Password: 8–12 characters with at least 1 capital letter, 1 small letter, 1 number and 1 special character.
- User Type: `"Standard User"` or `"Administrator"`; anything else returns 400.
- Every failing field is returned at once in `fieldErrors`.

**Country restriction** (`CountryService`)
- The caller's country comes from their IP address through an IP-geolocation lookup (ip-api.com). If the request comes from localhost, the lookup resolves the machine's own public IP, which is the user's current location.
- The blocked list is set in `app.geo.blocked-countries` (default: Syria, Afghanistan, Iran, North Korea, Cuba). A blocked country gets **403**.
- If the location cannot be determined, sign-up is refused (**503**). Set `app.geo.fail-open=true` to allow it instead.
- To test the restriction in Postman, send the header `X-Country-Code: IR`. This override only works while `app.geo.allow-header-override=true`; turn it off in production.

**OTP verification** (`OtpService`)
- A 6-digit OTP is generated with `SecureRandom`, stored only as a BCrypt hash, expires after 5 minutes, and allows at most 5 wrong attempts.
- An account cannot log in until its OTP is verified.
- No email provider is configured, so the OTP is written to the application log. While `app.otp.expose-in-response=true`, it is also returned as `devOtp` so Postman can use it. Set it to `false` once a real mail sender is plugged into `OtpService.deliver`.

**JWT login** (`JwtService`, `JwtAuthenticationFilter`)
- Each token is HS256-signed and carries `sub` (username), `role`, `jti` (unique id), `iss`, `iat` and `exp` (expiration time, 30 minutes by default).
- The signature, expiry and issuer are checked on every request.
- A successful login returns the token; then `GET /api/dashboard` returns `Welcome <Username>`.
- A failed login answers **303 See Other → `/api/error`**, which returns `Login Failed`. Postman follows the redirect automatically.

**Role management**
- `/api/settings` requires `ROLE_ADMINISTRATOR`, configured in `SecurityConfig`.

**Logout** (`TokenBlacklistService`)
- Logout adds the token's `jti` to an in-memory revocation list until the token expires. Expired entries are purged every minute.
- A revoked token gets **401** on every endpoint, including Dashboard.

**Security and error handling**
- Passwords are hashed with BCrypt (strength 12) and never stored in plain text.
- The app is stateless with no server sessions, and errors come back as JSON 401/403 responses.
- JPA and Criteria queries are parameterised. `LIKE` wildcards are escaped, and `sortBy` is checked against a whitelist.
- `GlobalExceptionHandler` returns the same JSON error shape everywhere and never exposes stack traces or SQL.

## Configuration (environment variables)

| Variable | Default | Notes |
|---|---|---|
| `JWT_SECRET` | dev key | Base64, ≥ 32 bytes. **Set your own in production** (`openssl rand -base64 48`) |
| `JWT_EXPIRATION_MINUTES` | 30 | Token lifetime |
| `OTP_EXPOSE` | true | Return the OTP in API responses (testing only) |
| `GEO_HEADER_OVERRIDE` | true | Accept the `X-Country-Code` test header |
| `GEO_FAIL_OPEN` | false | Allow sign-up when location lookup fails |

## Notes

- Logout revocations are held in memory, matching the "in-memory" wording of the brief. If you run several instances, move them to Redis or a database table.
- The brief also lists Express.js and a frontend, but it gives no frontend specification, so this repository covers the Java/Spring Boot backend.
