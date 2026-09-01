# TimeFrontiers API Auth (Server)

Server-side verification, replay protection, rate limiting, and sanitized audit
logging for the TimeFrontiers HMAC protocol.

> Private package — for TimeFrontiers applications only.

## Requirements

- PHP 8.5 or later with JSON and sodium;
- `timefrontiers/api-auth-client:^1.1` (1.1.1+ for public selectors);
- `timefrontiers/php-sql-database:^1.1`; and
- MySQL 8.0.29+ or MariaDB 10.6+ for the database stores.

Install the fresh schema from `database/schema.sql`. Existing 1.0 hosts must
follow `UPGRADING.md` and apply `database/migrations/1.1.0.sql` before deploying
the PHP code.

## Protocol contract

API Auth 1.1 consumes the published client package's protocol implementation
and fixtures. It retains the six canonical lines from 1.0:

```text
public credential selector (or legacy numeric app ID)
uppercase HTTP method
exact origin-form request-target
Unix timestamp
32-character lowercase hexadecimal nonce
body hash (or an empty final line)
```

The request-target is the exact path and query bytes received by PHP. Query
ordering, escaping, and repeated keys are significant. Proxies must preserve
those bytes. Absolute URLs, fragments, control characters, spaces, and targets
longer than the configured bound are rejected.

An empty body has an empty canonical body-hash line and sends no
`X-Body-Hash`. Every non-empty body requires its lowercase SHA-256 hash. This
includes the one-byte body `"0"`.

Current clients send the explicit stable public app selector in
`X-App-Selector`, even when the app name is numeric. The server
resolves that unique name and keeps the resulting numeric persistence ID
internal. Canonical positive numeric `X-App-Id` remains accepted only for the
documented migration window. A request must send exactly one of these headers,
and that value is the first canonical HMAC line.

`X-Public-Key` is an optional key cross-check. It is not canonical, so correctly
signed legacy requests without it remain accepted during migration.

Framework-supplied `RequestContext` objects and contexts resolved from globals
have the same body, header, method, target, HTTPS, and network bounds. Supplying
a context directly never bypasses request-size enforcement.

## Configuration

```php
use TimeFrontiers\Auth\Config;

$config = new Config([
  'default_ttl' => 30,
  'max_ttl' => 300,
  'clock_skew_tolerance' => 30,
  'enforce_https' => true,
  'trusted_proxies' => ['10.20.0.0/16', '2001:db8:1234::/48'],
  'rate_window_seconds' => 3600,
  'max_rate_limit' => 1_000_000,
  'log_retention_days' => 30,
  'secret_overlap_seconds' => 300,
]);
```

The equivalent environment names are prefixed with `AUTH_`; trusted proxies
are a JSON list in `AUTH_TRUSTED_PROXIES`. Boolean strings are parsed
case-insensitively. Development mode or disabled HTTPS also requires the
explicit `AUTH_ALLOW_INSECURE_DEVELOPMENT=true` acknowledgement.

`allowed_ips_bypass` was removed. It never bypasses authentication in 1.1.

### Trusted proxies

Forwarded IP and protocol headers are honored only when `REMOTE_ADDR` is in a
configured IPv4/IPv6 CIDR. `X-Forwarded-For` is validated in full and walked
right-to-left until the first untrusted hop. Direct requests cannot spoof
`CF-Connecting-IP`, `X-Forwarded-For`, `X-Real-IP`, or
`X-Forwarded-Proto` to satisfy an app allowlist or HTTPS policy.

## Secret encryption and rotation

HMAC verification needs recoverable key material. New and rotated secrets are
encrypted with sodium secretbox under an application-managed 32-byte keyring:

```php
use TimeFrontiers\Auth\Authenticator;
use TimeFrontiers\Auth\Secret\SodiumSecretCipher;

// Load raw keys from a secret manager; never commit or log them.
$cipher = new SodiumSecretCipher('auth-kek-2026-08', [
  'auth-kek-2026-08' => $raw32ByteKey,
  'auth-kek-2026-05' => $previousRaw32ByteKey,
]);

$auth = Authenticator::create($database, $config, $cipher);
$app = $auth->authenticate();
```

Key IDs identify encryption keys and are not secret. Keep retired encryption
keys available until no database row references them. A secret rotation moves
the current HMAC secret into a bounded previous slot and returns only the newly
created secret. The old secret is never returned. Legacy plaintext 1.0 rows
remain readable only for migration; the first encrypted rotation moves that
plaintext into the bounded previous slot. Clear expired overlap material with
the cleanup job in `UPGRADING.md`.

Normal `App` projections never select, hydrate, serialize, or debug secret
columns. The cipher, resolver, authentication record, application repository,
authenticator, encrypted-secret value, and request context reject serialization
and expose only redacted debug information. This prevents recursive object dumps
from exposing master keys, HMAC secrets, signatures, request bodies, or targets.
Use `AppRepository::createWithCredentials()` for package-generated credentials
and reveal its one-time secret exactly once. The compatibility `create()`
method requires a caller-supplied secret so it cannot silently discard a newly
generated credential.

## Replay and rate semantics

Nonce consumption is an atomic plain insert into a per-app unique key.
Confirmed duplicate-key error 1062 means replay; every other database failure
is `AUTH_UNAVAILABLE`, not replay.

Rate limiting is an atomic fixed window. It runs only after app status, IP,
body, timestamp, and HMAC verification. The database result includes remaining
and reset metadata internally. A limiter outage fails closed. The default
window is one hour and each app's positive `rate_limit` is bounded by
configuration.

## Audit logging

The default logger stores `/[REDACTED]` for every non-root route and records no
query keys. A host may inject a route sanitizer that returns reviewed templates
such as `/users/{id}` and an explicit allowlist of non-sensitive query keys.
Bare query components, malformed encodings, duplicates, sensitive key names,
and every key outside that allowlist are discarded. Query values, bodies,
signatures, nonces, HMAC secrets, encryption keys, SQL, driver messages, and
trusted-network configuration are never stored.

Failed attempts may have a null app ID and carry a bounded safe reason code.
Failures during request-context construction use a minimal context containing
no headers, body, target, query, or user agent. Logging writes remain best
effort and cannot turn successful authentication into failure.
`RequestLogger::getStats()` instead throws the stable `RepositoryException`
operation `request_log_stats` when its read fails; it never presents a database
outage as empty statistics.

## Developer public-code compatibility

New developer codes use the registered `341` prefix. Immutable `031` codes
created by published 1.0 releases remain valid for lookup and hydration after
migration, but the repository refuses to create a new `031` identity. Do not
rewrite existing public codes during the 1.1 deployment.

## Stable client errors

`AuthException::toClientArray()` exposes only a stable code and safe message.
Typical HTTP mappings are:

| Code | HTTP |
| --- | ---: |
| `MISSING_HEADERS`, `INVALID_REQUEST`, `HTTPS_REQUIRED` | 400 |
| `INVALID_SIGNATURE`, `REQUEST_EXPIRED`, `REPLAY_DETECTED` | 401 |
| `INVALID_APP` | 403 |
| `RATE_LIMIT_EXCEEDED` | 429 |
| `AUTH_UNAVAILABLE` | 503 |

Host applications translate these into their `ResponseStatus`, `HasErrors`,
`InstanceError`, and redacted `ErrorLog` conventions. Do not return exception
context or previous exceptions to callers.

## Reusable authenticator

An `Authenticator` may be reused by a long-running worker. Each call clears its
authenticated app and rate metadata before doing any work. A later failed call
therefore cannot expose a previous request's app.

## Verification

```bash
composer check
composer validate --strict
composer audit --locked
```

Database tests use `API_AUTH_TEST_HOST`, `API_AUTH_TEST_PORT`,
`API_AUTH_TEST_DATABASE`, `API_AUTH_TEST_USER`, and
`API_AUTH_TEST_PASSWORD`. Run them against a disposable schema:

```bash
composer test-integration
```
