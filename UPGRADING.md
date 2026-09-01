# Upgrading API Auth from 1.0.x to 1.1.0

## 1.1.1 public-selector compatibility patch

Release and deploy API Auth Client 1.1.1 first, then require
`timefrontiers/api-auth:^1.1.1`. New credentials use the immutable unique app
name in `X-App-Selector`; never distribute `apps.id`. Existing canonical
positive `X-App-Id` requests remain valid during the migration window. A
numeric app name still uses `X-App-Selector`; clients must select the protocol
explicitly instead of inferring it from the value. Remove
that legacy path only after every client has moved to the public selector.

This is a coordinated protocol and database deployment. Upgrade and publish
`timefrontiers/api-auth-client:^1.1` first. Use 1.1.1+ for public selectors. Do
not deploy the 1.1 server code against the 1.0 schema.

## 1. Preflight and backup

Take a database backup and verify that it can be restored. Run these read-only
checks; every count must be zero:

```sql
SELECT COUNT(*) FROM apps WHERE request_ttl < 1 OR request_ttl > 300;
SELECT COUNT(*) FROM apps WHERE rate_limit < 1 OR rate_limit > 1000000;
SELECT COUNT(*) FROM auth_nonces n LEFT JOIN apps a ON a.id = n.app_id WHERE a.id IS NULL;
SELECT COUNT(*) FROM request_logs l LEFT JOIN apps a ON a.id = l.app_id WHERE a.id IS NULL;
SELECT LEFT(code, 3) AS prefix, COUNT(*) FROM developers GROUP BY LEFT(code, 3);
```

Review every `apps.allowed_ips` value as a list of valid IPv4/IPv6 addresses or
CIDRs. Malformed or object-shaped JSON fails closed in 1.1. Resolve orphan rows
before adding foreign keys.

Retain every existing `031` developer public code. API Auth 1.1 reads both the
published legacy `031` identities and registered `341` identities, while
generating only `341` for new developers. Public codes are immutable; this
migration never rewrites them.

## 2. Apply the migration

Apply `database/migrations/1.1.0.sql` with the MySQL/MariaDB command-line client
or a migration runner that understands `DELIMITER` and stored procedures:

```bash
mysql --database=your_database < database/migrations/1.1.0.sql
```

The migration is idempotent. It:

- adds encrypted current/previous HMAC secret slots and key-version metadata;
- changes the nonce uniqueness scope to `(app_id, nonce_hash)`;
- adds the atomic rate-limit table;
- replaces every legacy raw logged path with `/[REDACTED]`, discards query data,
  and adds safe reason/query-key columns; and
- creates no new cleanup events; the host owns scheduling.

Existing `secret_key` values are deliberately not encrypted in SQL because the
database must never receive the application master key. They remain a bounded
migration input until each app is rotated through a configured
`SodiumSecretCipher`.

## 3. Configure the host

1. Install PHP 8.5 with JSON and sodium.
2. Configure exact trusted proxy CIDRs. Leave the list empty for direct traffic.
3. Load a 32-byte active encryption key and any referenced previous keys from a
   secret manager; construct `SodiumSecretCipher` and inject it through
   `Authenticator::create()` and `AppRepository`.
4. Keep HTTPS enforcement enabled. Local HTTP requires both development mode
   and the explicit insecure-development acknowledgement.
5. Set the maximum app TTL and rate limit at least as high as all valid rows.
6. Keep the default fixed route redaction and empty query-key allowlist unless
   the host supplies a reviewed route-template sanitizer and a non-sensitive
   key allowlist.

Verify that the origin-form target visible in `REQUEST_URI` is byte-for-byte
the target signed by the client. Disable proxy rewrites that reorder, decode,
or re-encode the query.

## 4. Rotate legacy secrets

For each app, call `AppRepository::rotateSecretKey()` in an authenticated
administrative workflow and deliver the returned new secret exactly once over
an approved secure channel. The old secret remains valid only through
`secret_overlap_seconds` (default 300 seconds). The optional public-key header
continues to identify the app and is not part of the signature.

After the longest overlap has elapsed, run:

```sql
UPDATE apps
SET previous_key_id = NULL,
    previous_secret_ciphertext = NULL,
    previous_secret_nonce = NULL,
    previous_legacy_secret = NULL,
    previous_valid_until = NULL
WHERE previous_valid_until IS NOT NULL AND previous_valid_until < UTC_TIMESTAMP();
```

Confirm that `secret_key` and `previous_legacy_secret` are null for every fully
migrated app. Retain an encryption key until no current or previous key ID
references it.

## 5. Schedule cleanup

Run these as host jobs when the MySQL event scheduler is disabled (the preferred
deployment):

```sql
DELETE FROM auth_nonces WHERE expires_at < UTC_TIMESTAMP();
DELETE FROM auth_rate_limits WHERE window_start < UTC_TIMESTAMP() - INTERVAL 2 HOUR;
DELETE FROM request_logs WHERE _created < UTC_TIMESTAMP() - INTERVAL 30 DAY;
```

Match the second and third intervals to the configured window and retention.
The package cleanup methods compute and bind cutoffs in PHP; they never bind a
placeholder inside an `INTERVAL` expression.

After the replacement jobs are active, a database administrator may remove the
legacy 1.0 events if they exist:

```sql
DROP EVENT IF EXISTS cleanup_expired_nonces;
DROP EVENT IF EXISTS cleanup_old_request_logs;
```

## 6. Verify before cutover

- Run `composer check`, strict Composer validation, the locked audit, and both
  database drivers with zero skips.
- Verify empty versus `"0"` bodies and the published client fixture vectors.
- Verify direct HTTPS, trusted forwarded HTTPS, untrusted spoof attempts, and
  the production proxy chain.
- Verify legacy requests without `X-Public-Key` during the transition.
- Hydrate representative migrated `031` developers and confirm newly generated
  codes use `341`.
- Inspect logs and exception payloads for SQL, driver text, secrets, signatures,
  full nonces, bodies, query values, path secrets, and encryption master keys.

## Rollback

Before rotating any secret, rollback is restoring the database backup and the
1.0 package versions together. After a secret has been rotated, a code-only
rollback is unsafe: clients may possess only the new secret and encrypted data
requires the configured keyring. Keep the 1.1 schema and keyring available,
reconcile client credentials, then perform a planned rollback from a verified
backup if required. Never copy decrypted secrets into SQL as a shortcut.
