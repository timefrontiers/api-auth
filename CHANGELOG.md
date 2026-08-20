# Changelog

## 1.1.0 - Unreleased

### Security

- Enforce HTTPS using direct server state and explicitly trusted proxy CIDRs.
- Resolve forwarded client addresses with a shared right-to-left trust walk.
- Enforce exact client 1.1 header, nonce, body-hash, signature, and target forms.
- Hash every non-empty body, including `"0"`.
- Split secret-bearing authentication records from ordinary app projections.
- Add sodium secretbox encryption, operational key IDs, versioned rotation, and
  a bounded current/previous HMAC overlap.
- Reject serialization and redact debug output across the recursive
  secret/request-bearing object graph.
- Enforce body bounds for both resolved and explicit request contexts, and audit
  resolver failures through a minimal secret-free fallback context.
- Default audit routes to fixed redaction and query-key recording to an empty
  allowlist; redact legacy logged paths during migration.

### Changed

- Raise the PHP minimum from 8.4 to 8.5.
- Require `timefrontiers/api-auth-client:^1.1`.
- Validate app-specific TTL after app lookup and use that same TTL for nonce
  expiry.
- Replace ambiguous boolean nonce internals with stored, duplicate, and
  unavailable outcomes while retaining `storeIfNotExists()` for compatibility.
- Fail repository writes and reads explicitly on SQL Database 1.1 false results.
- Validate and quote every configured SQL identifier.
- Remove `allowed_ips_bypass` and runtime schema creation.
- Preserve immutable 1.0 `031` developer identities on reads while generating
  and accepting only registered `341` identities for new records.
- Calculate rate-limit retry metadata with the injected clock and map logger
  statistics failures to a stable repository exception plus safe diagnostic.

### Added

- Atomic database fixed-window rate limiting.
- IPv4/IPv6 CIDR app allowlists and trusted-proxy configuration.
- Fresh 1.1 schema and an idempotent forward migration tested from the exact
  tagged v1.0.3 schema with populated legacy rows.
- PHPUnit, shared protocol-vector tests, PHPStan level 8, parallel lint, and
  MySQLi/PDO integration coverage.
