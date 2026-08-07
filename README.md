# TimeFrontiers API Auth (Server)

Server-side authentication and request validation for TimeFrontiers APIs.

> ⚠️ **Private Package** — This package is for internal use only.

## Installation

```bash
composer require timefrontiers/api-auth
```

## Requirements

- PHP 8.1+
- `timefrontiers/php-sql-database` ^1.0
- `timefrontiers/api-auth-client` ^1.0

## Database Setup

Run the schema migration:

```bash
mysql -u root -p your_database < vendor/timefrontiers/api-auth/database/schema.sql
```

## Quick Start

```php
<?php

use TimeFrontiers\SQLDatabase;
use TimeFrontiers\Auth\Authenticator;
use TimeFrontiers\Auth\Exception\AuthException;

$db = new SQLDatabase('localhost', 'root', 'secret', 'my_database');
$auth = Authenticator::create($db);

try {
  $app = $auth->authenticate();
  // Success! $app is the authenticated application
  echo "Request from: " . $app->getName();
} catch (AuthException $e) {
  http_response_code(401);
  echo json_encode($e->toClientArray());
}
```

## Configuration

### Environment Variables

| Variable | Default | Description |
|----------|---------|-------------|
| `AUTH_DEFAULT_TTL` | `30` | Request validity (seconds) |
| `AUTH_MAX_TTL` | `300` | Maximum TTL cap |
| `AUTH_MIN_NONCE_LENGTH` | `16` | Minimum nonce length |
| `AUTH_CLOCK_SKEW_TOLERANCE` | `30` | Clock skew tolerance (seconds) |
| `AUTH_ENFORCE_HTTPS` | `true` | Require HTTPS |
| `AUTH_DEV_MODE` | `false` | Development mode |
| `AUTH_LOG_REQUESTS` | `true` | Enable request logging |

### Programmatic

```php
use TimeFrontiers\Auth\{Authenticator, Config};

$config = new Config([
  'default_ttl' => 60,
  'dev_mode' => true,
  'log_requests' => false,
]);

$auth = Authenticator::create($db, $config);
```

## Components

### Authenticator

Main entry point that coordinates all validation:

```php
$auth = Authenticator::create($db);

// Authenticate current request
$app = $auth->authenticate();

// Or with explicit parameters
$app = $auth->authenticate(
  headers: $request_headers,
  body: $request_body,
  method: 'POST',
  path: '/api/v1/users'
);

// Check authentication status
if ($auth->isAuthenticated()) {
  $app = $auth->getApp();
}

// Require specific apps
$auth->requireApp(['admin-app', 'internal-service']);
```

### Repositories

```php
use TimeFrontiers\Auth\Repository\{AppRepository, DeveloperRepository};

$app_repo = new AppRepository($db);
$dev_repo = new DeveloperRepository($db);

// Find app
$app = $app_repo->findById($id);
$app = $app_repo->findByPublicKey($public_key);
$app = $app_repo->findByName('my-app');

// Create app
$app = $app_repo->create([
  'developer_id' => $developer_id,
  'name' => 'my-app',
  'title' => 'My Application',
  'status' => 'active',
]);

// Rotate secret key
$new_secret = $app_repo->rotateSecretKey($app->getId());

// Find developer
$dev = $dev_repo->findById($id);
$dev = $dev_repo->findByCode('34184729361045');
$dev = $dev_repo->findByEmail('dev@example.com');

// Create developer (code auto-generated)
$dev = $dev_repo->create([
  'email' => 'dev@example.com',
  'name' => 'John',
  'surname' => 'Doe',
  'status' => 'active',
]);
```

### Developer Codes

Developers have a unique public identifier with format:

```
PREFIX (341) + 8-12 random digits = 11-15 characters
Example: 34184729361045
```

```php
use TimeFrontiers\Auth\Entity\Developer;

// Constants
Developer::PREFIX;     // '341'
Developer::ALPHA_CODE; // 'DEV'

// Generate a code
$code = Developer::generateCode();

// Generate unique code (checks DB)
$code = $dev_repo->generateUniqueCode();
```

### Nonce Store

```php
use TimeFrontiers\Auth\Nonce\DatabaseNonceStore;

$nonce_store = new DatabaseNonceStore($db);

// Store nonce (returns false if already used)
if (!$nonce_store->storeIfNotExists($nonce, $app_id, $ttl)) {
  // Replay attack detected!
}

// Manual cleanup (normally handled by MySQL events)
$nonce_store->cleanup();
```

### Request Logger

```php
use TimeFrontiers\Auth\Logging\RequestLogger;

$logger = new RequestLogger($db);

// Log request
$logger->log($app_id, 'POST', '/api/v1/users', $ip, $user_agent, 200, 45);

// Get stats
$stats = $logger->getStats($app_id, '-24 hours');

// Cleanup old logs
$logger->cleanup(days_to_keep: 30);
```

## Error Handling

```php
use TimeFrontiers\Auth\Exception\{
  AuthException,
  MissingHeadersException,
  ExpiredRequestException,
  ReplayAttackException,
  InvalidSignatureException,
  InvalidAppException,
  RateLimitExceededException
};

try {
  $app = $auth->authenticate();
} catch (MissingHeadersException $e) {
  // 400 - Missing required headers
  $missing = $e->getMissingHeaders();
} catch (ExpiredRequestException $e) {
  // 401 - Request too old
} catch (ReplayAttackException $e) {
  // 401 - Duplicate nonce
} catch (InvalidSignatureException $e) {
  // 401 - Signature mismatch
} catch (InvalidAppException $e) {
  // 403 - App not found/inactive
} catch (RateLimitExceededException $e) {
  // 429 - Too many requests
  $retry_after = $e->getRetryAfter();
}
```

## Architecture

```
TimeFrontiers\Auth\
├── Authenticator          # Main coordinator
├── Config                 # Configuration
├── Verifier               # Signature verification
├── Entity\
│   ├── App                # Application entity
│   └── Developer          # Developer entity
├── Repository\
│   ├── AppRepository      # App data access
│   └── DeveloperRepository
├── Nonce\
│   ├── NonceStoreInterface
│   └── DatabaseNonceStore # MySQL implementation
├── Logging\
│   └── RequestLogger      # Audit logging
└── Exception\
    ├── AuthException      # Base exception
    ├── InvalidSignatureException
    ├── ExpiredRequestException
    ├── ReplayAttackException
    ├── InvalidAppException
    ├── MissingHeadersException
    └── RateLimitExceededException
```

## Security Features

- **Replay Protection** — Nonce-based deduplication
- **Timing Attack Prevention** — Constant-time signature comparison
- **Request Body Integrity** — SHA-256 body hashing
- **IP Whitelisting** — Per-app IP restrictions
- **Configurable TTL** — Request expiry windows
- **Audit Logging** — Full request trail

## License

Proprietary - TimeFrontiers
