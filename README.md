# Linktude API Auth (Server)

Server-side authentication and request validation for Linktude APIs.

> ⚠️ **Private Package** — This package is for internal use only.

## Installation

```bash
composer require linktude/api-auth
```

## Quick Start

```php
<?php

use Linktude\Auth\Authenticator;
use Linktude\Auth\Exception\AuthException;

$pdo = new PDO('mysql:host=localhost;dbname=myapp', 'user', 'pass');
$auth = Authenticator::create($pdo);

try {
  $app = $auth->authenticate();
  // Success! $app is the authenticated application
  echo "Request from: " . $app->getName();
} catch (AuthException $e) {
  http_response_code(401);
  echo json_encode($e->toClientArray());
}
```

## Database Setup

Run the schema migration:

```bash
mysql -u root -p your_database < vendor/linktude/api-auth/database/schema.sql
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
use Linktude\Auth\{Authenticator, Config};

$config = new Config([
  'default_ttl' => 60,
  'dev_mode' => true,
  'log_requests' => false,
]);

$auth = Authenticator::create($pdo, $config);
```

## Components

### Authenticator

Main entry point that coordinates all validation:

```php
$auth = Authenticator::create($pdo);

// Authenticate current request
$app = $auth->authenticate();

// Or with explicit parameters
$app = $auth->authenticate(
  headers: $requestHeaders,
  body: $requestBody,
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

### Verifier

Low-level signature verification:

```php
use Linktude\Auth\Verifier;

$verifier = new Verifier($config);

// Extract headers
$headers = $verifier->extractHeaders();

// Verify timestamp
$verifier->verifyTimestamp($headers['timestamp']);

// Verify signature
$verifier->verifySignature(
  $headers['signature'],
  $secretKey,
  $appId,
  $method,
  $path,
  $headers['timestamp'],
  $headers['nonce'],
  $headers['body_hash']
);
```

### Repositories

```php
use Linktude\Auth\Repository\{AppRepository, DeveloperRepository};

$appRepo = new AppRepository($pdo);
$devRepo = new DeveloperRepository($pdo);

// Find app
$app = $appRepo->findById($id);
$app = $appRepo->findByPublicKey($publicKey);
$app = $appRepo->findByName('my-app');

// Create app
$app = $appRepo->create([
  'developer_id' => $developerId,
  'name' => 'my-app',
  'title' => 'My Application',
  'status' => 'ACTIVE',
]);

// Rotate secret key
$newSecret = $appRepo->rotateSecretKey($app->getId());
```

### Nonce Store

```php
use Linktude\Auth\Nonce\DatabaseNonceStore;

$nonceStore = new DatabaseNonceStore($pdo);

// Store nonce (returns false if already used)
if (!$nonceStore->storeIfNotExists($nonce, $appId, $ttl)) {
  // Replay attack detected!
}

// Manual cleanup (normally handled by MySQL events)
$nonceStore->cleanup();
```

### Request Logger

```php
use Linktude\Auth\Logging\RequestLogger;

$logger = new RequestLogger($pdo);

// Log request
$logger->log($appId, 'POST', '/api/v1/users', $ip, $userAgent, 200, 45);

// Get stats
$stats = $logger->getStats($appId, '-24 hours');

// Cleanup old logs
$logger->cleanup(daysToKeep: 30);
```

## Error Handling

```php
use Linktude\Auth\Exception\{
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
  $retryAfter = $e->getRetryAfter();
}
```

## Architecture

```
Linktude\Auth\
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

Proprietary - Linktude
