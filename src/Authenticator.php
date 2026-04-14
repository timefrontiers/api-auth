<?php

declare(strict_types=1);

namespace Linktude\Auth;

use PDO;
use Linktude\Auth\Entity\App;
use Linktude\Auth\Exception\{
  AuthException,
  InvalidAppException,
  InvalidSignatureException,
  ReplayAttackException,
  RateLimitExceededException
};
use Linktude\Auth\Logging\RequestLogger;
use Linktude\Auth\Nonce\{NonceStoreInterface, DatabaseNonceStore};
use Linktude\Auth\Repository\AppRepository;

/**
 * Main authentication coordinator.
 *
 * This is the primary entry point for authenticating API requests.
 * It coordinates all the individual components (verifier, nonce store,
 * app repository, logger) to validate incoming requests.
 *
 * Usage:
 *   $auth = Authenticator::create($pdo);
 *   $app = $auth->authenticate();
 *   // $app is now the authenticated App entity
 */
final class Authenticator
{
  private Config $config;
  private Verifier $verifier;
  private NonceStoreInterface $nonceStore;
  private AppRepository $appRepository;
  private ?RequestLogger $logger;
  private ?App $authenticatedApp = null;

  public function __construct(
    Config $config,
    Verifier $verifier,
    NonceStoreInterface $nonceStore,
    AppRepository $appRepository,
    ?RequestLogger $logger = null
  ) {
    $this->config = $config;
    $this->verifier = $verifier;
    $this->nonceStore = $nonceStore;
    $this->appRepository = $appRepository;
    $this->logger = $logger;
  }

  /**
   * Factory method for quick setup with PDO.
   */
  public static function create(PDO $pdo, ?Config $config = null): self
  {
    $config = $config ?? Config::fromEnvironment();

    return new self(
      $config,
      new Verifier($config),
      new DatabaseNonceStore($pdo),
      new AppRepository($pdo),
      $config->shouldLogRequests() ? new RequestLogger($pdo) : null
    );
  }

  /**
   * Authenticate the current request.
   *
   * @param array|null $headers Headers to use (null = read from request)
   * @param string|null $body Request body (null = read from php://input)
   * @param string|null $method HTTP method (null = read from $_SERVER)
   * @param string|null $path Request path (null = read from $_SERVER)
   * @return App The authenticated application
   * @throws AuthException On authentication failure
   */
  public function authenticate(
    ?array $headers = null,
    ?string $body = null,
    ?string $method = null,
    ?string $path = null
  ): App {
    $startTime = \microtime(true);
    $method = $method ?? ($_SERVER['REQUEST_METHOD'] ?? 'GET');
    $path = $path ?? ($_SERVER['REQUEST_URI'] ?? '/');
    $body = $body ?? \file_get_contents('php://input');

    try {
      // 1. Extract and validate headers
      $authHeaders = $this->verifier->extractHeaders($headers);

      // 2. Validate nonce format
      $this->verifier->verifyNonceFormat($authHeaders['nonce']);

      // 3. Check timestamp
      $this->verifier->verifyTimestamp($authHeaders['timestamp']);

      // 4. Load the application by App ID
      $app = $this->appRepository->findById($authHeaders['app_id']);

      if (!$app) {
        throw new InvalidAppException(
          'Application not found',
          ['app_id_prefix' => \substr($authHeaders['app_id'], 0, 8)]
        );
      }

      // 5. Check app can authenticate
      if (!$app->canAuthenticate($this->config->isDevMode())) {
        throw new InvalidAppException(
          'Application or developer is not active',
          ['app_status' => $app->getStatus(), 'dev_status' => $app->getDeveloperStatus()]
        );
      }

      // 6. Check IP whitelist
      $clientIp = $this->getClientIp();
      if ($clientIp && !$app->isIpAllowed($clientIp)) {
        throw new InvalidAppException(
          'IP address not allowed',
          ['ip' => $clientIp]
        );
      }

      // 7. Verify body hash if present
      if (!empty($authHeaders['body_hash']) || !empty($body)) {
        $this->verifier->verifyBodyHash($authHeaders['body_hash'], $body ?? '');
      }

      // 8. Verify signature (constant-time comparison inside)
      $this->verifier->verifySignature(
        $authHeaders['signature'],
        $app->getSecretKey(),
        $app->getId(),
        $method,
        $path,
        $authHeaders['timestamp'],
        $authHeaders['nonce'],
        $authHeaders['body_hash']
      );

      // 9. Check for replay attack (store nonce)
      $ttl = $app->getRequestTtl() ?: $this->config->getDefaultTtl();
      if (!$this->nonceStore->storeIfNotExists($authHeaders['nonce'], $app->getId(), $ttl)) {
        throw new ReplayAttackException(
          'Nonce has already been used',
          ['nonce_prefix' => \substr($authHeaders['nonce'], 0, 8)]
        );
      }

      // Success!
      $this->authenticatedApp = $app;

      // Log successful request
      $this->logRequest($app->getId(), $method, $path, 200, $startTime);

      return $app;

    } catch (AuthException $e) {
      // Log failed request
      if (isset($authHeaders['app_id'])) {
        $this->logRequest($authHeaders['app_id'], $method, $path, 401, $startTime);
      }
      throw $e;
    }
  }

  /**
   * Check if authentication succeeded (after calling authenticate).
   */
  public function isAuthenticated(): bool
  {
    return $this->authenticatedApp !== null;
  }

  /**
   * Get the authenticated app (or null if not authenticated).
   */
  public function getApp(): ?App
  {
    return $this->authenticatedApp;
  }

  /**
   * Require authentication and return the app, or throw.
   */
  public function requireAuth(): App
  {
    if (!$this->authenticatedApp) {
      throw new AuthException('Not authenticated', 'NOT_AUTHENTICATED');
    }
    return $this->authenticatedApp;
  }

  /**
   * Check if the authenticated app is in a list of allowed apps.
   */
  public function requireApp(array $allowedApps): App
  {
    $app = $this->requireAuth();

    if (!\in_array($app->getName(), $allowedApps, true)) {
      throw new InvalidAppException(
        'App not authorized for this endpoint',
        ['app' => $app->getName()]
      );
    }

    return $app;
  }

  /**
   * Get the config.
   */
  public function getConfig(): Config
  {
    return $this->config;
  }

  /**
   * Get client IP address.
   */
  private function getClientIp(): ?string
  {
    $headers = [
      'HTTP_CF_CONNECTING_IP',
      'HTTP_X_FORWARDED_FOR',
      'HTTP_X_REAL_IP',
      'REMOTE_ADDR',
    ];

    foreach ($headers as $header) {
      if (!empty($_SERVER[$header])) {
        $ip = $_SERVER[$header];
        if (\str_contains($ip, ',')) {
          $ip = \trim(\explode(',', $ip)[0]);
        }
        if (\filter_var($ip, FILTER_VALIDATE_IP)) {
          return $ip;
        }
      }
    }

    return null;
  }

  /**
   * Log a request if logger is configured.
   */
  private function logRequest(
    string $appId,
    string $method,
    string $path,
    int $responseCode,
    float $startTime
  ): void {
    if ($this->logger && $this->config->shouldLogRequests()) {
      $executionMs = (int) ((\microtime(true) - $startTime) * 1000);

      $this->logger->log(
        $appId,
        $method,
        $path,
        $this->getClientIp(),
        $_SERVER['HTTP_USER_AGENT'] ?? null,
        $responseCode,
        $executionMs
      );
    }
  }
}
