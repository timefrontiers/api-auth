<?php

declare(strict_types=1);

namespace TimeFrontiers\Auth;

use TimeFrontiers\SQLDatabase;
use TimeFrontiers\Auth\Entity\App;
use TimeFrontiers\Auth\Exception\{
  AuthException,
  InvalidAppException,
  InvalidSignatureException,
  ReplayAttackException,
  RateLimitExceededException
};
use TimeFrontiers\Auth\Logging\RequestLogger;
use TimeFrontiers\Auth\Nonce\{NonceStoreInterface, DatabaseNonceStore};
use TimeFrontiers\Auth\Repository\AppRepository;

/**
 * Main authentication coordinator.
 *
 * This is the primary entry point for authenticating API requests.
 * It coordinates all the individual components (verifier, nonce store,
 * app repository, logger) to validate incoming requests.
 *
 * Usage:
 *   $auth = Authenticator::create($db);
 *   $app = $auth->authenticate();
 *   // $app is now the authenticated App entity
 */
final class Authenticator {

  private Config $_config;
  private Verifier $_verifier;
  private NonceStoreInterface $_nonce_store;
  private AppRepository $_app_repository;
  private ?RequestLogger $_logger;
  private ?App $_authenticated_app = null;

  public function __construct(
    Config $config,
    Verifier $verifier,
    NonceStoreInterface $nonce_store,
    AppRepository $app_repository,
    ?RequestLogger $logger = null
  ) {
    $this->_config = $config;
    $this->_verifier = $verifier;
    $this->_nonce_store = $nonce_store;
    $this->_app_repository = $app_repository;
    $this->_logger = $logger;
  }

  /**
   * Factory method for quick setup with SQLDatabase.
   */
  public static function create(SQLDatabase $db, ?Config $config = null):self {
    $config = $config ?? Config::fromEnvironment();

    return new self(
      $config,
      new Verifier($config),
      new DatabaseNonceStore($db),
      new AppRepository($db),
      $config->shouldLogRequests() ? new RequestLogger($db) : null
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
  ):App {
    $start_time = \microtime(true);
    $method = $method ?? ($_SERVER['REQUEST_METHOD'] ?? 'GET');
    $path = $path ?? ($_SERVER['REQUEST_URI'] ?? '/');
    $body = $body ?? \file_get_contents('php://input');

    try {
      // 1. Extract and validate headers
      $auth_headers = $this->_verifier->extractHeaders($headers);

      // 2. Validate nonce format
      $this->_verifier->verifyNonceFormat($auth_headers['nonce']);

      // 3. Check timestamp
      $this->_verifier->verifyTimestamp($auth_headers['timestamp']);

      // 4. Load the application by App ID
      $app_id = (int) $auth_headers['app_id'];
      $app = $this->_app_repository->findById($app_id);

      if (!$app) {
        throw new InvalidAppException(
          'Application not found',
          ['app_id' => $app_id]
        );
      }

      // 5. Check app can authenticate
      if (!$app->canAuthenticate($this->_config->isDevMode())) {
        throw new InvalidAppException(
          'Application or developer is not active',
          ['app_status' => $app->getStatus(), 'dev_status' => $app->getDeveloperStatus()]
        );
      }

      // 6. Check IP whitelist
      $client_ip = $this->_getClientIp();
      if ($client_ip && !$app->isIpAllowed($client_ip)) {
        throw new InvalidAppException(
          'IP address not allowed',
          ['ip' => $client_ip]
        );
      }

      // 7. Verify body hash if present
      if (!empty($auth_headers['body_hash']) || !empty($body)) {
        $this->_verifier->verifyBodyHash($auth_headers['body_hash'], $body ?? '');
      }

      // 8. Verify signature (constant-time comparison inside)
      $this->_verifier->verifySignature(
        $auth_headers['signature'],
        $app->getSecretKey(),
        (string) $app->getId(),
        $method,
        $path,
        $auth_headers['timestamp'],
        $auth_headers['nonce'],
        $auth_headers['body_hash']
      );

      // 9. Check for replay attack (store nonce)
      $ttl = $app->getRequestTtl() ?: $this->_config->getDefaultTtl();
      if (!$this->_nonce_store->storeIfNotExists($auth_headers['nonce'], $app->getId(), $ttl)) {
        throw new ReplayAttackException(
          'Nonce has already been used',
          ['nonce_prefix' => \substr($auth_headers['nonce'], 0, 8)]
        );
      }

      // Success!
      $this->_authenticated_app = $app;

      // Log successful request
      $this->_logRequest($app->getId(), $method, $path, 200, $start_time);

      return $app;

    } catch (AuthException $e) {
      // Log failed request
      if (isset($app_id)) {
        $this->_logRequest($app_id, $method, $path, 401, $start_time);
      }
      throw $e;
    }
  }

  /**
   * Check if authentication succeeded (after calling authenticate).
   */
  public function isAuthenticated():bool {
    return $this->_authenticated_app !== null;
  }

  /**
   * Get the authenticated app (or null if not authenticated).
   */
  public function getApp():?App {
    return $this->_authenticated_app;
  }

  /**
   * Require authentication and return the app, or throw.
   */
  public function requireAuth():App {
    if (!$this->_authenticated_app) {
      throw new AuthException('Not authenticated', 'NOT_AUTHENTICATED');
    }
    return $this->_authenticated_app;
  }

  /**
   * Check if the authenticated app is in a list of allowed apps.
   */
  public function requireApp(array $allowed_apps):App {
    $app = $this->requireAuth();

    if (!\in_array($app->getName(), $allowed_apps, true)) {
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
  public function getConfig():Config {
    return $this->_config;
  }

  /**
   * Get the verifier.
   */
  public function getVerifier():Verifier {
    return $this->_verifier;
  }

  /**
   * Get the app repository.
   */
  public function getAppRepository():AppRepository {
    return $this->_app_repository;
  }

  /**
   * Get client IP address.
   */
  private function _getClientIp():?string {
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
  private function _logRequest(
    int $app_id,
    string $method,
    string $path,
    int $response_code,
    float $start_time
  ):void {
    if ($this->_logger && $this->_config->shouldLogRequests()) {
      $execution_ms = (int) ((\microtime(true) - $start_time) * 1000);

      $this->_logger->log(
        $app_id,
        $method,
        $path,
        $this->_getClientIp(),
        $_SERVER['HTTP_USER_AGENT'] ?? null,
        $response_code,
        $execution_ms
      );
    }
  }
}
