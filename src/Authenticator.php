<?php

declare(strict_types=1);

namespace TimeFrontiers\Auth;

use TimeFrontiers\SQLDatabase;
use TimeFrontiers\Auth\Clock\{ClockInterface, SystemClock};
use TimeFrontiers\Auth\Entity\App;
use TimeFrontiers\Auth\Exception\{
  AuthenticationUnavailableException,
  AuthException,
  ExpiredRequestException,
  InsecureTransportException,
  InvalidAppException,
  InvalidRequestException,
  InvalidSignatureException,
  MissingHeadersException,
  RateLimitExceededException,
  ReplayAttackException,
  RepositoryException
};
use TimeFrontiers\Auth\Logging\{RequestLogger, RequestLoggerInterface};
use TimeFrontiers\Auth\Nonce\{DatabaseNonceStore, NonceStoreInterface, NonceStoreResult};
use TimeFrontiers\Auth\RateLimit\{DatabaseRateLimiter, RateLimiterInterface, RateLimitResult};
use TimeFrontiers\Auth\Repository\AppRepository;
use TimeFrontiers\Auth\Request\{RequestContext, RequestContextResolver, RequestContextResolverInterface};
use TimeFrontiers\Auth\Secret\{
  DatabaseSecretResolver,
  SecretCipherInterface,
  SecretResolverInterface
};

/** Reusable coordinator implementing the locked API Auth 1.1 sequence. */
final class Authenticator {

  private ?App $_authenticated_app = null;
  private ?RateLimitResult $_rate_limit_result = null;
  private RequestContextResolverInterface $_request_resolver;
  private ?RateLimiterInterface $_rate_limiter;
  private SecretResolverInterface $_secret_resolver;
  private ClockInterface $_clock;

  public function __construct(
    private readonly Config $_config,
    private readonly Verifier $_verifier,
    private readonly NonceStoreInterface $_nonce_store,
    private readonly AppRepository $_app_repository,
    private readonly ?RequestLoggerInterface $_logger = null,
    ?RequestContextResolverInterface $request_resolver = null,
    ?RateLimiterInterface $rate_limiter = null,
    ?SecretResolverInterface $secret_resolver = null,
    ?ClockInterface $clock = null
  ) {
    $this->_request_resolver = $request_resolver ?? new RequestContextResolver($this->_config);
    $this->_rate_limiter = $rate_limiter;
    $this->_secret_resolver = $secret_resolver ?? new DatabaseSecretResolver();
    $this->_clock = $clock ?? new SystemClock();
  }

  public static function create(
    SQLDatabase $db,
    ?Config $config = null,
    ?SecretCipherInterface $secret_cipher = null
  ):self {
    $config ??= Config::fromEnvironment();
    $clock = new SystemClock();
    return new self(
      $config,
      new Verifier($config, $clock),
      new DatabaseNonceStore($db, clock: $clock),
      new AppRepository($db, secret_cipher: $secret_cipher, config: $config, clock: $clock),
      $config->shouldLogRequests() ? new RequestLogger($db, config: $config, clock: $clock) : null,
      new RequestContextResolver($config),
      new DatabaseRateLimiter($db, $config->getRateWindowSeconds(), clock: $clock),
      new DatabaseSecretResolver($secret_cipher, $clock),
      $clock
    );
  }

  /**
   * @param array<string, mixed>|null $headers
   * @throws AuthException
   */
  public function authenticate(
    #[\SensitiveParameter] ?array $headers = null,
    #[\SensitiveParameter] ?string $body = null,
    ?string $method = null,
    #[\SensitiveParameter] ?string $path = null,
    #[\SensitiveParameter] ?RequestContext $context = null
  ):App {
    $this->_authenticated_app = null;
    $this->_rate_limit_result = null;
    $started = \microtime(true);
    $app_id = null;
    $audit_fallback = self::auditFallbackContext($context, $method);

    try {
      $context ??= $this->resolveContext($headers, $body, $method, $path);
      if (\strlen($context->body) > $this->_config->getMaxBodyBytes()) {
        throw new InvalidRequestException('Request body is too large.');
      }
      if ($this->_config->shouldEnforceHttps() && !$context->isSecure()) {
        throw new InsecureTransportException();
      }
      $this->_verifier->validateRequestTarget($context->method, $context->requestTarget);
      $auth = $this->_verifier->extractHeaders($context->headers);
      $record = $auth['legacy_app_id'] === null
        ? $this->_app_repository->findAuthenticationRecordByName($auth['credential_selector'])
        : $this->_app_repository->findAuthenticationRecordById($auth['legacy_app_id']);
      if ($record === null) {
        throw new InvalidAppException();
      }
      $app = $record->getApp();
      $app_id = $app->getId();
      if ($auth['public_key'] !== null && !\hash_equals($app->getPublicKey(), $auth['public_key'])) {
        throw new InvalidAppException();
      }
      if (!$app->canAuthenticate($this->_config->isDevMode())) {
        throw new InvalidAppException();
      }
      if (
        ($context->clientIp === null && ($app->getAllowedIps() ?? []) !== [])
        || ($context->clientIp !== null && !$app->isIpAllowed($context->clientIp))
      ) {
        throw new InvalidAppException();
      }

      $ttl = $app->getRequestTtl();
      if ($ttl < 1 || $ttl > $this->_config->getMaxTtl()) {
        throw new InvalidAppException('Application authentication configuration is invalid.');
      }
      $this->_verifier->verifyTimestamp($auth['timestamp'], $ttl);
      $this->_verifier->verifyBodyHash($auth['body_hash'], $context->body);

      try {
        $secrets = $this->_secret_resolver->resolve($record);
      } catch (\Throwable) {
        throw new AuthenticationUnavailableException('secret_resolver');
      }
      $this->_verifier->verifyAnySignature(
        $auth['signature'],
        $secrets,
        $auth['credential_selector'],
        $context->method,
        $context->requestTarget,
        $auth['timestamp'],
        $auth['nonce'],
        $auth['body_hash']
      );

      $limit = $app->getRateLimit();
      if ($limit < 1 || $limit > $this->_config->getMaxRateLimit() || $this->_rate_limiter === null) {
        throw new AuthenticationUnavailableException('rate_limiter');
      }
      $this->_rate_limit_result = $this->_rate_limiter->consume($app_id, $limit);
      if (!$this->_rate_limit_result->allowed) {
        throw new RateLimitExceededException(
          \max(1, $this->_rate_limit_result->resetAt - $this->_clock->now()),
          ['reset_at' => $this->_rate_limit_result->resetAt]
        );
      }

      $nonce_result = $this->_nonce_store->consume($auth['nonce'], $app_id, $ttl);
      if ($nonce_result === NonceStoreResult::DUPLICATE) {
        throw new ReplayAttackException();
      }
      if ($nonce_result !== NonceStoreResult::STORED) {
        throw new AuthenticationUnavailableException('nonce_store');
      }

      $this->_authenticated_app = $app;
      $this->audit($app_id, $context, 'AUTHENTICATED', 200, $started);
      return $app;
    } catch (AuthException $exception) {
      $this->_authenticated_app = null;
      $this->audit($app_id, $context ?? $audit_fallback, $exception->getErrorCode(), self::statusFor($exception), $started);
      throw $exception;
    } catch (RepositoryException $exception) {
      $this->_authenticated_app = null;
      $safe = new AuthenticationUnavailableException($exception->getOperation());
      $this->audit($app_id, $context ?? $audit_fallback, $safe->getErrorCode(), 503, $started);
      throw $safe;
    } catch (\Throwable) {
      $this->_authenticated_app = null;
      $safe = new AuthenticationUnavailableException();
      $this->audit($app_id, $context ?? $audit_fallback, $safe->getErrorCode(), 503, $started);
      throw $safe;
    }
  }

  public function isAuthenticated():bool { return $this->_authenticated_app !== null; }
  public function getApp():?App { return $this->_authenticated_app; }
  public function getRateLimitResult():?RateLimitResult { return $this->_rate_limit_result; }

  public function requireAuth():App {
    return $this->_authenticated_app ?? throw new AuthException('Not authenticated', 'NOT_AUTHENTICATED');
  }

  /** @param list<string> $allowed_apps */
  public function requireApp(array $allowed_apps):App {
    $app = $this->requireAuth();
    if (!\in_array($app->getName(), $allowed_apps, true)) {
      throw new InvalidAppException('App not authorized for this endpoint.');
    }
    return $app;
  }

  public function getConfig():Config { return $this->_config; }
  public function getVerifier():Verifier { return $this->_verifier; }
  public function getAppRepository():AppRepository { return $this->_app_repository; }

  /** @return array<string, bool|string> */
  public function __debugInfo():array {
    return [
      'authenticated' => $this->_authenticated_app !== null,
      'dependencies' => '[REDACTED]',
    ];
  }

  /** @return array<never, never> */
  public function __serialize():array {
    throw new \LogicException('Authenticators cannot be serialized.');
  }

  /** @param array<string, mixed>|null $headers */
  private function resolveContext(
    #[\SensitiveParameter] ?array $headers,
    #[\SensitiveParameter] ?string $body,
    ?string $method,
    #[\SensitiveParameter] ?string $path
  ):RequestContext {
    try {
      return $this->_request_resolver->resolve($headers, $body, $method, $path);
    } catch (AuthException $exception) {
      throw $exception;
    } catch (\Throwable) {
      throw new InvalidRequestException();
    }
  }

  private function audit(
    ?int $app_id,
    RequestContext $context,
    string $reason,
    int $status,
    float $started
  ):void {
    if ($this->_logger === null || !$this->_config->shouldLogRequests()) {
      return;
    }
    try {
      $this->_logger->logAttempt(
        $app_id,
        $context,
        $reason,
        $status,
        (int) ((\microtime(true) - $started) * 1000)
      );
    } catch (\Throwable) {
      // Audit logging is deliberately best effort and exposes no cause.
    }
  }

  private static function auditFallbackContext(?RequestContext $context, ?string $method):RequestContext {
    if ($context === null) {
      $candidate_ip = $_SERVER['REMOTE_ADDR'] ?? null;
      $candidate_method = $method ?? ($_SERVER['REQUEST_METHOD'] ?? null);
    } else {
      $candidate_ip = $context->clientIp ?? $context->remoteIp;
      $candidate_method = $context->method;
    }
    $safe_ip = \is_string($candidate_ip) && \filter_var($candidate_ip, \FILTER_VALIDATE_IP) !== false
      ? $candidate_ip
      : null;
    $safe_method = \is_string($candidate_method)
      && \preg_match('/\A[A-Za-z]{1,16}\z/D', $candidate_method)
      ? \strtoupper($candidate_method)
      : 'UNKNOWN';

    return new RequestContext([], '', $safe_method, '/', 'unknown', $safe_ip, $safe_ip, null);
  }

  private static function statusFor(AuthException $exception):int {
    return match (true) {
      $exception instanceof MissingHeadersException,
      $exception instanceof InvalidRequestException,
      $exception instanceof InsecureTransportException => 400,
      $exception instanceof InvalidAppException => 403,
      $exception instanceof RateLimitExceededException => 429,
      $exception instanceof AuthenticationUnavailableException => 503,
      $exception instanceof InvalidSignatureException,
      $exception instanceof ExpiredRequestException,
      $exception instanceof ReplayAttackException => 401,
      default => 401,
    };
  }
}
