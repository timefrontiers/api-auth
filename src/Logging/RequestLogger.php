<?php

declare(strict_types=1);

namespace TimeFrontiers\Auth\Logging;

use TimeFrontiers\SQLDatabase;
use TimeFrontiers\Auth\Clock\{ClockInterface, SystemClock};
use TimeFrontiers\Auth\Config;
use TimeFrontiers\Auth\Exception\RepositoryException;
use TimeFrontiers\Auth\Infrastructure\SqlIdentifier;
use TimeFrontiers\Auth\Request\{RequestContext, RequestContextResolver};

/** Best-effort audit logger that never stores query values or raw failures. */
class RequestLogger implements RequestLoggerInterface {

  private string $_table;
  private Config $_config;
  private ClockInterface $_clock;
  private ?\Closure $_diagnostic;
  private \Closure $_route_sanitizer;
  /** @var array<string, true> */
  private array $_query_key_allowlist = [];

  /** @param list<string> $query_key_allowlist */
  public function __construct(
    private readonly SQLDatabase $_db,
    string $table = 'request_logs',
    ?Config $config = null,
    ?ClockInterface $clock = null,
    ?callable $diagnostic = null,
    ?callable $route_sanitizer = null,
    array $query_key_allowlist = []
  ) {
    $this->_table = SqlIdentifier::quote($table);
    $this->_config = $config ?? new Config();
    $this->_clock = $clock ?? new SystemClock();
    $this->_diagnostic = $diagnostic === null ? null : \Closure::fromCallable($diagnostic);
    $this->_route_sanitizer = $route_sanitizer === null
      ? static fn(string $path):string => $path === '/' ? '/' : '/[REDACTED]'
      : \Closure::fromCallable($route_sanitizer);
    if (!\array_is_list($query_key_allowlist) || \count($query_key_allowlist) > 64) {
      throw new \InvalidArgumentException('The request-log query-key allowlist must be a list of at most 64 keys.');
    }
    foreach ($query_key_allowlist as $key) {
      if (
        !\is_string($key)
        || !\preg_match('/\A[A-Za-z][A-Za-z0-9_.-]{0,63}\z/D', $key)
        || self::isSensitiveQueryKey($key)
      ) {
        throw new \InvalidArgumentException('The request-log query-key allowlist contains an unsafe key.');
      }
      $this->_query_key_allowlist[$key] = true;
    }
  }

  public function logAttempt(
    ?int $app_id,
    RequestContext $context,
    string $reason_code,
    int $response_code,
    int $execution_ms
  ):bool {
    if ($app_id !== null && $app_id < 1) {
      $app_id = null;
    }
    if (!\preg_match('/\A[A-Z0-9_]{1,64}\z/D', $reason_code)) {
      $reason_code = 'AUTH_ERROR';
    }
    [$route, $query_keys] = $this->redactTarget($context->requestTarget);
    try {
      $result = $this->_db->execute(
        "INSERT INTO {$this->_table}
          (app_id, method, route, query_keys, ip_address, user_agent, reason_code, response_code, execution_ms)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
        [
          $app_id,
          self::truncate(\strtoupper($context->method), 16),
          self::truncate($route, 500),
          $query_keys === [] ? null : \json_encode($query_keys, \JSON_THROW_ON_ERROR),
          $context->clientIp,
          self::truncate($context->userAgent, 500),
          $reason_code,
          $response_code,
          \max(0, $execution_ms),
        ]
      );
      if ($result === false || $this->_db->affectedRows() !== 1) {
        $this->diagnose();
        return false;
      }
      return true;
    } catch (\Throwable) {
      $this->diagnose();
      return false;
    }
  }

  /** Compatibility API; path is redacted before storage. */
  public function log(
    int $app_id,
    string $method,
    #[\SensitiveParameter] string $path,
    ?string $ip_address = null,
    ?string $user_agent = null,
    ?int $response_code = null,
    ?int $execution_ms = null
  ):bool {
    return $this->logAttempt(
      $app_id,
      new RequestContext([], '', $method, $path, 'https', $ip_address, $ip_address, $user_agent),
      ($response_code ?? 200) < 400 ? 'AUTHENTICATED' : 'AUTH_ERROR',
      $response_code ?? 200,
      $execution_ms ?? 0
    );
  }

  public function logFromGlobals(int $app_id, ?int $response_code = null):bool {
    try {
      $context = (new RequestContextResolver($this->_config))->resolve(body: '');
      return $this->logAttempt(
        $app_id,
        $context,
        ($response_code ?? 200) < 400 ? 'AUTHENTICATED' : 'AUTH_ERROR',
        $response_code ?? 200,
        0
      );
    } catch (\Throwable) {
      $this->diagnose();
      return false;
    }
  }

  public function getClientIp():?string {
    try {
      return (new RequestContextResolver($this->_config))->resolve(body: '')->clientIp;
    } catch (\Throwable) {
      return null;
    }
  }

  /**
   * @param array<string, mixed> $params
   * @return array<string, string>
   */
  public function sanitizeParams(array $params):array {
    $safe = [];
    foreach ($params as $key => $_value) {
      $safe[(string) $key] = '[REDACTED]';
    }
    return $safe;
  }

  /** @deprecated Query values are never logged, so extra sensitive keys are unnecessary. */
  /** @param list<string> $keys */
  public function addSensitiveKeys(array $keys):void {}

  /** @return array<string, mixed> */
  public function getStats(int $app_id, string $since = '-24 hours'):array {
    if ($app_id < 1) {
      throw new \InvalidArgumentException('App ID must be positive.');
    }
    $since_time = \strtotime($since, $this->_clock->now());
    if ($since_time === false) {
      throw new \InvalidArgumentException('Statistics interval is invalid.');
    }
    try {
      $result = $this->_db->fetchOne(
        "SELECT COUNT(*) AS total_requests,
          COUNT(DISTINCT ip_address) AS unique_ips,
          AVG(execution_ms) AS avg_execution_ms,
          MAX(execution_ms) AS max_execution_ms,
          SUM(CASE WHEN response_code >= 400 THEN 1 ELSE 0 END) AS error_count
         FROM {$this->_table} WHERE app_id = ? AND _created >= ?",
        [$app_id, \gmdate('Y-m-d H:i:s', $since_time)]
      );
      if ($result === false) {
        $this->diagnose();
        throw new RepositoryException('request_log_stats');
      }
      return $result;
    } catch (RepositoryException $exception) {
      throw $exception;
    } catch (\Throwable) {
      $this->diagnose();
      throw new RepositoryException('request_log_stats');
    }
  }

  public function cleanup(?int $days_to_keep = null):int {
    $days = $days_to_keep ?? $this->_config->getLogRetentionDays();
    if ($days < 1 || $days > 3650) {
      throw new \InvalidArgumentException('Log retention is invalid.');
    }
    $cutoff = \gmdate('Y-m-d H:i:s', $this->_clock->now() - ($days * 86400));
    $result = $this->_db->execute("DELETE FROM {$this->_table} WHERE _created < ?", [$cutoff]);
    if ($result === false) {
      $this->diagnose();
      return 0;
    }
    return $this->_db->affectedRows();
  }

  /** @return array{string, list<string>} */
  private function redactTarget(string $target):array {
    $parts = \explode('?', $target, 2);
    $route = $this->sanitizeRoute($parts[0]);
    $query = $parts[1] ?? null;
    if ($query === null || $query === '' || $this->_query_key_allowlist === []) {
      return [$route, []];
    }
    $keys = [];
    foreach (\array_slice(\explode('&', $query), 0, 64) as $pair) {
      if (!\str_contains($pair, '=')) {
        continue;
      }
      $raw = \explode('=', $pair, 2)[0];
      if (\preg_match('/%(?![0-9A-Fa-f]{2})/', $raw)) {
        continue;
      }
      $key = \rawurldecode($raw);
      if (isset($this->_query_key_allowlist[$key])) {
        $keys[] = $key;
      }
    }
    return [$route, \array_values(\array_unique($keys))];
  }

  private static function truncate(?string $value, int $max):?string {
    if ($value === null || \strlen($value) <= $max) {
      return $value;
    }
    return \substr($value, 0, $max);
  }

  private function sanitizeRoute(#[\SensitiveParameter] string $path):string {
    try {
      $route = ($this->_route_sanitizer)($path);
    } catch (\Throwable) {
      $this->diagnose();
      return '/[REDACTED]';
    }
    if (
      !\is_string($route)
      || $route === ''
      || \strlen($route) > 500
      || $route[0] !== '/'
      || \preg_match('/[\x00-\x20\x7F?#%\\\\]/', $route)
    ) {
      $this->diagnose();
      return '/[REDACTED]';
    }
    return $route;
  }

  private static function isSensitiveQueryKey(string $key):bool {
    return \preg_match(
      '/(?:\A|[_.-])(?:auth|credential|email|nonce|pass(?:word)?|secret|signature|sk|token)(?:\z|[_.-])|api[_.-]?key/i',
      $key
    ) === 1;
  }

  private function diagnose():void {
    if ($this->_diagnostic !== null) {
      try {
        ($this->_diagnostic)('request_log_unavailable');
      } catch (\Throwable) {
        // Diagnostics are deliberately best effort and carry no raw failure.
      }
    }
  }
}
