<?php

declare(strict_types=1);

namespace TimeFrontiers\Auth\Logging;

use TimeFrontiers\SQLDatabase;

/**
 * Request logger for auditing and analytics.
 *
 * Logs are kept separate from authentication logic to avoid
 * blocking requests on logging failures.
 */
class RequestLogger {

  private SQLDatabase $_db;
  private string $_table;
  private array $_sensitive_keys = [
    'password', 'secret', 'token', 'key', 'auth', 'credential',
    'credit_card', 'cvv', 'ssn', 'pin'
  ];

  public function __construct(SQLDatabase $db, string $table = 'request_logs') {
    $this->_db = $db;
    $this->_table = $table;
  }

  /**
   * Log a request.
   */
  public function log(
    int $app_id,
    string $method,
    string $path,
    ?string $ip_address = null,
    ?string $user_agent = null,
    ?int $response_code = null,
    ?int $execution_ms = null
  ):bool {
    try {
      $this->_db->execute(
        "INSERT INTO {$this->_table}
          (app_id, method, path, ip_address, user_agent, response_code, execution_ms)
        VALUES
          (?, ?, ?, ?, ?, ?, ?)",
        [
          $app_id,
          \strtoupper($method),
          $this->_truncate($path, 500),
          $ip_address,
          $this->_truncate($user_agent, 500),
          $response_code,
          $execution_ms,
        ]
      );

      return $this->_db->affectedRows() > 0;
    } catch (\Exception $e) {
      // Log failure should not break the request
      \error_log("Request logging failed: " . $e->getMessage());
      return false;
    }
  }

  /**
   * Log request with automatic context extraction.
   */
  public function logFromGlobals(int $app_id, ?int $response_code = null):bool {
    return $this->log(
      $app_id,
      $_SERVER['REQUEST_METHOD'] ?? 'UNKNOWN',
      $_SERVER['REQUEST_URI'] ?? '/',
      $this->getClientIp(),
      $_SERVER['HTTP_USER_AGENT'] ?? null,
      $response_code
    );
  }

  /**
   * Sanitize parameters for logging (remove sensitive data).
   */
  public function sanitizeParams(array $params):array {
    $sanitized = [];

    foreach ($params as $key => $value) {
      $lower_key = \strtolower((string) $key);

      // Check if key contains sensitive terms
      $is_sensitive = false;
      foreach ($this->_sensitive_keys as $sensitive_key) {
        if (\str_contains($lower_key, $sensitive_key)) {
          $is_sensitive = true;
          break;
        }
      }

      if ($is_sensitive) {
        $sanitized[$key] = '[REDACTED]';
      } elseif (\is_array($value)) {
        $sanitized[$key] = $this->sanitizeParams($value);
      } else {
        $sanitized[$key] = $value;
      }
    }

    return $sanitized;
  }

  /**
   * Add custom sensitive keys to filter.
   */
  public function addSensitiveKeys(array $keys):void {
    $this->_sensitive_keys = \array_merge(
      $this->_sensitive_keys,
      \array_map('strtolower', $keys)
    );
  }

  /**
   * Get client IP, handling proxies.
   */
  public function getClientIp():?string {
    $headers = [
      'HTTP_CF_CONNECTING_IP',     // Cloudflare
      'HTTP_X_FORWARDED_FOR',      // Standard proxy
      'HTTP_X_REAL_IP',            // Nginx
      'REMOTE_ADDR',               // Direct connection
    ];

    foreach ($headers as $header) {
      if (!empty($_SERVER[$header])) {
        $ip = $_SERVER[$header];
        // X-Forwarded-For can contain multiple IPs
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
   * Truncate string to max length.
   */
  private function _truncate(?string $value, int $max_length):?string {
    if ($value === null) {
      return null;
    }

    return \strlen($value) > $max_length
      ? \substr($value, 0, $max_length - 3) . '...'
      : $value;
  }

  /**
   * Get request statistics for an app.
   */
  public function getStats(int $app_id, string $since = '-24 hours'):array {
    $result = $this->_db->fetchOne(
      "SELECT
        COUNT(*) as total_requests,
        COUNT(DISTINCT ip_address) as unique_ips,
        AVG(execution_ms) as avg_execution_ms,
        MAX(execution_ms) as max_execution_ms,
        SUM(CASE WHEN response_code >= 400 THEN 1 ELSE 0 END) as error_count
      FROM {$this->_table}
      WHERE app_id = ?
      AND _created >= ?",
      [$app_id, \date('Y-m-d H:i:s', \strtotime($since))]
    );

    return $result ?: [];
  }

  /**
   * Clean up old logs.
   */
  public function cleanup(int $days_to_keep = 30):int {
    $this->_db->execute(
      "DELETE FROM {$this->_table}
       WHERE _created < DATE_SUB(NOW(), INTERVAL ? DAY)",
      [$days_to_keep]
    );

    return $this->_db->affectedRows();
  }
}
