<?php

declare(strict_types=1);

namespace TimeFrontiers\Auth\RateLimit;

use TimeFrontiers\SQLDatabase;
use TimeFrontiers\Auth\Clock\{ClockInterface, SystemClock};
use TimeFrontiers\Auth\Exception\AuthenticationUnavailableException;
use TimeFrontiers\Auth\Infrastructure\SqlIdentifier;

/** Atomic fixed-window limiter for MySQL and MariaDB. */
final class DatabaseRateLimiter implements RateLimiterInterface {

  private string $_table;
  private ClockInterface $_clock;

  public function __construct(
    private readonly SQLDatabase $_db,
    private readonly int $_window_seconds = 3600,
    string $table = 'auth_rate_limits',
    ?ClockInterface $clock = null
  ) {
    if ($this->_window_seconds < 1 || $this->_window_seconds > 86400) {
      throw new \InvalidArgumentException('Rate-limit window is invalid.');
    }
    $this->_table = SqlIdentifier::quote($table);
    $this->_clock = $clock ?? new SystemClock();
  }

  public function consume(int $app_id, int $limit):RateLimitResult {
    if ($app_id < 1 || $limit < 1) {
      throw new AuthenticationUnavailableException('rate_limiter');
    }
    $now = $this->_clock->now();
    $window_start = \intdiv($now, $this->_window_seconds) * $this->_window_seconds;
    $window_text = \gmdate('Y-m-d H:i:s', $window_start);

    $result = $this->_db->execute(
      "INSERT INTO {$this->_table} (app_id, window_start, request_count)
       VALUES (?, ?, LAST_INSERT_ID(1))
       ON DUPLICATE KEY UPDATE request_count = LAST_INSERT_ID(request_count + 1)",
      [$app_id, $window_text]
    );
    if ($result === false) {
      throw new AuthenticationUnavailableException('rate_limiter');
    }

    $row = $this->_db->fetchOne('SELECT LAST_INSERT_ID() AS request_count');
    if ($row === false || !isset($row['request_count']) || !\is_numeric($row['request_count'])) {
      throw new AuthenticationUnavailableException('rate_limiter');
    }
    $count = (int) $row['request_count'];
    if ($count < 1) {
      throw new AuthenticationUnavailableException('rate_limiter');
    }

    return new RateLimitResult(
      $count <= $limit,
      \max(0, $limit - $count),
      $window_start + $this->_window_seconds,
      $count
    );
  }

  public function cleanup(int $windows_to_keep = 2):int {
    if ($windows_to_keep < 1 || $windows_to_keep > 168) {
      throw new \InvalidArgumentException('Rate-limit cleanup retention is invalid.');
    }
    $cutoff = $this->_clock->now() - ($this->_window_seconds * $windows_to_keep);
    $result = $this->_db->execute(
      "DELETE FROM {$this->_table} WHERE window_start < ?",
      [\gmdate('Y-m-d H:i:s', $cutoff)]
    );
    if ($result === false) {
      throw new AuthenticationUnavailableException('rate_limit_cleanup');
    }
    return $this->_db->affectedRows();
  }
}
