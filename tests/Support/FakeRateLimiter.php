<?php

declare(strict_types=1);

namespace TimeFrontiers\Auth\Tests\Support;

use TimeFrontiers\Auth\RateLimit\{RateLimiterInterface, RateLimitResult};

final class FakeRateLimiter implements RateLimiterInterface {
  public bool $allowed = true;
  public function consume(int $app_id, int $limit):RateLimitResult {
    return new RateLimitResult($this->allowed, $this->allowed ? $limit - 1 : 0, 1700003600, 1);
  }
}
