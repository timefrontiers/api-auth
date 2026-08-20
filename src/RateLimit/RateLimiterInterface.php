<?php

declare(strict_types=1);

namespace TimeFrontiers\Auth\RateLimit;

interface RateLimiterInterface {

  public function consume(int $app_id, int $limit):RateLimitResult;
}
