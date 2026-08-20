<?php

declare(strict_types=1);

namespace TimeFrontiers\Auth\Exception;

class RateLimitExceededException extends AuthException {

  public const CODE = 'RATE_LIMIT_EXCEEDED';

  private int $_retry_after;

  /** @param array<string, mixed> $context */
  public function __construct(int $retry_after = 60, array $context = []) {
    $this->_retry_after = $retry_after;
    parent::__construct(
      "Rate limit exceeded. Retry after {$retry_after} seconds.",
      self::CODE,
      $context
    );
  }

  public function getRetryAfter():int {
    return $this->_retry_after;
  }

  public function getClientMessage():string {
    return "Rate limit exceeded. Please retry after {$this->_retry_after} seconds.";
  }
}
