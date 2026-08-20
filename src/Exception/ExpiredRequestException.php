<?php

declare(strict_types=1);

namespace TimeFrontiers\Auth\Exception;

class ExpiredRequestException extends AuthException {

  public const CODE = 'REQUEST_EXPIRED';

  /** @param array<string, mixed> $context */
  public function __construct(
    string $message = 'Request timestamp expired',
    array $context = []
  ) {
    parent::__construct($message, self::CODE, $context);
  }

  public function getClientMessage():string {
    return 'Request has expired. Please retry with a fresh timestamp.';
  }
}
