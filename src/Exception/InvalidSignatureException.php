<?php

declare(strict_types=1);

namespace TimeFrontiers\Auth\Exception;

class InvalidSignatureException extends AuthException {

  public const CODE = 'INVALID_SIGNATURE';

  /** @param array<string, mixed> $context */
  public function __construct(
    string $message = 'Signature verification failed',
    array $context = []
  ) {
    parent::__construct($message, self::CODE, $context);
  }

  public function getClientMessage():string {
    return 'Invalid request signature';
  }
}
