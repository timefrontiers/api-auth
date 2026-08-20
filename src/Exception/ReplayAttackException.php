<?php

declare(strict_types=1);

namespace TimeFrontiers\Auth\Exception;

class ReplayAttackException extends AuthException {

  public const CODE = 'REPLAY_DETECTED';

  /** @param array<string, mixed> $context */
  public function __construct(
    string $message = 'Duplicate nonce detected',
    array $context = []
  ) {
    parent::__construct($message, self::CODE, $context);
  }

  public function getClientMessage():string {
    return 'Request rejected. Please use a unique nonce for each request.';
  }
}
