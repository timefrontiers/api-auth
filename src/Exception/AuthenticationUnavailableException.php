<?php

declare(strict_types=1);

namespace TimeFrontiers\Auth\Exception;

final class AuthenticationUnavailableException extends AuthException {

  public const CODE = 'AUTH_UNAVAILABLE';

  public function __construct(string $operation = 'authentication') {
    parent::__construct(
      'Authentication infrastructure is unavailable.',
      self::CODE,
      ['operation' => $operation]
    );
  }

  public function getClientMessage():string {
    return 'Authentication is temporarily unavailable. Please retry later.';
  }
}
