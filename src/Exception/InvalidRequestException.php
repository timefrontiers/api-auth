<?php

declare(strict_types=1);

namespace TimeFrontiers\Auth\Exception;

class InvalidRequestException extends AuthException {

  public const CODE = 'INVALID_REQUEST';

  public function __construct(string $message = 'Invalid authentication request.') {
    parent::__construct($message, self::CODE);
  }

  public function getClientMessage():string {
    return 'The authentication request is invalid.';
  }
}
