<?php

declare(strict_types=1);

namespace TimeFrontiers\Auth\Exception;

class InvalidAppException extends AuthException {

  public const CODE = 'INVALID_APP';

  public function __construct(
    string $message = 'Application not found or inactive',
    array $context = []
  ) {
    parent::__construct($message, self::CODE, $context);
  }

  public function getClientMessage():string {
    return 'Invalid or inactive application credentials';
  }
}
