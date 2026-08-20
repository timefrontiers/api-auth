<?php

declare(strict_types=1);

namespace TimeFrontiers\Auth\Exception;

final class InsecureTransportException extends AuthException {

  public const CODE = 'HTTPS_REQUIRED';

  public function __construct() {
    parent::__construct('HTTPS is required.', self::CODE);
  }

  public function getClientMessage():string {
    return 'HTTPS is required for authentication.';
  }
}
