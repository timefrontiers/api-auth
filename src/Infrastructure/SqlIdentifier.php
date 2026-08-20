<?php

declare(strict_types=1);

namespace TimeFrontiers\Auth\Infrastructure;

final class SqlIdentifier {

  public static function quote(string $identifier):string {
    if (!\preg_match('/\A[A-Za-z_][A-Za-z0-9_]{0,63}\z/D', $identifier)) {
      throw new \InvalidArgumentException('Invalid SQL identifier configuration.');
    }

    return "`{$identifier}`";
  }
}
