<?php

declare(strict_types=1);

namespace TimeFrontiers\Auth\Nonce;

enum NonceStoreResult:string {
  case STORED = 'stored';
  case DUPLICATE = 'duplicate';
  case UNAVAILABLE = 'unavailable';
}
