<?php

declare(strict_types=1);

namespace TimeFrontiers\Auth\Secret;

use TimeFrontiers\Auth\Entity\AuthenticationRecord;

interface SecretResolverInterface {

  /** @return non-empty-list<string> */
  public function resolve(AuthenticationRecord $record):array;
}
