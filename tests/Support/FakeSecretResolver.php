<?php

declare(strict_types=1);

namespace TimeFrontiers\Auth\Tests\Support;

use TimeFrontiers\Auth\Entity\AuthenticationRecord;
use TimeFrontiers\Auth\Secret\SecretResolverInterface;

final class FakeSecretResolver implements SecretResolverInterface {
  /** @param non-empty-list<string> $secrets */
  public function __construct(#[\SensitiveParameter] public array $secrets) {}
  public function resolve(AuthenticationRecord $record):array { return $this->secrets; }
}
