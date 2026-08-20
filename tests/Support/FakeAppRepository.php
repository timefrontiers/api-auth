<?php

declare(strict_types=1);

namespace TimeFrontiers\Auth\Tests\Support;

use TimeFrontiers\Auth\Entity\AuthenticationRecord;
use TimeFrontiers\Auth\Repository\AppRepository;

final class FakeAppRepository extends AppRepository {
  public int $calls = 0;
  public function __construct(public ?AuthenticationRecord $record) {}
  public function findAuthenticationRecordById(int $id):?AuthenticationRecord {
    $this->calls++;
    return $this->record;
  }
}
