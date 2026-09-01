<?php

declare(strict_types=1);

namespace TimeFrontiers\Auth\Tests\Support;

use TimeFrontiers\Auth\Entity\AuthenticationRecord;
use TimeFrontiers\Auth\Repository\AppRepository;

final class FakeAppRepository extends AppRepository {
  public int $calls = 0;
  public ?string $lookupType = null;
  public int|string|null $lookupValue = null;
  public function __construct(public ?AuthenticationRecord $record) {}
  public function findAuthenticationRecordById(int $id):?AuthenticationRecord {
    $this->calls++;
    $this->lookupType = 'id';
    $this->lookupValue = $id;
    return $this->record;
  }
  public function findAuthenticationRecordByName(string $name):?AuthenticationRecord {
    $this->calls++;
    $this->lookupType = 'name';
    $this->lookupValue = $name;
    return $this->record;
  }
}
