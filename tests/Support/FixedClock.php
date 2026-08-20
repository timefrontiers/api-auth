<?php

declare(strict_types=1);

namespace TimeFrontiers\Auth\Tests\Support;

use TimeFrontiers\Auth\Clock\ClockInterface;

final class FixedClock implements ClockInterface {

  public function __construct(public int $timestamp = 1700000000) {}
  public function now():int { return $this->timestamp; }
}
