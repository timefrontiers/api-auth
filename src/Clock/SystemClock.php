<?php

declare(strict_types=1);

namespace TimeFrontiers\Auth\Clock;

final class SystemClock implements ClockInterface {

  public function now():int {
    return \time();
  }
}
