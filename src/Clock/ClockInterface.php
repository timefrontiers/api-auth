<?php

declare(strict_types=1);

namespace TimeFrontiers\Auth\Clock;

interface ClockInterface {

  public function now():int;
}
