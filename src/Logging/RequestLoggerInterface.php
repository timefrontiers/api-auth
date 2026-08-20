<?php

declare(strict_types=1);

namespace TimeFrontiers\Auth\Logging;

use TimeFrontiers\Auth\Request\RequestContext;

interface RequestLoggerInterface {

  public function logAttempt(
    ?int $app_id,
    RequestContext $context,
    string $reason_code,
    int $response_code,
    int $execution_ms
  ):bool;
}
