<?php

declare(strict_types=1);

namespace TimeFrontiers\Auth\Tests\Support;

use TimeFrontiers\Auth\Logging\RequestLoggerInterface;
use TimeFrontiers\Auth\Request\RequestContext;

final class RecordingLogger implements RequestLoggerInterface {
  /** @var list<array{?int, string, int}> */
  public array $events = [];
  /** @var list<RequestContext> */
  public array $contexts = [];
  public function logAttempt(?int $app_id, RequestContext $context, string $reason_code, int $response_code, int $execution_ms):bool {
    $this->events[] = [$app_id, $reason_code, $response_code];
    $this->contexts[] = $context;
    return true;
  }
}
