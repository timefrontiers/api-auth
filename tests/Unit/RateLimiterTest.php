<?php

declare(strict_types=1);

namespace TimeFrontiers\Auth\Tests\Unit;

use PHPUnit\Framework\TestCase;
use TimeFrontiers\Auth\Exception\AuthenticationUnavailableException;
use TimeFrontiers\Auth\RateLimit\DatabaseRateLimiter;
use TimeFrontiers\Auth\Tests\Support\{FixedClock, ScriptedSqlDatabase};

final class RateLimiterTest extends TestCase {

  public function testFixedWindowBoundaryMetadata():void {
    $db = new ScriptedSqlDatabase();
    $db->oneResult = ['request_count' => '10'];
    $result = (new DatabaseRateLimiter($db, 3600, clock: new FixedClock()))->consume(1, 10);
    self::assertTrue($result->allowed);
    self::assertSame(0, $result->remaining);
    self::assertSame(1700002800, $result->resetAt);

    $db->oneResult = ['request_count' => '11'];
    self::assertFalse((new DatabaseRateLimiter($db, 3600, clock: new FixedClock()))->consume(1, 10)->allowed);
  }

  public function testDatabaseFailureFailsClosed():void {
    $db = new ScriptedSqlDatabase();
    $db->executeResult = false;
    $this->expectException(AuthenticationUnavailableException::class);
    (new DatabaseRateLimiter($db))->consume(1, 10);
  }
}
