<?php

declare(strict_types=1);

namespace TimeFrontiers\Auth\Tests\Unit;

use PHPUnit\Framework\TestCase;
use TimeFrontiers\Auth\Exception\AuthenticationUnavailableException;
use TimeFrontiers\Auth\Nonce\{DatabaseNonceStore, NonceStoreResult};
use TimeFrontiers\Auth\Tests\Support\{FixedClock, ScriptedSqlDatabase};

final class NonceStoreTest extends TestCase {

  public function testNewDuplicateAndUnavailableAreDistinct():void {
    $db = new ScriptedSqlDatabase();
    $store = new DatabaseNonceStore($db, clock: new FixedClock());
    self::assertSame(NonceStoreResult::STORED, $store->consume(self::nonce(), 1, 30));

    $db->executeResult = false;
    $db->errorCode = 1062;
    self::assertSame(NonceStoreResult::DUPLICATE, $store->consume(self::nonce(), 1, 30));

    $db->errorCode = 2006;
    self::assertSame(NonceStoreResult::UNAVAILABLE, $store->consume(self::nonce(), 1, 30));
  }

  public function testLegacyBooleanSurfaceThrowsOnOutageRatherThanCallingItReplay():void {
    $db = new ScriptedSqlDatabase();
    $db->executeResult = false;
    $db->errorCode = 2006;
    $store = new DatabaseNonceStore($db);
    $this->expectException(AuthenticationUnavailableException::class);
    $store->storeIfNotExists(self::nonce(), 1, 30);
  }

  public function testMaliciousTableIdentifierIsRejected():void {
    $this->expectException(\InvalidArgumentException::class);
    new DatabaseNonceStore(new ScriptedSqlDatabase(), 'auth_nonces; DROP TABLE apps');
  }

  private static function nonce():string { return '00112233445566778899aabbccddeeff'; }
}
