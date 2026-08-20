<?php

declare(strict_types=1);

namespace TimeFrontiers\Auth\Tests\Unit;

use PHPUnit\Framework\TestCase;
use TimeFrontiers\Auth\Client\Signer;
use TimeFrontiers\Auth\Clock\ClockInterface;
use TimeFrontiers\Auth\Config;
use TimeFrontiers\Auth\Verifier;

final class ProtocolFixtureTest extends TestCase {

  public function testPublishedClientVectorsAreTheServerAuthority():void {
    $signer_file = (new \ReflectionClass(Signer::class))->getFileName();
    self::assertIsString($signer_file);
    $json = \file_get_contents(\dirname($signer_file, 2) . '/fixtures/protocol-v1.1.json');
    self::assertIsString($json);
    /** @var array{app_id:string,hmac_test_key:string,timestamp:int,nonce:string,cases:list<array{name:string,method:string,request_target:string,body:string,body_hash:string,signature:string,valid:bool}>} $fixture */
    $fixture = \json_decode($json, true, 32, \JSON_THROW_ON_ERROR);
    $clock = new class($fixture['timestamp']) implements ClockInterface {
      public function __construct(private int $now) {}
      public function now():int { return $this->now; }
    };
    $verifier = new Verifier(new Config(['default_ttl' => 300, 'max_ttl' => 300]), $clock);

    foreach ($fixture['cases'] as $case) {
      $verifier->verifyBodyHash($case['body_hash'], $case['body']);
      if ($case['valid']) {
        $verifier->verifySignature(
          $case['signature'], $fixture['hmac_test_key'], $fixture['app_id'],
          $case['method'], $case['request_target'], $fixture['timestamp'], $fixture['nonce'], $case['body_hash']
        );
        self::addToAssertionCount(1);
      } else {
        try {
          $verifier->verifySignature(
            $case['signature'], $fixture['hmac_test_key'], $fixture['app_id'],
            $case['method'], $case['request_target'], $fixture['timestamp'], $fixture['nonce'], $case['body_hash']
          );
          self::fail('Invalid shared signature was accepted.');
        } catch (\TimeFrontiers\Auth\Exception\InvalidSignatureException) {
          self::addToAssertionCount(1);
        }
      }
    }
  }
}
