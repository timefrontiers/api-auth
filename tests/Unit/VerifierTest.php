<?php

declare(strict_types=1);

namespace TimeFrontiers\Auth\Tests\Unit;

use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use TimeFrontiers\Auth\Client\Signer;
use TimeFrontiers\Auth\Config;
use TimeFrontiers\Auth\Exception\{ExpiredRequestException, InvalidRequestException, InvalidSignatureException};
use TimeFrontiers\Auth\Tests\Support\FixedClock;
use TimeFrontiers\Auth\Verifier;

final class VerifierTest extends TestCase {

  private Verifier $verifier;
  protected function setUp():void { $this->verifier = new Verifier(new Config(), new FixedClock()); }

  public function testStrictHeadersAndOptionalPublicKey():void {
    $headers = $this->headers();
    $headers['X-Public-Key'] = 'pk_selector';
    $result = $this->verifier->extractHeaders($headers);
    self::assertSame('1', $result['credential_selector']);
    self::assertSame(1, $result['legacy_app_id']);
    self::assertSame('pk_selector', $result['public_key']);
    self::assertSame(1700000000, $result['timestamp']);
  }

  #[DataProvider('invalidHeaders')]
  public function testMalformedHeaderShapesFailBeforeDatabaseAccess(array $headers):void {
    $this->expectException(InvalidRequestException::class);
    $this->verifier->extractHeaders($headers);
  }

  /** @return list<array{array<string, mixed>}> */
  public static function invalidHeaders():array {
    $base = self::headersStatic();
    return [
      [[...$base, 'X-App-Id' => '01']],
      [[...$base, 'X-App-Id' => '9999999999999999999']],
      [[...$base, 'X-App-Selector' => 'analytics.app']],
      [[...$base, 'X-Timestamp' => '1e3']],
      [[...$base, 'X-Nonce' => 'ABCDEF']],
      [[...$base, 'X-Signature' => ['bad']]],
      [[...$base, 'X-Body-Hash' => 'not-hex']],
      [[...$base, 'X-Signature' => \str_repeat('a', 4097)]],
      [[...$base, 'x-app-id' => '1']],
    ];
  }

  public function testPublicCredentialSelectorIsCanonicalAndNonNumeric():void {
    $headers = $this->headers();
    unset($headers['X-App-Id']);
    $headers['X-App-Selector'] = 'analytics.app';

    $result = $this->verifier->extractHeaders($headers);

    self::assertSame('analytics.app', $result['credential_selector']);
    self::assertNull($result['legacy_app_id']);
  }

  public function testNumericPublicSelectorRemainsASelector():void {
    $headers = $this->headers();
    unset($headers['X-App-Id']);
    $headers['X-App-Selector'] = '1234';

    $result = $this->verifier->extractHeaders($headers);

    self::assertSame('1234', $result['credential_selector']);
    self::assertNull($result['legacy_app_id']);
  }

  public function testZeroBodyRequiresAndVerifiesHash():void {
    $this->expectException(InvalidSignatureException::class);
    $this->verifier->verifyBodyHash('', '0');
  }

  public function testEmptyBodyRejectsUnexpectedHash():void {
    $this->expectException(InvalidSignatureException::class);
    $this->verifier->verifyBodyHash(Signer::hashBody(''), '');
  }

  public function testTimestampUsesEffectiveAppTtlAndSkew():void {
    $this->verifier->verifyTimestamp(1699999970, 30);
    $this->verifier->verifyTimestamp(1700000030, 30);
    $this->expectException(ExpiredRequestException::class);
    $this->verifier->verifyTimestamp(1699999969, 30);
  }

  public function testInvalidPersistedTtlIsRejected():void {
    $this->expectException(InvalidRequestException::class);
    $this->verifier->verifyTimestamp(1700000000, 301);
  }

  /** @return array<string, string> */
  private function headers():array { return self::headersStatic(); }
  /** @return array<string, string> */
  private static function headersStatic():array {
    return [
      'X-App-Id' => '1', 'X-Timestamp' => '1700000000',
      'X-Nonce' => '00112233445566778899aabbccddeeff',
      'X-Signature' => \str_repeat('a', 64),
    ];
  }
}
