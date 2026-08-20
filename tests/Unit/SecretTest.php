<?php

declare(strict_types=1);

namespace TimeFrontiers\Auth\Tests\Unit;

use PHPUnit\Framework\TestCase;
use TimeFrontiers\Auth\{Authenticator, Config, Verifier};
use TimeFrontiers\Auth\Entity\{App, AuthenticationRecord, CreatedApp};
use TimeFrontiers\Auth\Repository\AppRepository;
use TimeFrontiers\Auth\Request\RequestContext;
use TimeFrontiers\Auth\Secret\{DatabaseSecretResolver, SodiumSecretCipher};
use TimeFrontiers\Auth\Tests\Support\{
  FakeNonceStore,
  FakeRateLimiter,
  FixedClock,
  RecordingLogger,
  ScriptedSqlDatabase
};

final class SecretTest extends TestCase {

  public function testEncryptionRoundTripAndRotationOverlap():void {
    $cipher = new SodiumSecretCipher('k2', ['k1' => \str_repeat('1', 32), 'k2' => \str_repeat('2', 32)]);
    $current = $cipher->encrypt('current-secret');
    $previous = $cipher->encrypt('previous-secret');
    $record = new AuthenticationRecord(new App(AppTest::row()), [
      'current_key_id' => $current->keyId,
      'current_secret_ciphertext' => $current->ciphertext,
      'current_secret_nonce' => $current->nonce,
      'previous_key_id' => $previous->keyId,
      'previous_secret_ciphertext' => $previous->ciphertext,
      'previous_secret_nonce' => $previous->nonce,
      'previous_valid_until' => '2023-11-14 22:14:00',
    ]);
    $resolved = (new DatabaseSecretResolver($cipher, new FixedClock()))->resolve($record);
    self::assertSame(['current-secret', 'previous-secret'], $resolved);
    self::assertStringNotContainsString('current-secret', \print_r($record, true));
  }

  public function testCreatedSecretCanOnlyBeRevealedOnce():void {
    $created = new CreatedApp(new App(AppTest::row()), 'new-secret');
    self::assertSame('new-secret', $created->revealSecret());
    $this->expectException(\LogicException::class);
    $created->revealSecret();
  }

  public function testZeroSecondOverlapDoesNotAcceptThePreviousSecret():void {
    $record = new AuthenticationRecord(new App(AppTest::row()), [
      'legacy_secret_key' => 'current-secret',
      'previous_legacy_secret' => 'previous-secret',
      'previous_valid_until' => '2023-11-14 22:13:20',
    ]);
    self::assertSame(
      ['current-secret'],
      (new DatabaseSecretResolver(null, new FixedClock()))->resolve($record)
    );
  }

  public function testSecretBearingObjectGraphCannotLeakThroughDebugOrSerialization():void {
    $master_key = 'audit-encryption-master-key-0001';
    $hmac_secret = 'audit-hmac-secret-sentinel';
    $body_secret = 'audit-body-secret-sentinel';
    $signature_secret = \str_repeat('a', 64);
    self::assertSame(\SODIUM_CRYPTO_SECRETBOX_KEYBYTES, \strlen($master_key));

    $clock = new FixedClock();
    $config = new Config();
    $cipher = new SodiumSecretCipher('audit-key-id', ['audit-key-id' => $master_key]);
    $encrypted = $cipher->encrypt($hmac_secret);
    $resolver = new DatabaseSecretResolver($cipher, $clock);
    $record = new AuthenticationRecord(new App(AppTest::row()), [
      'legacy_secret_key' => $hmac_secret,
    ]);
    $created = new CreatedApp(new App(AppTest::row()), $hmac_secret);
    $repository = new AppRepository(
      new ScriptedSqlDatabase(),
      secret_cipher: $cipher,
      config: $config,
      clock: $clock
    );
    $context = new RequestContext(
      ['X-Signature' => $signature_secret],
      $body_secret,
      'POST',
      '/reset/path-secret?token=query-secret',
      'https',
      '192.0.2.1',
      '192.0.2.1',
      'audit-agent'
    );
    $authenticator = new Authenticator(
      $config,
      new Verifier($config, $clock),
      new FakeNonceStore(),
      $repository,
      new RecordingLogger(),
      rate_limiter: new FakeRateLimiter(),
      secret_resolver: $resolver,
      clock: $clock
    );

    $objects = [$cipher, $encrypted, $resolver, $record, $created, $repository, $context, $authenticator];
    $debug = \print_r($objects, true);
    foreach ([$master_key, $hmac_secret, $body_secret, $signature_secret, 'path-secret', 'query-secret'] as $sentinel) {
      self::assertStringNotContainsString($sentinel, $debug);
    }

    foreach ($objects as $object) {
      try {
        \serialize($object);
        self::fail($object::class . ' unexpectedly allowed serialization.');
      } catch (\LogicException) {
        self::addToAssertionCount(1);
      }
    }
  }
}
