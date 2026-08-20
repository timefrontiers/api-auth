<?php

declare(strict_types=1);

namespace TimeFrontiers\Auth\Tests\Unit;

use PHPUnit\Framework\TestCase;
use TimeFrontiers\Auth\Entity\App;

final class AppTest extends TestCase {

  public function testCidrAllowlistAndSecretFreeSerialization():void {
    $app = new App(self::row([
      'allowed_ips' => '["192.0.2.0/24","2001:db8::/32"]',
      'secret_key' => 'must-never-hydrate',
    ]));
    self::assertTrue($app->isIpAllowed('192.0.2.55'));
    self::assertTrue($app->isIpAllowed('2001:db8::7'));
    self::assertFalse($app->isIpAllowed('198.51.100.1'));
    self::assertStringNotContainsString('secret', \serialize($app));
    self::assertArrayNotHasKey('secret_key', $app->toArray());
  }

  public function testMalformedAllowedIpJsonFailsClosed():void {
    $this->expectException(\InvalidArgumentException::class);
    new App(self::row(['allowed_ips' => '{"unexpected":true}']));
  }

  /** @param array<string, mixed> $overrides @return array<string, mixed> */
  public static function row(array $overrides = []):array {
    return \array_merge([
      'id' => 1, 'developer_id' => 2, 'name' => 'test-app', 'title' => 'Test App',
      'description' => null, 'domain' => null, 'webhook_url' => null, 'public_key' => 'pk_test',
      'status' => 'active', 'rate_limit' => 10, 'request_ttl' => 30,
      'allowed_ips' => null, 'metadata' => null, '_created' => '2026-01-01 00:00:00',
      '_updated' => '2026-01-01 00:00:00', 'developer_status' => 'active', '_is_system' => 0,
    ], $overrides);
  }
}
