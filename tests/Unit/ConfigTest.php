<?php

declare(strict_types=1);

namespace TimeFrontiers\Auth\Tests\Unit;

use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use TimeFrontiers\Auth\Config;
use TimeFrontiers\Auth\Exception\ConfigurationException;

final class ConfigTest extends TestCase {

  public function testValidatedConfigurationAndCaseInsensitiveBoolean():void {
    $config = new Config([
      'enforce_https' => 'FALSE',
      'allow_insecure_development' => 'TRUE',
      'trusted_proxies' => ['10.0.0.0/8', '2001:db8::/32'],
    ]);
    self::assertFalse($config->shouldEnforceHttps());
    self::assertSame(32, $config->getMinNonceLength());
    self::assertSame(['10.0.0.0/8', '2001:db8::/32'], $config->getTrustedProxies());
  }

  #[DataProvider('invalidOptions')]
  public function testInvalidOrUnsafeConfigurationFailsClosed(array $options):void {
    $this->expectException(ConfigurationException::class);
    new Config($options);
  }

  /** @return list<array{array<string, mixed>}> */
  public static function invalidOptions():array {
    return [
      [['default_ttl' => 0]],
      [['default_ttl' => 301, 'max_ttl' => 300]],
      [['dev_mode' => true]],
      [['enforce_https' => false]],
      [['trusted_proxies' => ['not-an-ip']]],
      [['allowed_ips_bypass' => ['127.0.0.1']]],
    ];
  }
}
