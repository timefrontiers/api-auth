<?php

declare(strict_types=1);

namespace TimeFrontiers\Auth\Tests\Unit;

use PHPUnit\Framework\TestCase;
use TimeFrontiers\Auth\Config;
use TimeFrontiers\Auth\Request\RequestContextResolver;

final class RequestContextTest extends TestCase {

  public function testUntrustedPeerCannotSpoofForwardingHeadersOrScheme():void {
    $resolver = new RequestContextResolver(new Config(['trusted_proxies' => ['10.0.0.0/8']]));
    $context = $resolver->resolve([], '', 'GET', '/ping', [
      'REMOTE_ADDR' => '198.51.100.20',
      'HTTP_X_FORWARDED_FOR' => '203.0.113.9',
      'HTTP_X_FORWARDED_PROTO' => 'https',
    ]);
    self::assertSame('198.51.100.20', $context->clientIp);
    self::assertSame('http', $context->scheme);
  }

  public function testTrustedProxyChainIsWalkedRightToLeftForIpv4():void {
    $resolver = new RequestContextResolver(new Config([
      'trusted_proxies' => ['10.0.0.0/8', '192.0.2.0/24'],
    ]));
    $context = $resolver->resolve([], '', 'GET', '/ping', [
      'REMOTE_ADDR' => '10.0.0.3',
      'HTTP_X_FORWARDED_FOR' => '203.0.113.9, 192.0.2.8, 10.0.0.2',
      'HTTP_X_FORWARDED_PROTO' => 'https',
    ]);
    self::assertSame('203.0.113.9', $context->clientIp);
    self::assertSame('https', $context->scheme);
  }

  public function testIpv6TrustedProxyAndMalformedForwardingFallback():void {
    $resolver = new RequestContextResolver(new Config(['trusted_proxies' => ['2001:db8::/32']]));
    $good = $resolver->resolve([], '', 'GET', '/ping', [
      'REMOTE_ADDR' => '2001:db8::10', 'HTTP_X_FORWARDED_FOR' => '2001:4860::8',
    ]);
    self::assertSame('2001:4860::8', $good->clientIp);

    $bad = $resolver->resolve([], '', 'GET', '/ping', [
      'REMOTE_ADDR' => '2001:db8::10', 'HTTP_X_FORWARDED_FOR' => 'not-an-ip',
    ]);
    self::assertSame('2001:db8::10', $bad->clientIp);
  }
}
