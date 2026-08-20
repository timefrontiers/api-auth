<?php

declare(strict_types=1);

namespace TimeFrontiers\Auth\Request;

use TimeFrontiers\Auth\Network\IpMatcher;

final class TrustedProxyResolver {

  /** @var list<string> */
  private array $_trusted_proxies;

  /** @param list<string> $trusted_proxies */
  public function __construct(array $trusted_proxies) {
    $this->_trusted_proxies = $trusted_proxies;
  }

  public function isTrusted(?string $ip):bool {
    if ($ip === null) {
      return false;
    }

    foreach ($this->_trusted_proxies as $range) {
      if (IpMatcher::contains($range, $ip)) {
        return true;
      }
    }

    return false;
  }

  /** @param array<string, mixed> $server */
  public function resolveClientIp(array $server):?string {
    $remote = self::validIp($server['REMOTE_ADDR'] ?? null);
    if (!$this->isTrusted($remote)) {
      return $remote;
    }

    $forwarded = $server['HTTP_X_FORWARDED_FOR'] ?? null;
    if (\is_string($forwarded) && $forwarded !== '') {
      $hops = \array_map('trim', \explode(',', $forwarded));
      foreach ($hops as $hop) {
        if (self::validIp($hop) === null) {
          return $remote;
        }
      }

      $candidate = $remote;
      for ($index = \count($hops) - 1; $index >= 0 && $this->isTrusted($candidate); $index--) {
        $candidate = $hops[$index];
      }
      return $candidate;
    }

    foreach (['HTTP_CF_CONNECTING_IP', 'HTTP_X_REAL_IP'] as $name) {
      $candidate = self::validIp($server[$name] ?? null);
      if ($candidate !== null) {
        return $candidate;
      }
    }

    return $remote;
  }

  /** @param array<string, mixed> $server */
  public function resolveScheme(array $server):string {
    $direct = self::directScheme($server);
    $remote = self::validIp($server['REMOTE_ADDR'] ?? null);
    if (!$this->isTrusted($remote)) {
      return $direct;
    }

    $forwarded = $server['HTTP_X_FORWARDED_PROTO'] ?? null;
    if (!\is_string($forwarded)) {
      return $direct;
    }

    $values = \array_map(static fn(string $value):string => \strtolower(\trim($value)), \explode(',', $forwarded));
    $proto = $values[\count($values) - 1] ?? '';
    return \in_array($proto, ['http', 'https'], true) ? $proto : $direct;
  }

  /** @param array<string, mixed> $server */
  private static function directScheme(array $server):string {
    $https = $server['HTTPS'] ?? null;
    if (\is_string($https) && !\in_array(\strtolower($https), ['', 'off', '0'], true)) {
      return 'https';
    }
    if (($server['SERVER_PORT'] ?? null) === 443 || ($server['SERVER_PORT'] ?? null) === '443') {
      return 'https';
    }
    return 'http';
  }

  private static function validIp(mixed $value):?string {
    return \is_string($value) && \filter_var($value, \FILTER_VALIDATE_IP) !== false ? $value : null;
  }
}
