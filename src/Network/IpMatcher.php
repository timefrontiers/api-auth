<?php

declare(strict_types=1);

namespace TimeFrontiers\Auth\Network;

final class IpMatcher {

  public static function isValidRange(string $range):bool {
    try {
      self::parse($range);
      return true;
    } catch (\InvalidArgumentException) {
      return false;
    }
  }

  public static function contains(string $range, string $ip):bool {
    $packed_ip = \inet_pton($ip);
    if ($packed_ip === false) {
      return false;
    }

    [$network, $prefix] = self::parse($range);
    if (\strlen($network) !== \strlen($packed_ip)) {
      return false;
    }

    $whole_bytes = \intdiv($prefix, 8);
    $remaining_bits = $prefix % 8;
    if ($whole_bytes > 0 && \substr($network, 0, $whole_bytes) !== \substr($packed_ip, 0, $whole_bytes)) {
      return false;
    }

    if ($remaining_bits === 0) {
      return true;
    }

    $mask = (0xFF << (8 - $remaining_bits)) & 0xFF;
    return (\ord($network[$whole_bytes]) & $mask) === (\ord($packed_ip[$whole_bytes]) & $mask);
  }

  /** @return array{string, int} */
  private static function parse(string $range):array {
    [$address, $prefix_text] = \array_pad(\explode('/', $range, 2), 2, null);
    if (!\is_string($address)) {
      throw new \InvalidArgumentException('Invalid IP address or CIDR range.');
    }
    $network = \inet_pton($address);
    if ($network === false) {
      throw new \InvalidArgumentException('Invalid IP address or CIDR range.');
    }

    $maximum = \strlen($network) * 8;
    if ($prefix_text === null) {
      return [$network, $maximum];
    }

    if (!\preg_match('/\A(?:0|[1-9][0-9]{0,2})\z/D', $prefix_text)) {
      throw new \InvalidArgumentException('Invalid CIDR prefix.');
    }

    $prefix = (int) $prefix_text;
    if ($prefix > $maximum) {
      throw new \InvalidArgumentException('CIDR prefix is outside the address range.');
    }

    return [$network, $prefix];
  }
}
