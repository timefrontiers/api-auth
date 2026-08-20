<?php

declare(strict_types=1);

namespace TimeFrontiers\Auth;

use TimeFrontiers\Auth\Exception\ConfigurationException;
use TimeFrontiers\Auth\Network\IpMatcher;

/** Immutable, validated authentication configuration. */
final class Config {

  public const PROTOCOL_NONCE_LENGTH = 32;

  private int $_default_ttl;
  private int $_max_ttl;
  private int $_clock_skew_tolerance;
  private bool $_enforce_https;
  private bool $_dev_mode;
  private bool $_log_requests;
  /** @var list<string> */
  private array $_trusted_proxies;
  private int $_max_auth_header_bytes;
  private int $_max_body_bytes;
  private int $_max_request_target_bytes;
  private int $_rate_window_seconds;
  private int $_max_rate_limit;
  private int $_log_retention_days;
  private int $_secret_overlap_seconds;

  /** @param array<string, mixed> $options */
  public function __construct(array $options = []) {
    $this->_default_ttl = self::integer($options, 'default_ttl', 30, 1, 86400);
    $this->_max_ttl = self::integer($options, 'max_ttl', 300, 1, 86400);
    if ($this->_default_ttl > $this->_max_ttl) {
      throw new ConfigurationException('default_ttl cannot exceed max_ttl.');
    }

    $this->_clock_skew_tolerance = self::integer($options, 'clock_skew_tolerance', 30, 0, 300);
    $this->_enforce_https = self::boolean($options, 'enforce_https', true);
    $this->_dev_mode = self::boolean($options, 'dev_mode', false);
    $this->_log_requests = self::boolean($options, 'log_requests', true);
    $insecure_ack = self::boolean($options, 'allow_insecure_development', false);
    if (($this->_dev_mode || !$this->_enforce_https) && !$insecure_ack) {
      throw new ConfigurationException(
        'Development mode or disabled HTTPS requires allow_insecure_development=true.'
      );
    }

    if (isset($options['allowed_ips_bypass']) && $options['allowed_ips_bypass'] !== []) {
      throw new ConfigurationException('allowed_ips_bypass was removed; configure trusted proxies instead.');
    }

    $proxies = $options['trusted_proxies'] ?? [];
    if (!\is_array($proxies) || !\array_is_list($proxies)) {
      throw new ConfigurationException('trusted_proxies must be a list of IP addresses or CIDRs.');
    }
    $this->_trusted_proxies = [];
    foreach ($proxies as $proxy) {
      if (!\is_string($proxy) || !IpMatcher::isValidRange($proxy)) {
        throw new ConfigurationException('trusted_proxies contains an invalid IP address or CIDR.');
      }
      $this->_trusted_proxies[] = $proxy;
    }

    $this->_max_auth_header_bytes = self::integer($options, 'max_auth_header_bytes', 4096, 512, 65536);
    $this->_max_body_bytes = self::integer($options, 'max_body_bytes', 10485760, 0, 1073741824);
    $this->_max_request_target_bytes = self::integer($options, 'max_request_target_bytes', 8192, 1, 8192);
    $this->_rate_window_seconds = self::integer($options, 'rate_window_seconds', 3600, 1, 86400);
    $this->_max_rate_limit = self::integer($options, 'max_rate_limit', 1000000, 1, 100000000);
    $this->_log_retention_days = self::integer($options, 'log_retention_days', 30, 1, 3650);
    $this->_secret_overlap_seconds = self::integer($options, 'secret_overlap_seconds', 300, 0, 86400);
  }

  public static function fromEnvironment():self {
    return new self([
      'default_ttl' => self::env('AUTH_DEFAULT_TTL', 30),
      'max_ttl' => self::env('AUTH_MAX_TTL', 300),
      'clock_skew_tolerance' => self::env('AUTH_CLOCK_SKEW_TOLERANCE', 30),
      'enforce_https' => self::env('AUTH_ENFORCE_HTTPS', true),
      'dev_mode' => self::env('AUTH_DEV_MODE', false),
      'allow_insecure_development' => self::env('AUTH_ALLOW_INSECURE_DEVELOPMENT', false),
      'log_requests' => self::env('AUTH_LOG_REQUESTS', true),
      'trusted_proxies' => self::jsonListEnv('AUTH_TRUSTED_PROXIES', []),
      'max_auth_header_bytes' => self::env('AUTH_MAX_AUTH_HEADER_BYTES', 4096),
      'max_body_bytes' => self::env('AUTH_MAX_BODY_BYTES', 10485760),
      'max_request_target_bytes' => self::env('AUTH_MAX_REQUEST_TARGET_BYTES', 8192),
      'rate_window_seconds' => self::env('AUTH_RATE_WINDOW_SECONDS', 3600),
      'max_rate_limit' => self::env('AUTH_MAX_RATE_LIMIT', 1000000),
      'log_retention_days' => self::env('AUTH_LOG_RETENTION_DAYS', 30),
      'secret_overlap_seconds' => self::env('AUTH_SECRET_OVERLAP_SECONDS', 300),
    ]);
  }

  public function getDefaultTtl():int { return $this->_default_ttl; }
  public function getMaxTtl():int { return $this->_max_ttl; }
  public function getMinNonceLength():int { return self::PROTOCOL_NONCE_LENGTH; }
  public function getClockSkewTolerance():int { return $this->_clock_skew_tolerance; }
  public function shouldEnforceHttps():bool { return $this->_enforce_https; }
  public function isDevMode():bool { return $this->_dev_mode; }
  public function shouldLogRequests():bool { return $this->_log_requests; }
  /** @return list<string> */
  public function getTrustedProxies():array { return $this->_trusted_proxies; }
  public function getMaxAuthHeaderBytes():int { return $this->_max_auth_header_bytes; }
  public function getMaxBodyBytes():int { return $this->_max_body_bytes; }
  public function getMaxRequestTargetBytes():int { return $this->_max_request_target_bytes; }
  public function getRateWindowSeconds():int { return $this->_rate_window_seconds; }
  public function getMaxRateLimit():int { return $this->_max_rate_limit; }
  public function getLogRetentionDays():int { return $this->_log_retention_days; }
  public function getSecretOverlapSeconds():int { return $this->_secret_overlap_seconds; }

  /** @deprecated The bypass was removed in 1.1. */
  /** @return list<never> */
  public function getAllowedIpsBypass():array { return []; }

  /** @param array<string, mixed> $overrides */
  public function with(array $overrides):self {
    return new self(\array_merge([
      'default_ttl' => $this->_default_ttl,
      'max_ttl' => $this->_max_ttl,
      'clock_skew_tolerance' => $this->_clock_skew_tolerance,
      'enforce_https' => $this->_enforce_https,
      'dev_mode' => $this->_dev_mode,
      'allow_insecure_development' => $this->_dev_mode || !$this->_enforce_https,
      'log_requests' => $this->_log_requests,
      'trusted_proxies' => $this->_trusted_proxies,
      'max_auth_header_bytes' => $this->_max_auth_header_bytes,
      'max_body_bytes' => $this->_max_body_bytes,
      'max_request_target_bytes' => $this->_max_request_target_bytes,
      'rate_window_seconds' => $this->_rate_window_seconds,
      'max_rate_limit' => $this->_max_rate_limit,
      'log_retention_days' => $this->_log_retention_days,
      'secret_overlap_seconds' => $this->_secret_overlap_seconds,
    ], $overrides));
  }

  /** @param array<string, mixed> $options */
  private static function integer(array $options, string $key, int $default, int $min, int $max):int {
    $value = $options[$key] ?? $default;
    if (\is_string($value) && \preg_match('/\A(?:0|[1-9][0-9]*)\z/D', $value)) {
      $value = (int) $value;
    }
    if (!\is_int($value) || $value < $min || $value > $max) {
      throw new ConfigurationException("{$key} must be an integer from {$min} through {$max}.");
    }
    return $value;
  }

  /** @param array<string, mixed> $options */
  private static function boolean(array $options, string $key, bool $default):bool {
    $value = $options[$key] ?? $default;
    if (\is_bool($value)) {
      return $value;
    }
    if (\is_int($value) && ($value === 0 || $value === 1)) {
      return (bool) $value;
    }
    if (\is_string($value)) {
      $parsed = \filter_var($value, \FILTER_VALIDATE_BOOLEAN, \FILTER_NULL_ON_FAILURE);
      if ($parsed !== null) {
        return $parsed;
      }
    }
    throw new ConfigurationException("{$key} must be a boolean.");
  }

  private static function env(string $key, mixed $default):mixed {
    $value = \defined($key) ? \constant($key) : \getenv($key);
    return $value === false ? $default : $value;
  }

  /**
   * @param list<string> $default
   * @return list<string>
   */
  private static function jsonListEnv(string $key, array $default):array {
    $value = self::env($key, null);
    if ($value === null || $value === '') {
      return $default;
    }
    if (!\is_string($value)) {
      throw new ConfigurationException("{$key} must contain a JSON list.");
    }
    try {
      $decoded = \json_decode($value, true, 32, \JSON_THROW_ON_ERROR);
    } catch (\JsonException) {
      throw new ConfigurationException("{$key} must contain valid JSON.");
    }
    if (!\is_array($decoded) || !\array_is_list($decoded)) {
      throw new ConfigurationException("{$key} must contain a JSON list.");
    }
    $result = [];
    foreach ($decoded as $item) {
      if (!\is_string($item)) {
        throw new ConfigurationException("{$key} must contain only strings.");
      }
      $result[] = $item;
    }
    return $result;
  }
}
