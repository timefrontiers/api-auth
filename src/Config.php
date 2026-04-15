<?php

declare(strict_types=1);

namespace TimeFrontiers\Auth;

/**
 * Immutable configuration container for the authentication system.
 */
final class Config {

  private int $_default_ttl;
  private int $_max_ttl;
  private int $_min_nonce_length;
  private int $_clock_skew_tolerance;
  private bool $_enforce_https;
  private bool $_dev_mode;
  private bool $_log_requests;
  private array $_allowed_ips_bypass;

  public function __construct(array $options = []) {
    $this->_default_ttl = (int) ($options['default_ttl'] ?? 30);
    $this->_max_ttl = (int) ($options['max_ttl'] ?? 300);
    $this->_min_nonce_length = (int) ($options['min_nonce_length'] ?? 16);
    $this->_clock_skew_tolerance = (int) ($options['clock_skew_tolerance'] ?? 30);
    $this->_enforce_https = (bool) ($options['enforce_https'] ?? true);
    $this->_dev_mode = (bool) ($options['dev_mode'] ?? false);
    $this->_log_requests = (bool) ($options['log_requests'] ?? true);
    $this->_allowed_ips_bypass = (array) ($options['allowed_ips_bypass'] ?? []);
  }

  /**
   * Create from environment variables or constants.
   */
  public static function fromEnvironment():self {
    return new self([
      'default_ttl' => self::_env('AUTH_DEFAULT_TTL', 30),
      'max_ttl' => self::_env('AUTH_MAX_TTL', 300),
      'min_nonce_length' => self::_env('AUTH_MIN_NONCE_LENGTH', 16),
      'clock_skew_tolerance' => self::_env('AUTH_CLOCK_SKEW_TOLERANCE', 30),
      'enforce_https' => self::_env('AUTH_ENFORCE_HTTPS', true),
      'dev_mode' => self::_env('AUTH_DEV_MODE', false),
      'log_requests' => self::_env('AUTH_LOG_REQUESTS', true),
    ]);
  }

  private static function _env(string $key, mixed $default):mixed {
    // Check for defined constant first
    if (\defined($key)) {
      return \constant($key);
    }

    // Then check environment variable
    $value = \getenv($key);
    if ($value === false) {
      return $default;
    }

    // Cast boolean strings
    if ($value === 'true' || $value === '1') return true;
    if ($value === 'false' || $value === '0') return false;

    return $value;
  }

  public function getDefaultTtl():int {
    return $this->_default_ttl;
  }

  public function getMaxTtl():int {
    return $this->_max_ttl;
  }

  public function getMinNonceLength():int {
    return $this->_min_nonce_length;
  }

  public function getClockSkewTolerance():int {
    return $this->_clock_skew_tolerance;
  }

  public function shouldEnforceHttps():bool {
    return $this->_enforce_https && !$this->_dev_mode;
  }

  public function isDevMode():bool {
    return $this->_dev_mode;
  }

  public function shouldLogRequests():bool {
    return $this->_log_requests;
  }

  public function getAllowedIpsBypass():array {
    return $this->_allowed_ips_bypass;
  }

  /**
   * Create a new config with overridden values.
   */
  public function with(array $overrides):self {
    return new self(\array_merge([
      'default_ttl' => $this->_default_ttl,
      'max_ttl' => $this->_max_ttl,
      'min_nonce_length' => $this->_min_nonce_length,
      'clock_skew_tolerance' => $this->_clock_skew_tolerance,
      'enforce_https' => $this->_enforce_https,
      'dev_mode' => $this->_dev_mode,
      'log_requests' => $this->_log_requests,
      'allowed_ips_bypass' => $this->_allowed_ips_bypass,
    ], $overrides));
  }
}
