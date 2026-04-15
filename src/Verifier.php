<?php

declare(strict_types=1);

namespace TimeFrontiers\Auth;

use TimeFrontiers\Auth\Client\Signer;
use TimeFrontiers\Auth\Exception\{
  ExpiredRequestException,
  InvalidSignatureException,
  MissingHeadersException
};

/**
 * Server-side request signature verifier.
 *
 * Validates incoming requests by:
 * 1. Checking all required headers are present
 * 2. Verifying the timestamp is within acceptable bounds
 * 3. Recomputing the signature and comparing (constant-time)
 * 4. Validating the body hash if present
 */
final class Verifier {

  private const REQUIRED_HEADERS = [
    'X-App-Id',
    'X-Timestamp',
    'X-Nonce',
    'X-Signature',
  ];

  private Config $_config;

  public function __construct(?Config $config = null) {
    $this->_config = $config ?? new Config();
  }

  /**
   * Extract and validate authentication headers from the request.
   *
   * @param array|null $headers Headers array, or null to read from request
   * @return array Validated header values
   * @throws MissingHeadersException
   */
  public function extractHeaders(?array $headers = null):array {
    $headers = $headers ?? $this->_getRequestHeaders();

    // Normalize header keys (case-insensitive)
    $normalized = [];
    foreach ($headers as $key => $value) {
      $normalized[$this->_normalizeHeaderKey($key)] = $value;
    }

    // Check for missing required headers
    $missing = [];
    foreach (self::REQUIRED_HEADERS as $required) {
      $key = $this->_normalizeHeaderKey($required);
      if (!isset($normalized[$key]) || $normalized[$key] === '') {
        $missing[] = $required;
      }
    }

    if (!empty($missing)) {
      throw new MissingHeadersException($missing);
    }

    return [
      'app_id' => $normalized['x-app-id'],
      'timestamp' => (int) $normalized['x-timestamp'],
      'nonce' => $normalized['x-nonce'],
      'signature' => $normalized['x-signature'],
      'body_hash' => $normalized['x-body-hash'] ?? '',
    ];
  }

  /**
   * Verify the request timestamp is within acceptable bounds.
   *
   * @param int $timestamp Request timestamp
   * @param int|null $ttl Time-to-live in seconds (null = use config default)
   * @throws ExpiredRequestException
   */
  public function verifyTimestamp(int $timestamp, ?int $ttl = null):void {
    $ttl = $ttl ?? $this->_config->getDefaultTtl();
    $ttl = \min($ttl, $this->_config->getMaxTtl());

    $now = \time();
    $age = $now - $timestamp;
    $skew = $this->_config->getClockSkewTolerance();

    // Request from the future (beyond clock skew tolerance)
    if ($timestamp > $now + $skew) {
      throw new ExpiredRequestException(
        'Request timestamp is in the future',
        ['timestamp' => $timestamp, 'server_time' => $now]
      );
    }

    // Request too old
    if ($age > $ttl) {
      throw new ExpiredRequestException(
        "Request expired ({$age}s old, max {$ttl}s)",
        ['timestamp' => $timestamp, 'age' => $age, 'ttl' => $ttl]
      );
    }
  }

  /**
   * Verify the request signature.
   *
   * @throws InvalidSignatureException
   */
  public function verifySignature(
    string $expected_signature,
    string $secret_key,
    string $app_id,
    string $method,
    string $path,
    int $timestamp,
    string $nonce,
    string $body_hash = ''
  ):void {
    $canonical = Signer::buildCanonicalString(
      $app_id,
      $method,
      $path,
      $timestamp,
      $nonce,
      $body_hash
    );

    $computed = \hash_hmac('sha256', $canonical, $secret_key);

    // Constant-time comparison to prevent timing attacks
    if (!\hash_equals($computed, $expected_signature)) {
      throw new InvalidSignatureException(
        'Signature mismatch',
        ['app_id' => $app_id, 'method' => $method, 'path' => $path]
      );
    }
  }

  /**
   * Verify the body hash matches the actual body.
   *
   * @throws InvalidSignatureException
   */
  public function verifyBodyHash(string $expected_hash, string $body):void {
    if (empty($expected_hash) && empty($body)) {
      return; // Both empty is valid
    }

    if (empty($expected_hash) && !empty($body)) {
      throw new InvalidSignatureException(
        'Body hash required for non-empty body',
        ['body_length' => \strlen($body)]
      );
    }

    $computed = \hash('sha256', $body);

    if (!\hash_equals($computed, $expected_hash)) {
      throw new InvalidSignatureException(
        'Body hash mismatch - body may have been tampered with',
        ['expected_prefix' => \substr($expected_hash, 0, 8) . '...']
      );
    }
  }

  /**
   * Verify nonce meets minimum length requirement.
   *
   * @throws InvalidSignatureException
   */
  public function verifyNonceFormat(string $nonce):void {
    $min_length = $this->_config->getMinNonceLength();

    if (\strlen($nonce) < $min_length) {
      throw new InvalidSignatureException(
        "Nonce too short (min {$min_length} characters)",
        ['nonce_length' => \strlen($nonce)]
      );
    }

    // Nonce should be alphanumeric
    if (!\ctype_alnum($nonce)) {
      throw new InvalidSignatureException(
        'Nonce must be alphanumeric',
        []
      );
    }
  }

  /**
   * Get request headers from the current request.
   */
  private function _getRequestHeaders():array {
    if (\function_exists('getallheaders')) {
      return \getallheaders() ?: [];
    }

    // Fallback for environments without getallheaders
    $headers = [];
    foreach ($_SERVER as $key => $value) {
      if (\str_starts_with($key, 'HTTP_')) {
        $header = \str_replace('_', '-', \substr($key, 5));
        $headers[$header] = $value;
      }
    }
    return $headers;
  }

  /**
   * Normalize header key for case-insensitive comparison.
   */
  private function _normalizeHeaderKey(string $key):string {
    return \strtolower(\trim($key));
  }
}
