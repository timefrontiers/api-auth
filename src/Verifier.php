<?php

declare(strict_types=1);

namespace TimeFrontiers\Auth;

use TimeFrontiers\Auth\Client\Signer;
use TimeFrontiers\Auth\Clock\{ClockInterface, SystemClock};
use TimeFrontiers\Auth\Exception\{
  ExpiredRequestException,
  InvalidRequestException,
  InvalidSignatureException,
  MissingHeadersException
};

/** Strict server verifier for the shared API Auth Client 1.1 protocol. */
final class Verifier {

  private const REQUIRED_HEADERS = [
    'x-timestamp' => 'X-Timestamp',
    'x-nonce' => 'X-Nonce',
    'x-signature' => 'X-Signature',
  ];

  private Config $_config;
  private ClockInterface $_clock;

  public function __construct(?Config $config = null, ?ClockInterface $clock = null) {
    $this->_config = $config ?? new Config();
    $this->_clock = $clock ?? new SystemClock();
  }

  /**
   * @param array<string, mixed>|null $headers
   * @return array{credential_selector: string, legacy_app_id: ?int, public_key: ?string, timestamp: int, nonce: string, signature: string, body_hash: string}
   */
  public function extractHeaders(#[\SensitiveParameter] ?array $headers = null):array {
    $headers ??= self::headersFromGlobals();
    $normalized = [];
    $total_bytes = 0;

    foreach ($headers as $key => $value) {
      if (!\is_string($key)) {
        throw new InvalidRequestException('Header names must be strings.');
      }
      $name = \strtolower(\trim($key));
      if (!\in_array($name, [
        'x-app-id', 'x-app-selector', 'x-public-key', 'x-timestamp', 'x-nonce', 'x-body-hash', 'x-signature'
      ], true)) {
        continue;
      }
      if (\array_key_exists($name, $normalized)) {
        throw new InvalidRequestException('Duplicate authentication header.');
      }
      if (!\is_string($value) && !\is_int($value)) {
        throw new InvalidRequestException('Authentication headers must have one scalar value.');
      }
      $text = (string) $value;
      if (\str_contains($text, "\r") || \str_contains($text, "\n")) {
        throw new InvalidRequestException('Authentication header contains an invalid value.');
      }
      $total_bytes += \strlen($name) + \strlen($text);
      if ($total_bytes > $this->_config->getMaxAuthHeaderBytes()) {
        throw new InvalidRequestException('Authentication headers are too large.');
      }
      $normalized[$name] = $text;
    }

    $missing = [];
    foreach (self::REQUIRED_HEADERS as $name => $display) {
      if (!isset($normalized[$name]) || $normalized[$name] === '') {
        $missing[] = $display;
      }
    }
    if ($missing !== []) {
      throw new MissingHeadersException($missing);
    }

    $legacy_app_id = $normalized['x-app-id'] ?? null;
    $public_selector = $normalized['x-app-selector'] ?? null;
    if ($legacy_app_id === null && $public_selector === null) {
      throw new MissingHeadersException(['X-App-Selector']);
    }
    if ($legacy_app_id !== null && $public_selector !== null) {
      throw new InvalidRequestException('Exactly one application credential selector is required.');
    }
    $credential_selector = $public_selector ?? $legacy_app_id;
    if (!\is_string($credential_selector)) {
      throw new InvalidRequestException('Application credential selector is invalid.');
    }
    $timestamp = $normalized['x-timestamp'] ?? throw new MissingHeadersException(['X-Timestamp']);
    $nonce = $normalized['x-nonce'] ?? throw new MissingHeadersException(['X-Nonce']);
    $signature = $normalized['x-signature'] ?? throw new MissingHeadersException(['X-Signature']);
    $body_hash = $normalized['x-body-hash'] ?? '';
    $public_key = $normalized['x-public-key'] ?? null;

    if ($legacy_app_id !== null && (
      !\preg_match('/\A[1-9][0-9]{0,18}\z/D', $legacy_app_id)
      || (int) $legacy_app_id <= 0
      || (string) (int) $legacy_app_id !== $legacy_app_id
    )) {
      throw new InvalidRequestException('Legacy application ID must be a canonical positive decimal integer.');
    }
    if ($public_selector !== null && !\preg_match('/\A[a-z0-9][a-z0-9._-]{0,127}\z/D', $public_selector)) {
      throw new InvalidRequestException('Application credential selector is invalid.');
    }
    if (!\preg_match('/\A[1-9][0-9]{0,18}\z/D', $timestamp) || (int) $timestamp <= 0 || (string) (int) $timestamp !== $timestamp) {
      throw new InvalidRequestException('Timestamp must be a canonical positive Unix timestamp.');
    }
    if (!\preg_match('/\A[a-f0-9]{32}\z/D', $nonce)) {
      throw new InvalidRequestException('Nonce must be exactly 32 lowercase hexadecimal characters.');
    }
    if (!\preg_match('/\A[a-f0-9]{64}\z/D', $signature)) {
      throw new InvalidRequestException('Signature must be lowercase SHA-256 hexadecimal.');
    }
    if ($body_hash !== '' && !\preg_match('/\A[a-f0-9]{64}\z/D', $body_hash)) {
      throw new InvalidRequestException('Body hash must be lowercase SHA-256 hexadecimal.');
    }
    if ($public_key !== null && ($public_key === '' || \strlen($public_key) > 128 || !\preg_match('/\A[\x21-\x7E]+\z/D', $public_key))) {
      throw new InvalidRequestException('Public key selector is invalid.');
    }

    return [
      'credential_selector' => $credential_selector,
      'legacy_app_id' => $legacy_app_id === null ? null : (int) $legacy_app_id,
      'public_key' => $public_key,
      'timestamp' => (int) $timestamp,
      'nonce' => $nonce,
      'signature' => $signature,
      'body_hash' => $body_hash,
    ];
  }

  public function verifyTimestamp(int $timestamp, ?int $ttl = null):void {
    $ttl ??= $this->_config->getDefaultTtl();
    if ($ttl < 1 || $ttl > $this->_config->getMaxTtl()) {
      throw new InvalidRequestException('Application request TTL is invalid.');
    }

    $now = $this->_clock->now();
    $skew = $this->_config->getClockSkewTolerance();
    if ($timestamp > $now + $skew || $now - $timestamp > $ttl) {
      throw new ExpiredRequestException();
    }
  }

  public function validateRequestTarget(string $method, string $request_target):void {
    if (\strlen($request_target) > $this->_config->getMaxRequestTargetBytes()) {
      throw new InvalidRequestException('Request target is too large.');
    }
    try {
      Signer::normalizeMethod($method);
      Signer::validateRequestTarget($request_target);
    } catch (\InvalidArgumentException) {
      throw new InvalidRequestException('HTTP method or request target is invalid.');
    }
  }

  public function verifySignature(
    #[\SensitiveParameter] string $expected_signature,
    #[\SensitiveParameter] string $secret_key,
    string $app_id,
    string $method,
    string $path,
    int $timestamp,
    #[\SensitiveParameter] string $nonce,
    string $body_hash = ''
  ):void {
    $this->verifyAnySignature(
      $expected_signature,
      [$secret_key],
      $app_id,
      $method,
      $path,
      $timestamp,
      $nonce,
      $body_hash
    );
  }

  /** @param non-empty-list<string> $secret_keys */
  public function verifyAnySignature(
    #[\SensitiveParameter] string $expected_signature,
    #[\SensitiveParameter] array $secret_keys,
    string $app_id,
    string $method,
    string $path,
    int $timestamp,
    #[\SensitiveParameter] string $nonce,
    string $body_hash = ''
  ):void {
    $valid = false;
    foreach ($secret_keys as $secret_key) {
      try {
        $matches = Signer::verifySignature(
          $expected_signature,
          $secret_key,
          $app_id,
          $method,
          $path,
          $timestamp,
          $nonce,
          $body_hash
        );
      } catch (\InvalidArgumentException) {
        throw new InvalidRequestException('Canonical request fields are invalid.');
      }
      $valid = $matches || $valid;
    }
    if (!$valid) {
      throw new InvalidSignatureException();
    }
  }

  public function verifyBodyHash(
    #[\SensitiveParameter] string $expected_hash,
    #[\SensitiveParameter] string $body
  ):void {
    if ($body === '') {
      if ($expected_hash !== '') {
        throw new InvalidSignatureException();
      }
      return;
    }
    if ($expected_hash === '' || !\hash_equals(\hash('sha256', $body), $expected_hash)) {
      throw new InvalidSignatureException();
    }
  }

  public function verifyNonceFormat(#[\SensitiveParameter] string $nonce):void {
    if (!\preg_match('/\A[a-f0-9]{32}\z/D', $nonce)) {
      throw new InvalidRequestException('Nonce format is invalid.');
    }
  }

  /** @return array<string, mixed> */
  private static function headersFromGlobals():array {
    if (\function_exists('getallheaders')) {
      $headers = \getallheaders();
      return $headers;
    }
    $headers = [];
    foreach ($_SERVER as $key => $value) {
      if (\is_string($key) && \str_starts_with($key, 'HTTP_')) {
        $headers[\str_replace('_', '-', \substr($key, 5))] = $value;
      }
    }
    return $headers;
  }
}
