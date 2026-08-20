<?php

declare(strict_types=1);

namespace TimeFrontiers\Auth\Nonce;

/**
 * Interface for nonce storage backends.
 *
 * Implementations must ensure atomicity of the store operation
 * to prevent race conditions in replay attack detection.
 */
interface NonceStoreInterface {

  public function consume(string $nonce, int $app_id, int $ttl):NonceStoreResult;

  /**
   * Check if a nonce has been used and mark it as used atomically.
   *
   * This MUST be an atomic operation. If the nonce doesn't exist,
   * it should be stored and return true. If it already exists,
   * return false without modifying anything.
   *
   * @param string $nonce The nonce value
   * @param int $app_id The app ID (for namespacing)
   * @param int $ttl Seconds until the nonce expires
   * @return bool True if nonce was stored (first use), false if already used
   */
  public function storeIfNotExists(string $nonce, int $app_id, int $ttl):bool;

  /**
   * Check if a nonce has been used (without marking it).
   *
   * @param string $nonce The nonce value
   * @param int $app_id The app ID
   * @return bool True if nonce exists (has been used)
   */
  public function exists(string $nonce, int $app_id):bool;

  /**
   * Remove expired nonces.
   *
   * This is typically called by a scheduled job, not during request handling.
   *
   * @return int Number of nonces removed
   */
  public function cleanup():int;
}
