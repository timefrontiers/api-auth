<?php

declare(strict_types=1);

namespace TimeFrontiers\Auth\Secret;

use TimeFrontiers\Auth\Clock\{ClockInterface, SystemClock};
use TimeFrontiers\Auth\Entity\AuthenticationRecord;

/** Resolves encrypted 1.1 secrets and bounded legacy/rotation overlap material. */
final class DatabaseSecretResolver implements SecretResolverInterface {

  public function __construct(
    private readonly ?SecretCipherInterface $_cipher = null,
    ?ClockInterface $clock = null
  ) {
    $this->_clock = $clock ?? new SystemClock();
  }

  private ClockInterface $_clock;

  public function resolve(AuthenticationRecord $record):array {
    $data = $record->getSecretData();
    $secrets = [];
    $current = $this->resolveSlot($data, 'current');
    if ($current === null && \is_string($data['legacy_secret_key'] ?? null) && $data['legacy_secret_key'] !== '') {
      $current = $data['legacy_secret_key'];
    }
    if ($current === null) {
      throw new \RuntimeException('API secret cannot be resolved.');
    }
    $secrets[] = $current;

    $valid_until = isset($data['previous_valid_until']) && \is_string($data['previous_valid_until'])
      ? \strtotime($data['previous_valid_until'] . ' UTC')
      : false;
    if ($valid_until !== false && $valid_until > $this->_clock->now()) {
      $previous = $this->resolveSlot($data, 'previous');
      if ($previous === null && \is_string($data['previous_legacy_secret'] ?? null) && $data['previous_legacy_secret'] !== '') {
        $previous = $data['previous_legacy_secret'];
      }
      if ($previous !== null) {
        $secrets[] = $previous;
      }
    }
    return $secrets;
  }

  /** @param array<string, mixed> $data */
  private function resolveSlot(array $data, string $slot):?string {
    $key_id = $data["{$slot}_key_id"] ?? null;
    $ciphertext = $data["{$slot}_secret_ciphertext"] ?? null;
    $nonce = $data["{$slot}_secret_nonce"] ?? null;
    if ($key_id === null && $ciphertext === null && $nonce === null) {
      return null;
    }
    if (!\is_string($key_id) || !\is_string($ciphertext) || !\is_string($nonce) || $this->_cipher === null) {
      throw new \RuntimeException('API secret cannot be resolved.');
    }
    return $this->_cipher->decrypt($key_id, $ciphertext, $nonce);
  }

  /** @return array<string, string> */
  public function __debugInfo():array {
    return ['secret_dependencies' => '[REDACTED]'];
  }

  /** @return array<never, never> */
  public function __serialize():array {
    throw new \LogicException('Secret resolvers cannot be serialized.');
  }
}
