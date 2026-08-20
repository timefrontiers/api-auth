<?php

declare(strict_types=1);

namespace TimeFrontiers\Auth\Secret;

final readonly class EncryptedSecret {

  public function __construct(
    public string $keyId,
    #[\SensitiveParameter] public string $ciphertext,
    #[\SensitiveParameter] public string $nonce
  ) {}

  /** @return array<string, string> */
  public function __debugInfo():array {
    return [
      'keyId' => $this->keyId,
      'ciphertext' => '[REDACTED]',
      'nonce' => '[REDACTED]',
    ];
  }

  /** @return array<never, never> */
  public function __serialize():array {
    throw new \LogicException('Encrypted secrets cannot be serialized.');
  }
}
