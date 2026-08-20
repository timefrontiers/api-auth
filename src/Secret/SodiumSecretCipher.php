<?php

declare(strict_types=1);

namespace TimeFrontiers\Auth\Secret;

/** Authenticated encryption using an application-managed secretbox keyring. */
final class SodiumSecretCipher implements SecretCipherInterface {

  /** @var array<string, string> */
  private array $_keyring;

  /** @param array<string, string> $keyring Raw 32-byte keys indexed by operational key ID. */
  public function __construct(private readonly string $_active_key_id, #[\SensitiveParameter] array $keyring) {
    if (!isset($keyring[$_active_key_id])) {
      throw new \InvalidArgumentException('The active encryption key is missing from the keyring.');
    }
    foreach ($keyring as $id => $key) {
      if (!\preg_match('/\A[A-Za-z0-9._-]{1,64}\z/D', $id) || \strlen($key) !== \SODIUM_CRYPTO_SECRETBOX_KEYBYTES) {
        throw new \InvalidArgumentException('The secret encryption keyring is invalid.');
      }
    }
    $this->_keyring = $keyring;
  }

  public function encrypt(#[\SensitiveParameter] string $plaintext):EncryptedSecret {
    if ($plaintext === '') {
      throw new \InvalidArgumentException('An empty API secret cannot be encrypted.');
    }
    $nonce = \random_bytes(\SODIUM_CRYPTO_SECRETBOX_NONCEBYTES);
    $ciphertext = \sodium_crypto_secretbox($plaintext, $nonce, $this->_keyring[$this->_active_key_id]);
    return new EncryptedSecret(
      $this->_active_key_id,
      \sodium_bin2base64($ciphertext, \SODIUM_BASE64_VARIANT_URLSAFE_NO_PADDING),
      \sodium_bin2base64($nonce, \SODIUM_BASE64_VARIANT_URLSAFE_NO_PADDING)
    );
  }

  public function decrypt(string $key_id, #[\SensitiveParameter] string $ciphertext, #[\SensitiveParameter] string $nonce):string {
    $key = $this->_keyring[$key_id] ?? null;
    if ($key === null) {
      throw new \RuntimeException('API secret cannot be resolved.');
    }
    try {
      $cipher_bytes = \sodium_base642bin($ciphertext, \SODIUM_BASE64_VARIANT_URLSAFE_NO_PADDING);
      $nonce_bytes = \sodium_base642bin($nonce, \SODIUM_BASE64_VARIANT_URLSAFE_NO_PADDING);
    } catch (\SodiumException) {
      throw new \RuntimeException('API secret cannot be resolved.');
    }
    if (\strlen($nonce_bytes) !== \SODIUM_CRYPTO_SECRETBOX_NONCEBYTES) {
      throw new \RuntimeException('API secret cannot be resolved.');
    }
    $plaintext = \sodium_crypto_secretbox_open($cipher_bytes, $nonce_bytes, $key);
    if (!\is_string($plaintext) || $plaintext === '') {
      throw new \RuntimeException('API secret cannot be resolved.');
    }
    return $plaintext;
  }

  /** @return array<string, string> */
  public function __debugInfo():array {
    return [
      'active_key_id' => $this->_active_key_id,
      'keyring' => '[REDACTED]',
    ];
  }

  /** @return array<never, never> */
  public function __serialize():array {
    throw new \LogicException('Secret ciphers cannot be serialized.');
  }
}
