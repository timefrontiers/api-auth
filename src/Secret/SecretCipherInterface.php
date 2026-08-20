<?php

declare(strict_types=1);

namespace TimeFrontiers\Auth\Secret;

interface SecretCipherInterface {

  public function encrypt(#[\SensitiveParameter] string $plaintext):EncryptedSecret;

  public function decrypt(
    string $key_id,
    #[\SensitiveParameter] string $ciphertext,
    #[\SensitiveParameter] string $nonce
  ):string;
}
