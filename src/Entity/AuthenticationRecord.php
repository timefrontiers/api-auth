<?php

declare(strict_types=1);

namespace TimeFrontiers\Auth\Entity;

/** Internal secret-bearing projection; never serialize or log this record. */
final class AuthenticationRecord {

  /**
   * @param array<string, mixed> $secret_data
   */
  public function __construct(
    private readonly App $_app,
    #[\SensitiveParameter] array $secret_data
  ) {
    $this->_secret_data = $secret_data;
  }

  /** @var array<string, mixed> */
  private readonly array $_secret_data;

  public function getApp():App { return $this->_app; }

  /** @return array<string, mixed> */
  public function getSecretData():array { return $this->_secret_data; }

  public function __serialize():array {
    throw new \LogicException('Authentication records cannot be serialized.');
  }

  public function __debugInfo():array {
    return ['app_id' => $this->_app->getId(), 'secrets' => '[REDACTED]'];
  }
}
