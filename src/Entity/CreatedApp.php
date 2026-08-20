<?php

declare(strict_types=1);

namespace TimeFrontiers\Auth\Entity;

/** One-time provisioning result. The secret is never serialized or debugged. */
final class CreatedApp {

  private ?string $_secret;

  public function __construct(private readonly App $_app, #[\SensitiveParameter] string $secret) {
    $this->_secret = $secret;
  }

  public function getApp():App { return $this->_app; }

  public function revealSecret():string {
    if ($this->_secret === null) {
      throw new \LogicException('The new API secret has already been revealed.');
    }
    $secret = $this->_secret;
    $this->_secret = null;
    return $secret;
  }

  /** @return array<never, never> */
  public function __serialize():array {
    throw new \LogicException('Created application credentials cannot be serialized.');
  }
  public function __debugInfo():array { return ['app' => $this->_app, 'secret' => '[REDACTED]']; }
}
