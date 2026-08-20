<?php

declare(strict_types=1);

namespace TimeFrontiers\Auth\Request;

final readonly class RequestContext {

  /** @param array<string, mixed> $headers */
  public function __construct(
    #[\SensitiveParameter] public array $headers,
    #[\SensitiveParameter] public string $body,
    public string $method,
    #[\SensitiveParameter] public string $requestTarget,
    public string $scheme,
    public ?string $remoteIp,
    public ?string $clientIp,
    public ?string $userAgent
  ) {}

  public function isSecure():bool {
    return $this->scheme === 'https';
  }

  /** @return array<string, string> */
  public function __debugInfo():array {
    return [
      'headers' => '[REDACTED]',
      'body' => '[REDACTED]',
      'method' => $this->method,
      'requestTarget' => '[REDACTED]',
      'scheme' => $this->scheme,
      'network' => '[REDACTED]',
      'userAgent' => '[REDACTED]',
    ];
  }

  /** @return array<never, never> */
  public function __serialize():array {
    throw new \LogicException('Request contexts cannot be serialized.');
  }
}
