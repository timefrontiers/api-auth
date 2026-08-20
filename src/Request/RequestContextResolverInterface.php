<?php

declare(strict_types=1);

namespace TimeFrontiers\Auth\Request;

interface RequestContextResolverInterface {

  /**
   * @param array<string, mixed>|null $headers
   * @param array<string, mixed>|null $server
   */
  public function resolve(
    #[\SensitiveParameter] ?array $headers = null,
    #[\SensitiveParameter] ?string $body = null,
    ?string $method = null,
    #[\SensitiveParameter] ?string $request_target = null,
    ?array $server = null
  ):RequestContext;
}
