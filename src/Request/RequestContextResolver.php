<?php

declare(strict_types=1);

namespace TimeFrontiers\Auth\Request;

use TimeFrontiers\Auth\Config;
use TimeFrontiers\Auth\Exception\InvalidRequestException;

final class RequestContextResolver implements RequestContextResolverInterface {

  private TrustedProxyResolver $_proxy;

  public function __construct(private readonly Config $_config) {
    $this->_proxy = new TrustedProxyResolver($this->_config->getTrustedProxies());
  }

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
  ):RequestContext {
    $server ??= $_SERVER;
    $headers ??= self::headersFromServer($server);
    $method ??= \is_string($server['REQUEST_METHOD'] ?? null) ? $server['REQUEST_METHOD'] : 'GET';
    $request_target ??= \is_string($server['REQUEST_URI'] ?? null) ? $server['REQUEST_URI'] : '/';
    if ($body === null) {
      $content_length = $server['CONTENT_LENGTH'] ?? null;
      if (\is_string($content_length) && \ctype_digit($content_length) && (int) $content_length > $this->_config->getMaxBodyBytes()) {
        throw new InvalidRequestException('Request body is too large.');
      }
      $read = \file_get_contents('php://input');
      $body = \is_string($read) ? $read : '';
    }

    if (\strlen($body) > $this->_config->getMaxBodyBytes()) {
      throw new InvalidRequestException('Request body is too large.');
    }

    $remote = \is_string($server['REMOTE_ADDR'] ?? null)
      && \filter_var($server['REMOTE_ADDR'], \FILTER_VALIDATE_IP) !== false
      ? $server['REMOTE_ADDR']
      : null;

    return new RequestContext(
      $headers,
      $body,
      $method,
      $request_target,
      $this->_proxy->resolveScheme($server),
      $remote,
      $this->_proxy->resolveClientIp($server),
      self::header($headers, 'user-agent')
    );
  }

  /**
   * @param array<string, mixed> $server
   * @return array<string, mixed>
   */
  private static function headersFromServer(array $server):array {
    $headers = [];
    foreach ($server as $key => $value) {
      if (!\is_string($key)) {
        continue;
      }
      if (\str_starts_with($key, 'HTTP_')) {
        $headers[\str_replace('_', '-', \substr($key, 5))] = $value;
      } elseif ($key === 'CONTENT_TYPE' || $key === 'CONTENT_LENGTH') {
        $headers[\str_replace('_', '-', $key)] = $value;
      }
    }
    return $headers;
  }

  /** @param array<string, mixed> $headers */
  private static function header(array $headers, string $wanted):?string {
    foreach ($headers as $name => $value) {
      if (\is_string($name) && \strtolower($name) === $wanted && \is_string($value)) {
        return $value;
      }
    }
    return null;
  }
}
