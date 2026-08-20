<?php

declare(strict_types=1);

namespace TimeFrontiers\Auth\Exception;

class MissingHeadersException extends AuthException {

  public const CODE = 'MISSING_HEADERS';

  /** @var list<string> */
  private array $_missing_headers;

  /**
   * @param list<string> $missing_headers
   * @param array<string, mixed> $context
   */
  public function __construct(array $missing_headers, array $context = []) {
    $this->_missing_headers = $missing_headers;
    $message = 'Missing required headers: ' . \implode(', ', $missing_headers);
    parent::__construct($message, self::CODE, $context);
  }

  /** @return list<string> */
  public function getMissingHeaders():array {
    return $this->_missing_headers;
  }

  public function getClientMessage():string {
    return 'Missing required authentication headers: ' . \implode(', ', $this->_missing_headers);
  }
}
