<?php

declare(strict_types=1);

namespace TimeFrontiers\Auth\Exception;

/**
 * Base exception for all authentication errors.
 *
 * Each exception carries an error code that can be safely exposed to clients.
 * Internal details are kept in the message for logging but should not be
 * returned in API responses.
 */
class AuthException extends \Exception {

  public const CODE_UNKNOWN = 'AUTH_ERROR';

  protected string $_error_code;
  /** @var array<string, mixed> */
  protected array $_context = [];

  /** @param array<string, mixed> $context */
  public function __construct(
    string $message = '',
    string $error_code = self::CODE_UNKNOWN,
    array $context = [],
    ?\Throwable $previous = null
  ) {
    $this->_error_code = $error_code;
    $this->_context = $context;
    parent::__construct($message, 0, $previous);
  }

  /**
   * Safe error code to return to clients.
   */
  public function getErrorCode():string {
    return $this->_error_code;
  }

  /**
   * Additional context for logging (never expose to clients).
   */
  /** @return array<string, mixed> */
  public function getContext():array {
    return $this->_context;
  }

  /**
   * Returns a client-safe error array.
   */
  /** @return array{error: true, code: string, message: string} */
  public function toClientArray():array {
    return [
      'error' => true,
      'code' => $this->_error_code,
      'message' => $this->getClientMessage(),
    ];
  }

  /**
   * Override in subclasses for specific client messages.
   */
  public function getClientMessage():string {
    return 'Authentication failed';
  }
}
