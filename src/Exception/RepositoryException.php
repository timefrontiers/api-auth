<?php

declare(strict_types=1);

namespace TimeFrontiers\Auth\Exception;

final class RepositoryException extends \RuntimeException {

  public function __construct(private readonly string $_operation) {
    parent::__construct('The requested persistence operation failed.');
  }

  public function getOperation():string {
    return $this->_operation;
  }
}
