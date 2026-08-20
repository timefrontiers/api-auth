<?php

declare(strict_types=1);

namespace TimeFrontiers\Auth\Infrastructure;

use TimeFrontiers\SQLDatabase;
use TimeFrontiers\Auth\Exception\RepositoryException;

final class DatabaseGuard {

  public static function failed(SQLDatabase $database):bool {
    return $database->lastErrorCode() !== null || $database->lastSqlState() !== null;
  }

  public static function requireResult(mixed $result, string $operation):mixed {
    if ($result === false) {
      throw new RepositoryException($operation);
    }

    return $result;
  }

  /**
   * @param array<string, mixed>|false $row
   * @return array<string, mixed>|null
   */
  public static function requireRowOrNull(
    SQLDatabase $database,
    array|false $row,
    string $operation
  ):?array {
    if ($row !== false) {
      return $row;
    }

    if (self::failed($database)) {
      throw new RepositoryException($operation);
    }

    return null;
  }

  public static function positiveInsertId(int|string $id, string $operation):int {
    $value = \filter_var($id, \FILTER_VALIDATE_INT, ['options' => ['min_range' => 1]]);
    if (!\is_int($value)) {
      throw new RepositoryException($operation);
    }

    return $value;
  }
}
