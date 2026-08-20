<?php

declare(strict_types=1);

namespace TimeFrontiers\Auth\Tests\Support;

use TimeFrontiers\SQLDatabase;

final class ScriptedSqlDatabase extends SQLDatabase {

  /** @var list<array{string, list<mixed>}> */
  public array $queries = [];
  public mixed $executeResult = true;
  /** @var array<string, mixed>|false */
  public array|false $oneResult = false;
  /** @var list<array<string, mixed>>|false */
  public array|false $allResult = [];
  public int $affected = 1;
  public int|string $insert = 1;
  public int|string|null $errorCode = null;
  public ?string $sqlState = null;
  public ?\Throwable $fetchOneException = null;

  public function __construct() {}

  /** @param list<mixed> $params */
  public function execute(string $sql, array $params = []):mixed {
    $this->queries[] = [$sql, $params];
    return $this->executeResult;
  }

  /** @param list<mixed> $params @return array<string, mixed>|false */
  public function fetchOne(string $sql, array $params = []):array|false {
    $this->queries[] = [$sql, $params];
    if ($this->fetchOneException !== null) {
      throw $this->fetchOneException;
    }
    return $this->oneResult;
  }

  /** @param list<mixed> $params @return list<array<string, mixed>>|false */
  public function fetchAll(string $sql, array $params = []):array|false {
    $this->queries[] = [$sql, $params];
    return $this->allResult;
  }

  public function affectedRows():int { return $this->affected; }
  public function insertId():int|string { return $this->insert; }
  public function lastErrorCode():int|string|null { return $this->errorCode; }
  public function lastSqlState():?string { return $this->sqlState; }

  public function transaction(callable $callback):mixed { return $callback($this); }
}
