<?php

declare(strict_types=1);

namespace TimeFrontiers\Auth\Repository;

use TimeFrontiers\SQLDatabase;
use TimeFrontiers\Auth\Entity\Developer;
use TimeFrontiers\Auth\Exception\RepositoryException;
use TimeFrontiers\Auth\Infrastructure\{DatabaseGuard, SqlIdentifier};

class DeveloperRepository {

  private string $_table;

  public function __construct(private readonly SQLDatabase $_db, string $table = 'developers') {
    $this->_table = SqlIdentifier::quote($table);
  }

  public function findById(int $id):?Developer {
    self::positiveId($id);
    return $this->findOne('id = ?', [$id], 'developer_find_by_id');
  }

  public function findByCode(string $code):?Developer {
    self::readableCode($code);
    return $this->findOne('code = ?', [$code], 'developer_find_by_code');
  }

  public function findByEmail(string $email):?Developer {
    $email = self::email($email);
    return $this->findOne('email = ?', [$email], 'developer_find_by_email');
  }

  /** @param array<string, mixed> $data */
  public function create(array $data):Developer {
    $code = isset($data['code']) && \is_string($data['code']) ? self::currentCode($data['code']) : $this->generateUniqueCode();
    $email = self::email($data['email'] ?? null);
    $name = self::namePart($data['name'] ?? null);
    $surname = self::namePart($data['surname'] ?? null);
    $status = (string) ($data['status'] ?? Developer::STATUS_PENDING);
    self::status($status);
    $system = $data['_is_system'] ?? false;
    if (!\is_bool($system)) {
      throw new \InvalidArgumentException('_is_system must be a boolean.');
    }

    $result = $this->_db->execute(
      "INSERT INTO {$this->_table} (code, status, email, name, surname, _is_system) VALUES (?, ?, ?, ?, ?, ?)",
      [$code, $status, $email, $name, $surname, (int) $system]
    );
    if ($result === false || $this->_db->affectedRows() !== 1) {
      throw new RepositoryException('developer_create');
    }
    $id = DatabaseGuard::positiveInsertId($this->_db->insertId(), 'developer_create');
    return $this->findById($id) ?? throw new RepositoryException('developer_create_readback');
  }

  public function updateStatus(int $id, string $status):bool {
    self::positiveId($id);
    self::status($status);
    $result = $this->_db->execute(
      "UPDATE {$this->_table} SET status = ? WHERE id = ? AND status <> ? AND status <> ?",
      [$status, $id, $status, Developer::STATUS_BANNED]
    );
    if ($result === false) {
      throw new RepositoryException('developer_update_status');
    }
    return $this->_db->affectedRows() === 1;
  }

  public function emailExists(string $email):bool {
    return $this->exists('email', self::email($email), 'developer_email_exists');
  }

  public function codeExists(string $code):bool {
    self::readableCode($code);
    return $this->exists('code', $code, 'developer_code_exists');
  }

  public function generateUniqueCode():string {
    for ($attempt = 0; $attempt < 32; $attempt++) {
      $code = Developer::generateCode();
      if (!$this->codeExists($code)) {
        return $code;
      }
    }
    throw new RepositoryException('developer_code_generation');
  }

  /** @return list<Developer> */
  public function findByStatus(string $status, int $limit = 100, int $offset = 0):array {
    self::status($status);
    if ($limit < 1 || $limit > 1000 || $offset < 0) {
      throw new \InvalidArgumentException('Developer pagination is invalid.');
    }
    $rows = $this->_db->fetchAll(
      "SELECT {$this->projection()} FROM {$this->_table}
       WHERE status = ? ORDER BY _created DESC LIMIT ? OFFSET ?",
      [$status, $limit, $offset]
    );
    if ($rows === false) {
      throw new RepositoryException('developers_find_by_status');
    }
    return \array_values(\array_map(static fn(array $row):Developer => new Developer($row), $rows));
  }

  /** @param list<mixed> $params */
  private function findOne(string $predicate, array $params, string $operation):?Developer {
    $row = $this->_db->fetchOne(
      "SELECT {$this->projection()} FROM {$this->_table} WHERE {$predicate} LIMIT 1",
      $params
    );
    $row = DatabaseGuard::requireRowOrNull($this->_db, $row, $operation);
    return $row === null ? null : new Developer($row);
  }

  private function exists(string $column, string $value, string $operation):bool {
    $column = SqlIdentifier::quote($column);
    $row = $this->_db->fetchOne("SELECT 1 FROM {$this->_table} WHERE {$column} = ? LIMIT 1", [$value]);
    return DatabaseGuard::requireRowOrNull($this->_db, $row, $operation) !== null;
  }

  private function projection():string {
    return 'id, code, status, email, name, surname, _is_system, _created, _updated';
  }

  private static function positiveId(int $id):void {
    if ($id < 1) { throw new \InvalidArgumentException('ID must be positive.'); }
  }
  private static function readableCode(string $code):string {
    if (!Developer::isReadableCode($code)) { throw new \InvalidArgumentException('Developer code is invalid.'); }
    return $code;
  }
  private static function currentCode(string $code):string {
    if (!Developer::isCurrentCode($code)) { throw new \InvalidArgumentException('New developer codes must use the current prefix.'); }
    return $code;
  }
  private static function email(mixed $email):string {
    if (!\is_string($email) || \strlen($email) > 255 || \filter_var($email, \FILTER_VALIDATE_EMAIL) === false) {
      throw new \InvalidArgumentException('Developer email is invalid.');
    }
    return \strtolower($email);
  }
  private static function namePart(mixed $value):string {
    if (!\is_string($value) || $value === '' || \strlen($value) > 64 || \preg_match('/[\x00-\x1F\x7F]/', $value)) {
      throw new \InvalidArgumentException('Developer name is invalid.');
    }
    return $value;
  }
  private static function status(string $status):void {
    if (!\in_array($status, Developer::STATUSES, true)) { throw new \InvalidArgumentException('Developer status is invalid.'); }
  }
}
