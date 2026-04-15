<?php

declare(strict_types=1);

namespace TimeFrontiers\Auth\Repository;

use TimeFrontiers\SQLDatabase;
use TimeFrontiers\Auth\Entity\Developer;

/**
 * Repository for Developer entities.
 */
class DeveloperRepository {

  private SQLDatabase $_db;
  private string $_table;

  public function __construct(SQLDatabase $db, string $table = 'developers') {
    $this->_db = $db;
    $this->_table = $table;
  }

  /**
   * Find a developer by ID.
   */
  public function findById(int $id):?Developer {
    $data = $this->_db->fetchOne(
      "SELECT * FROM {$this->_table} WHERE id = ? LIMIT 1",
      [$id]
    );

    return $data ? new Developer($data) : null;
  }

  /**
   * Find a developer by code.
   */
  public function findByCode(string $code):?Developer {
    $data = $this->_db->fetchOne(
      "SELECT * FROM {$this->_table} WHERE code = ? LIMIT 1",
      [$code]
    );

    return $data ? new Developer($data) : null;
  }

  /**
   * Find a developer by email.
   */
  public function findByEmail(string $email):?Developer {
    $data = $this->_db->fetchOne(
      "SELECT * FROM {$this->_table} WHERE email = ? LIMIT 1",
      [\strtolower($email)]
    );

    return $data ? new Developer($data) : null;
  }

  /**
   * Create a new developer.
   */
  public function create(array $data):Developer {
    $data['code'] = $data['code'] ?? Developer::generateCode();
    $data['email'] = \strtolower($data['email']);

    $this->_db->execute(
      "INSERT INTO {$this->_table} (code, status, email, name, surname, _is_system)
       VALUES (?, ?, ?, ?, ?, ?)",
      [
        $data['code'],
        $data['status'] ?? Developer::STATUS_PENDING,
        $data['email'],
        $data['name'],
        $data['surname'],
        (int) ($data['_is_system'] ?? false),
      ]
    );

    $id = $this->_db->insertId();
    return $this->findById($id);
  }

  /**
   * Update a developer's status.
   */
  public function updateStatus(int $id, string $status):bool {
    // Prevent changing status if banned
    $developer = $this->findById($id);
    if ($developer && $developer->isBanned()) {
      return false;
    }

    $this->_db->execute(
      "UPDATE {$this->_table}
       SET status = ?
       WHERE id = ? AND status != ?",
      [$status, $id, Developer::STATUS_BANNED]
    );

    return $this->_db->affectedRows() > 0;
  }

  /**
   * Check if an email is registered.
   */
  public function emailExists(string $email):bool {
    $result = $this->_db->fetchOne(
      "SELECT 1 FROM {$this->_table} WHERE email = ? LIMIT 1",
      [\strtolower($email)]
    );

    return $result !== null;
  }

  /**
   * Check if a code is already used.
   */
  public function codeExists(string $code):bool {
    $result = $this->_db->fetchOne(
      "SELECT 1 FROM {$this->_table} WHERE code = ? LIMIT 1",
      [$code]
    );

    return $result !== null;
  }

  /**
   * Generate a unique developer code.
   */
  public function generateUniqueCode():string {
    do {
      $code = Developer::generateCode();
    } while ($this->codeExists($code));

    return $code;
  }

  /**
   * Get all developers with a specific status.
   *
   * @return Developer[]
   */
  public function findByStatus(string $status, int $limit = 100, int $offset = 0):array {
    $rows = $this->_db->fetchAll(
      "SELECT * FROM {$this->_table}
       WHERE status = ?
       ORDER BY _created DESC
       LIMIT ? OFFSET ?",
      [$status, $limit, $offset]
    );

    return \array_map(fn($data) => new Developer($data), $rows);
  }
}
