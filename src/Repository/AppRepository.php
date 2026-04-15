<?php

declare(strict_types=1);

namespace TimeFrontiers\Auth\Repository;

use TimeFrontiers\SQLDatabase;
use TimeFrontiers\Auth\Entity\App;

/**
 * Repository for App entities.
 */
class AppRepository {

  private SQLDatabase $_db;
  private string $_apps_table;
  private string $_developers_table;

  public function __construct(
    SQLDatabase $db,
    string $apps_table = 'apps',
    string $developers_table = 'developers'
  ) {
    $this->_db = $db;
    $this->_apps_table = $apps_table;
    $this->_developers_table = $developers_table;
  }

  /**
   * Find an app by its ID (used during authentication).
   *
   * Joins with developers table to get developer status.
   */
  public function findById(int $id):?App {
    $data = $this->_db->fetchOne(
      "SELECT
        a.*,
        d.status AS developer_status,
        d._is_system
      FROM {$this->_apps_table} a
      LEFT JOIN {$this->_developers_table} d ON a.developer_id = d.id
      WHERE a.id = ?
      LIMIT 1",
      [$id]
    );

    return $data ? new App($data) : null;
  }

  /**
   * Find an app by its public key.
   */
  public function findByPublicKey(string $public_key):?App {
    $data = $this->_db->fetchOne(
      "SELECT
        a.*,
        d.status AS developer_status,
        d._is_system
      FROM {$this->_apps_table} a
      LEFT JOIN {$this->_developers_table} d ON a.developer_id = d.id
      WHERE a.public_key = ?
      LIMIT 1",
      [$public_key]
    );

    return $data ? new App($data) : null;
  }

  /**
   * Find an app by name.
   */
  public function findByName(string $name):?App {
    $data = $this->_db->fetchOne(
      "SELECT
        a.*,
        d.status AS developer_status,
        d._is_system
      FROM {$this->_apps_table} a
      LEFT JOIN {$this->_developers_table} d ON a.developer_id = d.id
      WHERE a.name = ?
      LIMIT 1",
      [\strtolower($name)]
    );

    return $data ? new App($data) : null;
  }

  /**
   * Find all apps for a developer.
   *
   * @return App[]
   */
  public function findByDeveloper(int $developer_id):array {
    $rows = $this->_db->fetchAll(
      "SELECT
        a.*,
        d.status AS developer_status,
        d._is_system
      FROM {$this->_apps_table} a
      LEFT JOIN {$this->_developers_table} d ON a.developer_id = d.id
      WHERE a.developer_id = ?
      ORDER BY a._created DESC",
      [$developer_id]
    );

    return \array_map(fn($data) => new App($data), $rows);
  }

  /**
   * Create a new app.
   */
  public function create(array $data):App {
    // Generate keys if not provided
    $data['public_key'] = $data['public_key'] ?? $this->_generatePublicKey();
    $data['secret_key'] = $data['secret_key'] ?? $this->_generateSecretKey();
    $data['name'] = \strtolower($data['name']);

    $this->_db->execute(
      "INSERT INTO {$this->_apps_table}
        (developer_id, name, title, description, domain, webhook_url,
         public_key, secret_key, status, rate_limit, request_ttl, allowed_ips, metadata)
      VALUES
        (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
      [
        $data['developer_id'],
        $data['name'],
        $data['title'],
        $data['description'] ?? null,
        $data['domain'] ?? null,
        $data['webhook_url'] ?? null,
        $data['public_key'],
        $data['secret_key'],
        $data['status'] ?? App::STATUS_PENDING,
        $data['rate_limit'] ?? 1000,
        $data['request_ttl'] ?? 30,
        isset($data['allowed_ips']) ? \json_encode($data['allowed_ips']) : null,
        isset($data['metadata']) ? \json_encode($data['metadata']) : null,
      ]
    );

    $id = $this->_db->insertId();
    return $this->findById($id);
  }

  /**
   * Update an app's status.
   */
  public function updateStatus(int $id, string $status):bool {
    $this->_db->execute(
      "UPDATE {$this->_apps_table}
       SET status = ?
       WHERE id = ?",
      [$status, $id]
    );

    return $this->_db->affectedRows() > 0;
  }

  /**
   * Rotate an app's secret key.
   */
  public function rotateSecretKey(int $id):?string {
    $new_secret = $this->_generateSecretKey();

    $this->_db->execute(
      "UPDATE {$this->_apps_table}
       SET secret_key = ?
       WHERE id = ?",
      [$new_secret, $id]
    );

    return $this->_db->affectedRows() > 0 ? $new_secret : null;
  }

  /**
   * Check if an app name is available.
   */
  public function nameExists(string $name):bool {
    $result = $this->_db->fetchOne(
      "SELECT 1 FROM {$this->_apps_table} WHERE name = ? LIMIT 1",
      [\strtolower($name)]
    );

    return $result !== null;
  }

  // === Key generation ===

  private function _generatePublicKey():string {
    return 'pk_' . \bin2hex(\random_bytes(24));
  }

  private function _generateSecretKey():string {
    return 'sk_' . \bin2hex(\random_bytes(48));
  }
}
