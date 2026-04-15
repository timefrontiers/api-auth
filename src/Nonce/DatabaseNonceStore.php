<?php

declare(strict_types=1);

namespace TimeFrontiers\Auth\Nonce;

use TimeFrontiers\SQLDatabase;

/**
 * MySQL/MariaDB implementation of nonce storage.
 *
 * Uses INSERT IGNORE for atomic store-if-not-exists semantics.
 * The nonce is hashed before storage to keep the table size predictable.
 */
class DatabaseNonceStore implements NonceStoreInterface {

  private SQLDatabase $_db;
  private string $_table;

  public function __construct(SQLDatabase $db, string $table = 'auth_nonces') {
    $this->_db = $db;
    $this->_table = $table;
  }

  /**
   * {@inheritdoc}
   *
   * Uses INSERT IGNORE which is atomic in MySQL/MariaDB.
   * Returns true if the row was inserted (nonce is new),
   * false if it already existed (replay attempt).
   */
  public function storeIfNotExists(string $nonce, int $app_id, int $ttl):bool {
    $nonce_hash = $this->_hashNonce($nonce, $app_id);
    $expires_at = \date('Y-m-d H:i:s', \time() + $ttl);

    try {
      $this->_db->execute(
        "INSERT IGNORE INTO {$this->_table} (nonce_hash, app_id, expires_at)
         VALUES (?, ?, ?)",
        [$nonce_hash, $app_id, $expires_at]
      );

      // If affectedRows is 1, the insert succeeded (new nonce)
      // If affectedRows is 0, the nonce already existed
      return $this->_db->affectedRows() === 1;
    } catch (\Exception $e) {
      // Log the error but don't expose details
      \error_log("Nonce store error: " . $e->getMessage());

      // Fail closed - treat as potential replay
      return false;
    }
  }

  /**
   * {@inheritdoc}
   */
  public function exists(string $nonce, int $app_id):bool {
    $nonce_hash = $this->_hashNonce($nonce, $app_id);

    $result = $this->_db->fetchOne(
      "SELECT 1 FROM {$this->_table}
       WHERE nonce_hash = ?
       AND expires_at > NOW()
       LIMIT 1",
      [$nonce_hash]
    );

    return $result !== null;
  }

  /**
   * {@inheritdoc}
   */
  public function cleanup():int {
    $this->_db->execute("DELETE FROM {$this->_table} WHERE expires_at < NOW()");
    return $this->_db->affectedRows();
  }

  /**
   * Hash the nonce for storage.
   *
   * Combines nonce with app_id to prevent cross-app replay attacks,
   * then hashes to fixed length.
   */
  private function _hashNonce(string $nonce, int $app_id):string {
    return \hash('sha256', $app_id . ':' . $nonce);
  }

  /**
   * Create the nonces table if it doesn't exist.
   *
   * Convenience method for setup. In production, use migrations.
   */
  public function createTable():void {
    $this->_db->query("CREATE TABLE IF NOT EXISTS {$this->_table} (
      id BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
      nonce_hash CHAR(64) NOT NULL,
      app_id BIGINT UNSIGNED NOT NULL,
      expires_at DATETIME NOT NULL,
      _created DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
      PRIMARY KEY (id),
      UNIQUE KEY uk_nonces_hash (nonce_hash),
      INDEX idx_expires (expires_at),
      INDEX idx_app (app_id)
    ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4");
  }
}
