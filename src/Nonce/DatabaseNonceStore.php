<?php

declare(strict_types=1);

namespace TimeFrontiers\Auth\Nonce;

use TimeFrontiers\SQLDatabase;
use TimeFrontiers\Auth\Clock\{ClockInterface, SystemClock};
use TimeFrontiers\Auth\Exception\AuthenticationUnavailableException;
use TimeFrontiers\Auth\Infrastructure\{DatabaseGuard, SqlIdentifier};

/** MySQL/MariaDB nonce consumer with exact duplicate classification. */
class DatabaseNonceStore implements NonceStoreInterface {

  private string $_table;
  private ClockInterface $_clock;

  public function __construct(
    private readonly SQLDatabase $_db,
    string $table = 'auth_nonces',
    ?ClockInterface $clock = null
  ) {
    $this->_table = SqlIdentifier::quote($table);
    $this->_clock = $clock ?? new SystemClock();
  }

  public function consume(#[\SensitiveParameter] string $nonce, int $app_id, int $ttl):NonceStoreResult {
    if (!\preg_match('/\A[a-f0-9]{32}\z/D', $nonce) || $app_id < 1 || $ttl < 1) {
      return NonceStoreResult::UNAVAILABLE;
    }
    $nonce_hash = $this->hashNonce($nonce, $app_id);
    $expires_at = \gmdate('Y-m-d H:i:s', $this->_clock->now() + $ttl);
    $result = $this->_db->execute(
      "INSERT INTO {$this->_table} (nonce_hash, app_id, expires_at) VALUES (?, ?, ?)",
      [$nonce_hash, $app_id, $expires_at]
    );
    if ($result !== false) {
      return $this->_db->affectedRows() === 1
        ? NonceStoreResult::STORED
        : NonceStoreResult::UNAVAILABLE;
    }

    return (string) $this->_db->lastErrorCode() === '1062'
      ? NonceStoreResult::DUPLICATE
      : NonceStoreResult::UNAVAILABLE;
  }

  public function storeIfNotExists(#[\SensitiveParameter] string $nonce, int $app_id, int $ttl):bool {
    return match ($this->consume($nonce, $app_id, $ttl)) {
      NonceStoreResult::STORED => true,
      NonceStoreResult::DUPLICATE => false,
      NonceStoreResult::UNAVAILABLE => throw new AuthenticationUnavailableException('nonce_store'),
    };
  }

  public function exists(#[\SensitiveParameter] string $nonce, int $app_id):bool {
    $row = $this->_db->fetchOne(
      "SELECT 1 FROM {$this->_table} WHERE nonce_hash = ? AND app_id = ? AND expires_at > ? LIMIT 1",
      [$this->hashNonce($nonce, $app_id), $app_id, \gmdate('Y-m-d H:i:s', $this->_clock->now())]
    );
    if ($row === false && DatabaseGuard::failed($this->_db)) {
      throw new AuthenticationUnavailableException('nonce_lookup');
    }
    return $row !== false;
  }

  public function cleanup():int {
    $result = $this->_db->execute(
      "DELETE FROM {$this->_table} WHERE expires_at < ?",
      [\gmdate('Y-m-d H:i:s', $this->_clock->now())]
    );
    if ($result === false) {
      throw new AuthenticationUnavailableException('nonce_cleanup');
    }
    return $this->_db->affectedRows();
  }

  private function hashNonce(string $nonce, int $app_id):string {
    return \hash('sha256', $app_id . ':' . $nonce);
  }
}
