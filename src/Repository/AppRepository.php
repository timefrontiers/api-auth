<?php

declare(strict_types=1);

namespace TimeFrontiers\Auth\Repository;

use TimeFrontiers\SQLDatabase;
use TimeFrontiers\Auth\Clock\{ClockInterface, SystemClock};
use TimeFrontiers\Auth\Config;
use TimeFrontiers\Auth\Entity\{App, AuthenticationRecord, CreatedApp};
use TimeFrontiers\Auth\Exception\RepositoryException;
use TimeFrontiers\Auth\Infrastructure\{DatabaseGuard, SqlIdentifier};
use TimeFrontiers\Auth\Network\IpMatcher;
use TimeFrontiers\Auth\Secret\SecretCipherInterface;

/** Application persistence with secret-free normal projections. */
class AppRepository {

  private string $_apps_table;
  private string $_developers_table;
  private Config $_config;
  private ClockInterface $_clock;
  private ?SecretCipherInterface $_secret_cipher;

  public function __construct(
    private readonly SQLDatabase $_db,
    string $apps_table = 'apps',
    string $developers_table = 'developers',
    ?SecretCipherInterface $secret_cipher = null,
    ?Config $config = null,
    ?ClockInterface $clock = null
  ) {
    $this->_apps_table = SqlIdentifier::quote($apps_table);
    $this->_developers_table = SqlIdentifier::quote($developers_table);
    $this->_secret_cipher = $secret_cipher;
    $this->_config = $config ?? new Config();
    $this->_clock = $clock ?? new SystemClock();
  }

  public function findById(int $id):?App {
    self::positiveId($id);
    return $this->findOne('a.id = ?', [$id], 'app_find_by_id');
  }

  public function findByPublicKey(string $public_key):?App {
    self::publicKey($public_key);
    return $this->findOne('a.public_key = ?', [$public_key], 'app_find_by_public_key');
  }

  public function findByName(string $name):?App {
    $name = self::name($name);
    return $this->findOne('a.name = ?', [$name], 'app_find_by_name');
  }

  /** Secret-bearing lookup used only by Authenticator. */
  public function findAuthenticationRecordById(int $id):?AuthenticationRecord {
    self::positiveId($id);
    return $this->findAuthenticationRecord('a.id = ?', [$id]);
  }

  /** Secret-bearing lookup by stable public application name. */
  public function findAuthenticationRecordByName(string $name):?AuthenticationRecord {
    return $this->findAuthenticationRecord('a.name = ?', [self::name($name)]);
  }

  /** @param list<mixed> $params */
  private function findAuthenticationRecord(string $predicate, array $params):?AuthenticationRecord {
    $row = $this->_db->fetchOne(
      "SELECT {$this->projection()},
        a.secret_key AS legacy_secret_key,
        a.current_key_id,
        a.current_secret_ciphertext,
        a.current_secret_nonce,
        a.previous_key_id,
        a.previous_secret_ciphertext,
        a.previous_secret_nonce,
        a.previous_legacy_secret,
        a.previous_valid_until,
        a.secret_version
       FROM {$this->_apps_table} a
       LEFT JOIN {$this->_developers_table} d ON a.developer_id = d.id
       WHERE {$predicate} LIMIT 1",
      $params
    );
    $row = DatabaseGuard::requireRowOrNull($this->_db, $row, 'app_auth_lookup');
    if ($row === null) {
      return null;
    }
    $app = new App($row);
    return new AuthenticationRecord($app, [
      'legacy_secret_key' => $row['legacy_secret_key'] ?? null,
      'current_key_id' => $row['current_key_id'] ?? null,
      'current_secret_ciphertext' => $row['current_secret_ciphertext'] ?? null,
      'current_secret_nonce' => $row['current_secret_nonce'] ?? null,
      'previous_key_id' => $row['previous_key_id'] ?? null,
      'previous_secret_ciphertext' => $row['previous_secret_ciphertext'] ?? null,
      'previous_secret_nonce' => $row['previous_secret_nonce'] ?? null,
      'previous_legacy_secret' => $row['previous_legacy_secret'] ?? null,
      'previous_valid_until' => $row['previous_valid_until'] ?? null,
      'secret_version' => $row['secret_version'] ?? 1,
    ]);
  }

  /** @return list<App> */
  public function findByDeveloper(int $developer_id):array {
    self::positiveId($developer_id);
    $rows = $this->_db->fetchAll(
      "SELECT {$this->projection()}
       FROM {$this->_apps_table} a
       LEFT JOIN {$this->_developers_table} d ON a.developer_id = d.id
       WHERE a.developer_id = ? ORDER BY a._created DESC",
      [$developer_id]
    );
    if ($rows === false) {
      throw new RepositoryException('apps_find_by_developer');
    }
    return \array_values(\array_map(static fn(array $row):App => new App($row), $rows));
  }

  /**
   * Compatibility creation method. Use createWithCredentials() when the package generates the secret.
   * @param array<string, mixed> $data
   */
  public function create(#[\SensitiveParameter] array $data):App {
    if (!isset($data['secret_key']) || !\is_string($data['secret_key'])) {
      throw new \LogicException(
        'Use createWithCredentials() when the package should generate the one-time API secret.'
      );
    }
    return $this->createWithCredentials($data)->getApp();
  }

  /** @param array<string, mixed> $data */
  public function createWithCredentials(#[\SensitiveParameter] array $data):CreatedApp {
    $cipher = $this->requireCipher();
    $validated = $this->validateCreate($data);
    $secret = isset($data['secret_key']) && \is_string($data['secret_key'])
      ? self::secret($data['secret_key'])
      : $this->generateSecretKey();
    $encrypted = $cipher->encrypt($secret);
    $public_key = isset($data['public_key']) && \is_string($data['public_key'])
      ? self::publicKey($data['public_key'])
      : $this->generatePublicKey();

    $result = $this->_db->execute(
      "INSERT INTO {$this->_apps_table}
        (developer_id, name, title, description, domain, webhook_url, public_key,
         secret_key, current_key_id, current_secret_ciphertext, current_secret_nonce,
         secret_version, status, rate_limit, request_ttl, allowed_ips, metadata)
       VALUES (?, ?, ?, ?, ?, ?, ?, NULL, ?, ?, ?, 1, ?, ?, ?, ?, ?)",
      [
        $validated['developer_id'], $validated['name'], $validated['title'],
        $validated['description'], $validated['domain'], $validated['webhook_url'],
        $public_key, $encrypted->keyId, $encrypted->ciphertext, $encrypted->nonce,
        $validated['status'], $validated['rate_limit'], $validated['request_ttl'],
        $validated['allowed_ips'], $validated['metadata'],
      ]
    );
    if ($result === false || $this->_db->affectedRows() !== 1) {
      throw new RepositoryException('app_create');
    }
    $id = DatabaseGuard::positiveInsertId($this->_db->insertId(), 'app_create');
    $app = $this->findById($id);
    if ($app === null) {
      throw new RepositoryException('app_create_readback');
    }
    return new CreatedApp($app, $secret);
  }

  public function updateStatus(int $id, string $status):bool {
    self::positiveId($id);
    self::status($status);
    $result = $this->_db->execute(
      "UPDATE {$this->_apps_table} SET status = ? WHERE id = ? AND status <> ?",
      [$status, $id, $status]
    );
    if ($result === false) {
      throw new RepositoryException('app_update_status');
    }
    return $this->_db->affectedRows() === 1;
  }

  /** Atomically rotate and return only the newly created secret. */
  public function rotateSecretKey(int $id):?string {
    self::positiveId($id);
    $cipher = $this->requireCipher();
    $new_secret = $this->generateSecretKey();
    $encrypted = $cipher->encrypt($new_secret);
    $valid_until = \gmdate('Y-m-d H:i:s', $this->_clock->now() + $this->_config->getSecretOverlapSeconds());

    $updated = $this->_db->transaction(function(SQLDatabase $database) use ($id, $encrypted, $valid_until):bool {
      $row = $database->fetchOne(
        "SELECT secret_key, current_key_id, current_secret_ciphertext, current_secret_nonce, secret_version
         FROM {$this->_apps_table} WHERE id = ? FOR UPDATE",
        [$id]
      );
      $row = DatabaseGuard::requireRowOrNull($database, $row, 'app_rotate_lookup');
      if ($row === null) {
        return false;
      }
      $result = $database->execute(
        "UPDATE {$this->_apps_table}
         SET previous_key_id = current_key_id,
             previous_secret_ciphertext = current_secret_ciphertext,
             previous_secret_nonce = current_secret_nonce,
             previous_legacy_secret = secret_key,
             previous_valid_until = ?,
             current_key_id = ?,
             current_secret_ciphertext = ?,
             current_secret_nonce = ?,
             secret_key = NULL,
             secret_version = secret_version + 1,
             secret_rotated_at = ?
         WHERE id = ? AND secret_version = ?",
        [
          $valid_until, $encrypted->keyId, $encrypted->ciphertext, $encrypted->nonce,
          \gmdate('Y-m-d H:i:s', $this->_clock->now()), $id, (int) $row['secret_version'],
        ]
      );
      if ($result === false || $database->affectedRows() !== 1) {
        throw new RepositoryException('app_rotate_update');
      }
      return true;
    });

    return $updated === true ? $new_secret : null;
  }

  public function nameExists(string $name):bool {
    $name = self::name($name);
    $row = $this->_db->fetchOne("SELECT 1 FROM {$this->_apps_table} WHERE name = ? LIMIT 1", [$name]);
    $row = DatabaseGuard::requireRowOrNull($this->_db, $row, 'app_name_exists');
    return $row !== null;
  }

  /** @param list<mixed> $params */
  private function findOne(string $predicate, array $params, string $operation):?App {
    $row = $this->_db->fetchOne(
      "SELECT {$this->projection()}
       FROM {$this->_apps_table} a
       LEFT JOIN {$this->_developers_table} d ON a.developer_id = d.id
       WHERE {$predicate} LIMIT 1",
      $params
    );
    $row = DatabaseGuard::requireRowOrNull($this->_db, $row, $operation);
    return $row === null ? null : new App($row);
  }

  private function projection():string {
    return 'a.id, a.developer_id, a.name, a.title, a.description, a.domain, a.webhook_url, '
      . 'a.public_key, a.status, a.rate_limit, a.request_ttl, a.allowed_ips, a.metadata, '
      . 'a._created, a._updated, d.status AS developer_status, d._is_system';
  }

  /**
   * @param array<string, mixed> $data
   * @return array<string, mixed>
   */
  private function validateCreate(#[\SensitiveParameter] array $data):array {
    $developer_id = \filter_var($data['developer_id'] ?? null, \FILTER_VALIDATE_INT, ['options' => ['min_range' => 1]]);
    if (!\is_int($developer_id)) {
      throw new \InvalidArgumentException('developer_id must be a positive integer.');
    }
    $name = self::name($data['name'] ?? null);
    $title = self::boundedString($data['title'] ?? null, 'title', 1, 255);
    $description = self::nullableBoundedString($data['description'] ?? null, 'description', 65535);
    $domain = self::nullableBoundedString($data['domain'] ?? null, 'domain', 255);
    if ($domain !== null && \filter_var($domain, \FILTER_VALIDATE_DOMAIN, \FILTER_FLAG_HOSTNAME) === false) {
      throw new \InvalidArgumentException('domain must be a valid hostname.');
    }
    $webhook = self::nullableBoundedString($data['webhook_url'] ?? null, 'webhook_url', 500);
    if ($webhook !== null && (\filter_var($webhook, \FILTER_VALIDATE_URL) === false || !\str_starts_with(\strtolower($webhook), 'https://'))) {
      throw new \InvalidArgumentException('webhook_url must be an HTTPS URL.');
    }
    $status = (string) ($data['status'] ?? App::STATUS_PENDING);
    self::status($status);
    $rate = self::boundedInt($data['rate_limit'] ?? 1000, 'rate_limit', 1, $this->_config->getMaxRateLimit());
    $ttl = self::boundedInt($data['request_ttl'] ?? $this->_config->getDefaultTtl(), 'request_ttl', 1, $this->_config->getMaxTtl());
    $allowed = $data['allowed_ips'] ?? null;
    if ($allowed !== null) {
      if (!\is_array($allowed) || !\array_is_list($allowed)) {
        throw new \InvalidArgumentException('allowed_ips must be a list.');
      }
      foreach ($allowed as $range) {
        if (!\is_string($range) || !IpMatcher::isValidRange($range)) {
          throw new \InvalidArgumentException('allowed_ips contains an invalid range.');
        }
      }
    }
    $metadata = $data['metadata'] ?? null;
    if ($metadata !== null && !\is_array($metadata)) {
      throw new \InvalidArgumentException('metadata must be an array.');
    }
    return [
      'developer_id' => $developer_id, 'name' => $name, 'title' => $title,
      'description' => $description, 'domain' => $domain, 'webhook_url' => $webhook,
      'status' => $status, 'rate_limit' => $rate, 'request_ttl' => $ttl,
      'allowed_ips' => $allowed === null ? null : \json_encode($allowed, \JSON_THROW_ON_ERROR),
      'metadata' => $metadata === null ? null : \json_encode($metadata, \JSON_THROW_ON_ERROR),
    ];
  }

  private function requireCipher():SecretCipherInterface {
    return $this->_secret_cipher ?? throw new \LogicException('A SecretCipherInterface is required for app creation and rotation.');
  }

  private static function positiveId(int $id):void {
    if ($id < 1) { throw new \InvalidArgumentException('ID must be positive.'); }
  }
  private static function name(mixed $name):string {
    if (!\is_string($name) || !\preg_match('/\A[a-z0-9][a-z0-9._-]{0,127}\z/D', \strtolower($name))) {
      throw new \InvalidArgumentException('Application name is invalid.');
    }
    return \strtolower($name);
  }
  private static function status(string $status):void {
    if (!\in_array($status, App::STATUSES, true)) { throw new \InvalidArgumentException('Application status is invalid.'); }
  }
  private static function publicKey(string $key):string {
    if ($key === '' || \strlen($key) > 128 || !\preg_match('/\A[\x21-\x7E]+\z/D', $key)) {
      throw new \InvalidArgumentException('Public key is invalid.');
    }
    return $key;
  }
  private static function secret(string $secret):string {
    if (\strlen($secret) < 32 || \strlen($secret) > 256 || \preg_match('/[\x00-\x1F\x7F]/', $secret)) {
      throw new \InvalidArgumentException('Secret key is invalid.');
    }
    return $secret;
  }
  private static function boundedString(mixed $value, string $field, int $min, int $max):string {
    if (!\is_string($value) || \strlen($value) < $min || \strlen($value) > $max) {
      throw new \InvalidArgumentException("{$field} is invalid.");
    }
    return $value;
  }
  private static function nullableBoundedString(mixed $value, string $field, int $max):?string {
    if ($value === null) { return null; }
    if (!\is_string($value) || \strlen($value) > $max) { throw new \InvalidArgumentException("{$field} is invalid."); }
    return $value;
  }
  private static function boundedInt(mixed $value, string $field, int $min, int $max):int {
    $parsed = \filter_var($value, \FILTER_VALIDATE_INT, ['options' => ['min_range' => $min, 'max_range' => $max]]);
    if (!\is_int($parsed)) { throw new \InvalidArgumentException("{$field} is invalid."); }
    return $parsed;
  }
  private function generatePublicKey():string { return 'pk_' . \bin2hex(\random_bytes(24)); }
  private function generateSecretKey():string { return 'sk_' . \bin2hex(\random_bytes(48)); }

  /** @return array<string, string> */
  public function __debugInfo():array {
    return [
      'apps_table' => $this->_apps_table,
      'developers_table' => $this->_developers_table,
      'database' => '[REDACTED]',
      'secret_cipher' => '[REDACTED]',
    ];
  }

  /** @return array<never, never> */
  public function __serialize():array {
    throw new \LogicException('Application repositories cannot be serialized.');
  }
}
