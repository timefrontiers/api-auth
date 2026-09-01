<?php

declare(strict_types=1);

namespace TimeFrontiers\Auth\Tests\Integration;

use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use TimeFrontiers\SQLDatabase;
use TimeFrontiers\Auth\{Authenticator, Config, Verifier};
use TimeFrontiers\Auth\Client\Signer;
use TimeFrontiers\Auth\Logging\RequestLogger;
use TimeFrontiers\Auth\Nonce\{DatabaseNonceStore, NonceStoreResult};
use TimeFrontiers\Auth\RateLimit\DatabaseRateLimiter;
use TimeFrontiers\Auth\Repository\{AppRepository, DeveloperRepository};
use TimeFrontiers\Auth\Request\RequestContext;
use TimeFrontiers\Auth\Secret\{DatabaseSecretResolver, SodiumSecretCipher};
use TimeFrontiers\Auth\Tests\Support\FixedClock;

final class DatabaseIntegrationTest extends TestCase {

  #[DataProvider('drivers')]
  public function testAtomicStoresRepositoriesRotationAndLogging(string $driver):void {
    $database = self::database($driver);
    self::resetSchema($database);
    self::seedDeveloper($database);
    $clock = new FixedClock();
    $config = new Config(['max_ttl' => 300, 'secret_overlap_seconds' => 300]);
    $cipher = new SodiumSecretCipher('integration-k1', ['integration-k1' => \str_repeat('k', 32)]);
    $repository = new AppRepository($database, secret_cipher: $cipher, config: $config, clock: $clock);
    $created = $repository->createWithCredentials([
      'developer_id' => 1,
      'name' => '1234',
      'title' => 'Integration App',
      'status' => 'active',
      'rate_limit' => 2,
      'request_ttl' => 30,
      'allowed_ips' => ['192.0.2.0/24'],
    ]);
    $secret = $created->revealSecret();
    $app = $created->getApp();
    self::assertTrue($app->isIpAllowed('192.0.2.8'));
    self::assertStringNotContainsString('secret', \strtolower($database->lastQuery() ?? ''));

    $record = $repository->findAuthenticationRecordById($app->getId());
    self::assertNotNull($record);
    self::assertSame($app->getId(), $repository->findAuthenticationRecordByName($app->getName())?->getApp()->getId());
    self::assertSame([$secret], (new DatabaseSecretResolver($cipher, $clock))->resolve($record));

    $selectorNonce = 'ffeeddccbbaa99887766554433221100';
    $selectorPath = '/v1/selector-check';
    $selectorHeaders = [
      'X-App-Selector' => $app->getName(),
      'X-Public-Key' => $app->getPublicKey(),
      'X-Timestamp' => (string) $clock->now(),
      'X-Nonce' => $selectorNonce,
      'X-Signature' => Signer::sign(
        $secret,
        $app->getName(),
        'GET',
        $selectorPath,
        $clock->now(),
        $selectorNonce
      ),
    ];
    $selectorAuthenticator = new Authenticator(
      $config,
      new Verifier($config, $clock),
      new DatabaseNonceStore($database, clock: $clock),
      $repository,
      rate_limiter: new DatabaseRateLimiter($database, 3600, clock: $clock),
      secret_resolver: new DatabaseSecretResolver($cipher, $clock),
      clock: $clock
    );
    self::assertSame($app->getId(), $selectorAuthenticator->authenticate(context: new RequestContext(
      $selectorHeaders, '', 'GET', $selectorPath, 'https', '192.0.2.8', '192.0.2.8', null
    ))->getId());
    self::assertNotFalse($database->execute('DELETE FROM auth_nonces WHERE app_id = ?', [$app->getId()]));
    self::assertNotFalse($database->execute('DELETE FROM auth_rate_limits WHERE app_id = ?', [$app->getId()]));

    $legacyNonce = '0123456789abcdef0123456789abcdef';
    $legacyPath = '/v1/legacy-id-check';
    $legacyHeaders = [
      'X-App-Id' => (string) $app->getId(),
      'X-Public-Key' => $app->getPublicKey(),
      'X-Timestamp' => (string) $clock->now(),
      'X-Nonce' => $legacyNonce,
      'X-Signature' => Signer::sign(
        $secret,
        (string) $app->getId(),
        'GET',
        $legacyPath,
        $clock->now(),
        $legacyNonce
      ),
    ];
    self::assertSame($app->getId(), $selectorAuthenticator->authenticate(context: new RequestContext(
      $legacyHeaders, '', 'GET', $legacyPath, 'https', '192.0.2.8', '192.0.2.8', null
    ))->getId());
    self::assertNotFalse($database->execute('DELETE FROM auth_nonces WHERE app_id = ?', [$app->getId()]));
    self::assertNotFalse($database->execute('DELETE FROM auth_rate_limits WHERE app_id = ?', [$app->getId()]));

    $rotated = $repository->rotateSecretKey($app->getId());
    self::assertIsString($rotated);
    $rotated_record = $repository->findAuthenticationRecordById($app->getId());
    self::assertNotNull($rotated_record);
    self::assertSame([$rotated, $secret], (new DatabaseSecretResolver($cipher, $clock))->resolve($rotated_record));

    $nonce_store = new DatabaseNonceStore($database, clock: $clock);
    $nonce = '00112233445566778899aabbccddeeff';
    self::assertSame(NonceStoreResult::STORED, $nonce_store->consume($nonce, $app->getId(), 30));
    self::assertSame(NonceStoreResult::DUPLICATE, $nonce_store->consume($nonce, $app->getId(), 30));

    $limiter = new DatabaseRateLimiter($database, 3600, clock: $clock);
    self::assertTrue($limiter->consume($app->getId(), 2)->allowed);
    self::assertTrue($limiter->consume($app->getId(), 2)->allowed);
    self::assertFalse($limiter->consume($app->getId(), 2)->allowed);

    self::assertNotFalse($database->execute('DELETE FROM auth_rate_limits WHERE app_id = ?', [$app->getId()]));
    $rate_results = self::workers('rate', $driver, $app->getId(), 8);
    $counts = \array_column($rate_results, 'count');
    \sort($counts);
    self::assertSame(\range(1, 8), $counts);
    self::assertNotContains(false, \array_column($rate_results, 'allowed'));

    $nonce_results = self::workers('nonce', $driver, $app->getId(), 8);
    $outcomes = \array_count_values(\array_column($nonce_results, 'result'));
    self::assertSame(1, $outcomes['stored'] ?? 0);
    self::assertSame(7, $outcomes['duplicate'] ?? 0);

    $logger = new RequestLogger($database, config: $config, clock: $clock);
    $context = new RequestContext([], '', 'GET', '/route?token=secret-value', 'https', '192.0.2.8', '192.0.2.8', null);
    self::assertTrue($logger->logAttempt(null, $context, 'INVALID_SIGNATURE', 401, 2));
    $log = $database->fetchOne('SELECT app_id, route, query_keys, reason_code FROM request_logs ORDER BY id DESC LIMIT 1');
    self::assertIsArray($log);
    self::assertNull($log['app_id']);
    self::assertSame('/[REDACTED]', $log['route']);
    self::assertNull($log['query_keys']);
  }

  #[DataProvider('drivers')]
  public function testExactTaggedMigrationPreservesLegacyIdentityAndRedactsLogs(string $driver):void {
    $database = self::database($driver);
    self::resetDatabaseObjects($database);
    self::runSqlScript($database, __DIR__ . '/../../database/1.0/schema.sql', skip_events: true);

    $column = $database->fetchOne("SHOW COLUMNS FROM developers WHERE Field = 'code'");
    self::assertIsArray($column);
    self::assertSame('char(16)', \strtolower((string) $column['Type']));
    self::assertNotFalse($database->execute(
      'INSERT INTO developers (id, code, status, email, name, surname, _is_system) VALUES (1, ?, ?, ?, ?, ?, 0)',
      ['03112345678', 'active', 'legacy@example.test', 'Legacy', 'Developer']
    ));
    self::assertNotFalse($database->execute(
      'INSERT INTO apps (id, developer_id, name, title, public_key, secret_key, status, rate_limit, request_ttl) '
        . 'VALUES (1, 1, ?, ?, ?, ?, ?, 100, 30)',
      ['legacy-app', 'Legacy App', 'pk_legacy', 'legacy-hmac-secret', 'active']
    ));
    self::assertNotFalse($database->execute(
      'INSERT INTO auth_nonces (nonce_hash, app_id, expires_at) VALUES (?, 1, ?)',
      [\hash('sha256', 'legacy-nonce'), '2099-01-01 00:00:00']
    ));
    self::assertNotFalse($database->execute(
      'INSERT INTO request_logs (app_id, method, path, response_code) VALUES (1, ?, ?, 401)',
      ['GET', '/reset/path-secret/%73ecret?token=query-secret']
    ));

    $migration = __DIR__ . '/../../database/migrations/1.1.0.sql';
    self::runSqlScript($database, $migration);
    self::runSqlScript($database, $migration);

    $developer = (new DeveloperRepository($database))->findById(1);
    self::assertNotNull($developer);
    self::assertSame('03112345678', $developer->getCode());
    $record = (new AppRepository($database))->findAuthenticationRecordById(1);
    self::assertNotNull($record);
    self::assertSame(
      ['legacy-hmac-secret'],
      (new DatabaseSecretResolver(null, new FixedClock()))->resolve($record)
    );

    $log = $database->fetchOne('SELECT route, query_keys, reason_code FROM request_logs WHERE app_id = 1 LIMIT 1');
    self::assertIsArray($log);
    self::assertSame('/[REDACTED]', $log['route']);
    self::assertNull($log['query_keys']);
    self::assertSame('LEGACY_AUTH_ERROR', $log['reason_code']);
    self::assertStringNotContainsString('path-secret', \json_encode($log, \JSON_THROW_ON_ERROR));
    self::assertStringNotContainsString('query-secret', \json_encode($log, \JSON_THROW_ON_ERROR));
  }

  /** @return list<array{string}> */
  public static function drivers():array { return [['mysqli'], ['pdo']]; }

  private static function database(string $driver):SQLDatabase {
    $host = \getenv('API_AUTH_TEST_HOST');
    $database = \getenv('API_AUTH_TEST_DATABASE');
    $user = \getenv('API_AUTH_TEST_USER');
    $password = \getenv('API_AUTH_TEST_PASSWORD');
    $port = \getenv('API_AUTH_TEST_PORT');
    if (!\is_string($host) || !\is_string($database) || !\is_string($user) || !\is_string($password) || !\is_string($port)) {
      self::markTestSkipped('Set API_AUTH_TEST_HOST, PORT, DATABASE, USER, and PASSWORD for database integration tests.');
    }
    return $driver === 'pdo'
      ? SQLDatabase::pdo('mysql', $host, (int) $port, $database, $user, $password)
      : new SQLDatabase($host, $user, $password, $database, true, $port);
  }

  private static function resetSchema(SQLDatabase $database):void {
    self::resetDatabaseObjects($database);
    self::runSqlScript($database, __DIR__ . '/../../database/schema.sql');
  }

  private static function resetDatabaseObjects(SQLDatabase $database):void {
    $database->query('SET FOREIGN_KEY_CHECKS = 0');
    foreach (['request_logs', 'auth_rate_limits', 'auth_nonces', 'apps', 'developers'] as $table) {
      $database->query("DROP TABLE IF EXISTS `{$table}`");
    }
    $database->query('SET FOREIGN_KEY_CHECKS = 1');
    foreach (
      [
        'api_auth_add_column_v110',
        'api_auth_drop_column_v110',
        'api_auth_add_index_v110',
        'api_auth_drop_index_v110',
        'api_auth_add_fk_v110',
        'api_auth_migrate_logs_v110',
      ] as $procedure
    ) {
      self::assertNotFalse($database->query("DROP PROCEDURE IF EXISTS `{$procedure}`"));
    }
  }

  private static function runSqlScript(
    SQLDatabase $database,
    string $path,
    bool $skip_events = false
  ):void {
    $sql = \file_get_contents($path);
    self::assertIsString($sql);
    $lines = \preg_split('/\R/', $sql);
    self::assertIsArray($lines);
    $delimiter = ';';
    $buffer = '';
    foreach ($lines as $line) {
      if (\preg_match('/\A\s*DELIMITER\s+(\S+)\s*\z/i', $line, $matches)) {
        $delimiter = $matches[1];
        continue;
      }
      $buffer .= $line . "\n";
      $candidate = \rtrim($buffer);
      if ($candidate === '' || !\str_ends_with($candidate, $delimiter)) {
        continue;
      }
      $statement = \trim(\substr($candidate, 0, -\strlen($delimiter)));
      $buffer = '';
      if ($statement === '') {
        continue;
      }
      if ($skip_events && \stripos($statement, 'CREATE EVENT') !== false) {
        continue;
      }
      self::assertNotFalse($database->query($statement), "SQL script statement failed in {$path}");
    }
    self::assertSame('', \trim($buffer), "SQL script ended with an incomplete statement in {$path}");
  }

  private static function seedDeveloper(SQLDatabase $database):void {
    $result = $database->execute(
      'INSERT INTO developers (id, code, status, email, name, surname, _is_system) VALUES (1, ?, ?, ?, ?, ?, 0)',
      ['34112345678', 'active', 'integration@example.test', 'Integration', 'Tester']
    );
    self::assertNotFalse($result);
  }

  /** @return list<array<string, bool|int|string>> */
  private static function workers(string $mode, string $driver, int $app_id, int $count):array {
    $processes = [];
    $null = \PHP_OS_FAMILY === 'Windows' ? 'NUL' : '/dev/null';
    for ($index = 0; $index < $count; $index++) {
      $pipes = [];
      $process = \proc_open(
        [\PHP_BINARY, __DIR__ . '/../Fixtures/atomic_worker.php', $mode, $driver, (string) $app_id],
        [0 => ['file', $null, 'r'], 1 => ['pipe', 'w'], 2 => ['pipe', 'w']],
        $pipes,
        \dirname(__DIR__, 2)
      );
      self::assertIsResource($process);
      $processes[] = [$process, $pipes];
    }

    $results = [];
    foreach ($processes as [$process, $pipes]) {
      $stdout = \stream_get_contents($pipes[1]);
      $stderr = \stream_get_contents($pipes[2]);
      \fclose($pipes[1]);
      \fclose($pipes[2]);
      self::assertSame(0, \proc_close($process), \is_string($stderr) ? $stderr : 'worker failed');
      self::assertIsString($stdout);
      $decoded = \json_decode($stdout, true, 16, \JSON_THROW_ON_ERROR);
      self::assertIsArray($decoded);
      $results[] = $decoded;
    }
    return $results;
  }
}
