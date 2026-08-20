<?php

declare(strict_types=1);

namespace TimeFrontiers\Auth\Tests\Unit;

use PHPUnit\Framework\TestCase;
use TimeFrontiers\Auth\Exception\RepositoryException;
use TimeFrontiers\Auth\Logging\RequestLogger;
use TimeFrontiers\Auth\Request\RequestContext;
use TimeFrontiers\Auth\Tests\Support\ScriptedSqlDatabase;

final class RequestLoggerTest extends TestCase {

  public function testDefaultLoggingRedactsPathsAndRecordsNoQueryKeys():void {
    $db = new ScriptedSqlDatabase();
    $logger = new RequestLogger($db);
    $context = new RequestContext(
      [], '', 'GET', '/reset/path-secret/%73ecret?sk_live_audit_secret&token=super-secret&email=person%40example.test',
      'https', '192.0.2.1', '192.0.2.1', 'Agent'
    );
    self::assertTrue($logger->logAttempt(null, $context, 'INVALID_SIGNATURE', 401, 3));
    [$sql, $params] = $db->queries[0];
    self::assertStringNotContainsString('super-secret', $sql);
    self::assertStringNotContainsString('super-secret', \json_encode($params, \JSON_THROW_ON_ERROR));
    self::assertStringNotContainsString('path-secret', \json_encode($params, \JSON_THROW_ON_ERROR));
    self::assertStringNotContainsString('sk_live_audit_secret', \json_encode($params, \JSON_THROW_ON_ERROR));
    self::assertSame('/[REDACTED]', $params[2]);
    self::assertNull($params[3]);
  }

  public function testExplicitRouteSanitizerAndSafeQueryAllowlistAreBounded():void {
    $db = new ScriptedSqlDatabase();
    $logger = new RequestLogger(
      $db,
      route_sanitizer: static fn(string $path):string => \str_starts_with($path, '/users/')
        ? '/users/{id}'
        : '/[REDACTED]',
      query_key_allowlist: ['page', 'sort']
    );
    $context = new RequestContext(
      [], '', 'GET',
      '/users/reset-token?page=1&sort=name&page=2&token=value&sk_live_audit_secret&pa%67e=3&bad%ZZ=1',
      'https', '192.0.2.1', '192.0.2.1', null
    );
    self::assertTrue($logger->logAttempt(1, $context, 'AUTHENTICATED', 200, 1));
    $params = $db->queries[0][1];
    self::assertSame('/users/{id}', $params[2]);
    self::assertSame('["page","sort"]', $params[3]);
    self::assertStringNotContainsString('reset-token', \json_encode($params, \JSON_THROW_ON_ERROR));
  }

  public function testSensitiveQueryNamesCannotBeAllowlisted():void {
    $this->expectException(\InvalidArgumentException::class);
    new RequestLogger(new ScriptedSqlDatabase(), query_key_allowlist: ['page', 'access_token']);
  }

  public function testFalseDatabaseResultIsIsolatedWithSafeDiagnostic():void {
    $db = new ScriptedSqlDatabase();
    $db->executeResult = false;
    $events = [];
    $logger = new RequestLogger($db, diagnostic: static function(string $event) use (&$events):void { $events[] = $event; });
    self::assertFalse($logger->log(1, 'GET', '/ping?secret=value'));
    self::assertSame(['request_log_unavailable'], $events);
  }

  public function testStatsFalseResultThrowsStableFailureAndDiagnoses():void {
    $db = new ScriptedSqlDatabase();
    $db->oneResult = false;
    $events = [];
    $logger = new RequestLogger(
      $db,
      diagnostic: static function(string $event) use (&$events):void { $events[] = $event; }
    );
    try {
      $logger->getStats(1);
      self::fail('A failed statistics query was reported as an empty success.');
    } catch (RepositoryException $exception) {
      self::assertSame('request_log_stats', $exception->getOperation());
      self::assertSame(['request_log_unavailable'], $events);
      self::assertStringNotContainsString('SELECT', $exception->getMessage());
    }
  }

  public function testStatsThrowableIsMappedWithoutDriverDetail():void {
    $db = new ScriptedSqlDatabase();
    $db->fetchOneException = new \RuntimeException('driver-secret-detail');
    $events = [];
    $logger = new RequestLogger(
      $db,
      diagnostic: static function(string $event) use (&$events):void { $events[] = $event; }
    );
    try {
      $logger->getStats(1);
      self::fail('A throwing statistics query was reported as success.');
    } catch (RepositoryException $exception) {
      self::assertSame('request_log_stats', $exception->getOperation());
      self::assertSame(['request_log_unavailable'], $events);
      self::assertStringNotContainsString('driver-secret-detail', $exception->getMessage());
      self::assertNull($exception->getPrevious());
    }
  }
}
