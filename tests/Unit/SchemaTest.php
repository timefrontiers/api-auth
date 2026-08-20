<?php

declare(strict_types=1);

namespace TimeFrontiers\Auth\Tests\Unit;

use PHPUnit\Framework\TestCase;

final class SchemaTest extends TestCase {

  public function testFreshSchemaAndMigrationCarrySecurityStructures():void {
    $schema = \file_get_contents(__DIR__ . '/../../database/schema.sql');
    $historical = \file_get_contents(__DIR__ . '/../../database/1.0/schema.sql');
    $migration = \file_get_contents(__DIR__ . '/../../database/migrations/1.1.0.sql');
    self::assertIsString($schema);
    self::assertIsString($historical);
    self::assertIsString($migration);
    foreach (['current_secret_ciphertext', 'auth_rate_limits', 'uk_nonces_app_hash', 'reason_code', 'query_keys'] as $needle) {
      self::assertStringContainsString($needle, $schema);
      self::assertStringContainsString($needle, $migration);
    }
    self::assertDoesNotMatchRegularExpression('/ADD\s+COLUMN\s+IF\s+NOT\s+EXISTS/i', $migration);
    self::assertStringNotContainsString('DELIMITER', $schema);
    self::assertStringContainsString("SET `route` = ''/[REDACTED]''", $migration);

    $tagged_snapshot = \rtrim($historical, "\r\n");
    $git_blob = \sha1('blob ' . \strlen($tagged_snapshot) . "\0" . $tagged_snapshot);
    self::assertSame(
      '5cbf41dff29fca4f80649a227f7c6a242c3ce51e',
      $git_blob,
      'database/1.0/schema.sql must remain the exact v1.0.3 schema snapshot.'
    );
  }
}
