<?php

declare(strict_types=1);

namespace TimeFrontiers\Auth\Tests\Unit;

use PHPUnit\Framework\TestCase;
use TimeFrontiers\Auth\Entity\Developer;
use TimeFrontiers\Auth\Exception\RepositoryException;
use TimeFrontiers\Auth\Repository\{AppRepository, DeveloperRepository};
use TimeFrontiers\Auth\Tests\Support\ScriptedSqlDatabase;

final class RepositoryTest extends TestCase {

  public function testNormalAppProjectionNeverSelectsSecrets():void {
    $db = new ScriptedSqlDatabase();
    $db->oneResult = AppTest::row();
    $app = (new AppRepository($db))->findById(1);
    self::assertNotNull($app);
    self::assertStringNotContainsString('secret', \strtolower($db->queries[0][0]));
  }

  public function testDatabaseFailureIsNotMisreportedAsNoRow():void {
    $db = new ScriptedSqlDatabase();
    $db->oneResult = false;
    $db->errorCode = 2006;
    $this->expectException(RepositoryException::class);
    (new AppRepository($db))->findById(1);
  }

  public function testDeveloperWriteChecksImmediateFalseResult():void {
    $db = new ScriptedSqlDatabase();
    $db->executeResult = false;
    $this->expectException(RepositoryException::class);
    (new DeveloperRepository($db))->create([
      'code' => '34112345678', 'email' => 'dev@example.test', 'name' => 'Dev', 'surname' => 'User',
    ]);
  }

  public function testRepositoryIdentifiersAreStrict():void {
    $this->expectException(\InvalidArgumentException::class);
    new AppRepository(new ScriptedSqlDatabase(), 'apps` JOIN secrets');
  }

  public function testCompatibilityCreateCannotDiscardAGeneratedSecret():void {
    $this->expectException(\LogicException::class);
    (new AppRepository(new ScriptedSqlDatabase()))->create([
      'developer_id' => 1, 'name' => 'test-app', 'title' => 'Test App',
    ]);
  }

  public function testLegacyDeveloperCodesRemainReadableButCannotBeCreated():void {
    $db = new ScriptedSqlDatabase();
    $db->oneResult = [
      'id' => 1,
      'code' => '03112345678',
      'status' => Developer::STATUS_ACTIVE,
      'email' => 'legacy@example.test',
      'name' => 'Legacy',
      'surname' => 'Developer',
      '_is_system' => 0,
      '_created' => '2026-01-01 00:00:00',
      '_updated' => '2026-01-01 00:00:00',
    ];
    $repository = new DeveloperRepository($db);
    self::assertSame('03112345678', $repository->findByCode('03112345678')?->getCode());

    try {
      $repository->create([
        'code' => '03187654321',
        'email' => 'new@example.test',
        'name' => 'New',
        'surname' => 'Developer',
      ]);
      self::fail('A new legacy-prefix developer code was accepted.');
    } catch (\InvalidArgumentException) {
      self::assertTrue(Developer::isCurrentCode(Developer::generateCode()));
    }
  }
}
