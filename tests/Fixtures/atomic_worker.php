<?php

declare(strict_types=1);

require \dirname(__DIR__, 2) . '/vendor/autoload.php';

use TimeFrontiers\SQLDatabase;
use TimeFrontiers\Auth\Nonce\DatabaseNonceStore;
use TimeFrontiers\Auth\RateLimit\DatabaseRateLimiter;

$mode = $argv[1] ?? '';
$driver = $argv[2] ?? '';
$app_id = (int) ($argv[3] ?? 0);
$host = (string) \getenv('API_AUTH_TEST_HOST');
$port = (int) \getenv('API_AUTH_TEST_PORT');
$database_name = (string) \getenv('API_AUTH_TEST_DATABASE');
$user = (string) \getenv('API_AUTH_TEST_USER');
$password = (string) \getenv('API_AUTH_TEST_PASSWORD');
$database = $driver === 'pdo'
  ? SQLDatabase::pdo('mysql', $host, $port, $database_name, $user, $password)
  : new SQLDatabase($host, $user, $password, $database_name, true, (string) $port);

if ($mode === 'rate') {
  $result = (new DatabaseRateLimiter($database, 3600))->consume($app_id, 100);
  echo \json_encode(['allowed' => $result->allowed, 'count' => $result->count], \JSON_THROW_ON_ERROR);
  exit(0);
}

if ($mode === 'nonce') {
  $result = (new DatabaseNonceStore($database))->consume(
    'ffeeddccbbaa99887766554433221100',
    $app_id,
    300
  );
  echo \json_encode(['result' => $result->value], \JSON_THROW_ON_ERROR);
  exit(0);
}

exit(2);
