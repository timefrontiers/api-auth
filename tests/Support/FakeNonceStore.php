<?php

declare(strict_types=1);

namespace TimeFrontiers\Auth\Tests\Support;

use TimeFrontiers\Auth\Nonce\{NonceStoreInterface, NonceStoreResult};

final class FakeNonceStore implements NonceStoreInterface {
  public NonceStoreResult $result = NonceStoreResult::STORED;
  public function consume(string $nonce, int $app_id, int $ttl):NonceStoreResult { return $this->result; }
  public function storeIfNotExists(string $nonce, int $app_id, int $ttl):bool { return $this->result === NonceStoreResult::STORED; }
  public function exists(string $nonce, int $app_id):bool { return $this->result === NonceStoreResult::DUPLICATE; }
  public function cleanup():int { return 0; }
}
