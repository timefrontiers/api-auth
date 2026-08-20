<?php

declare(strict_types=1);

namespace TimeFrontiers\Auth\Entity;

use DateTimeImmutable;
use TimeFrontiers\Auth\Network\IpMatcher;

/** Secret-free application projection safe for normal reads and serialization. */
class App implements \JsonSerializable {

  public const STATUS_PENDING = 'pending';
  public const STATUS_ACTIVE = 'active';
  public const STATUS_SUSPENDED = 'suspended';
  public const STATUS_REVOKED = 'revoked';
  public const STATUSES = [self::STATUS_PENDING, self::STATUS_ACTIVE, self::STATUS_SUSPENDED, self::STATUS_REVOKED];

  protected int $id;
  protected int $developer_id;
  protected string $name;
  protected string $title;
  protected ?string $description;
  protected ?string $domain;
  protected ?string $webhook_url;
  protected string $public_key;
  protected string $status;
  protected int $rate_limit;
  protected int $request_ttl;
  /** @var list<string>|null */
  protected ?array $allowed_ips;
  /** @var array<string, mixed>|null */
  protected ?array $metadata;
  protected DateTimeImmutable $_created;
  protected DateTimeImmutable $_updated;
  protected ?string $_developer_status;
  protected bool $_is_system_developer;

  /** @param array<string, mixed> $data */
  public function __construct(array $data) {
    $this->id = self::positiveInt($data['id'] ?? null, 'id');
    $this->developer_id = self::positiveInt($data['developer_id'] ?? null, 'developer_id');
    $this->name = self::requiredString($data['name'] ?? null, 'name', 128);
    $this->title = self::requiredString($data['title'] ?? null, 'title', 255);
    $this->description = self::nullableString($data['description'] ?? null);
    $this->domain = self::nullableString($data['domain'] ?? null);
    $this->webhook_url = self::nullableString($data['webhook_url'] ?? null);
    $this->public_key = self::requiredString($data['public_key'] ?? null, 'public_key', 128);
    $this->status = (string) ($data['status'] ?? self::STATUS_PENDING);
    if (!\in_array($this->status, self::STATUSES, true)) {
      throw new \InvalidArgumentException('Invalid application status.');
    }
    $this->rate_limit = self::positiveInt($data['rate_limit'] ?? null, 'rate_limit');
    $this->request_ttl = self::positiveInt($data['request_ttl'] ?? null, 'request_ttl');
    $this->allowed_ips = self::decodeAllowedIps($data['allowed_ips'] ?? null);
    $this->metadata = self::decodeMetadata($data['metadata'] ?? null);
    $this->_created = self::date($data['_created'] ?? null);
    $this->_updated = self::date($data['_updated'] ?? null);
    $this->_developer_status = isset($data['developer_status']) ? (string) $data['developer_status'] : null;
    $this->_is_system_developer = (bool) ($data['_is_system'] ?? false);
  }

  public function getId():int { return $this->id; }
  public function getDeveloperId():int { return $this->developer_id; }
  public function getName():string { return $this->name; }
  public function getTitle():string { return $this->title; }
  public function getDescription():?string { return $this->description; }
  public function getDomain():?string { return $this->domain; }
  public function getWebhookUrl():?string { return $this->webhook_url; }
  public function getPublicKey():string { return $this->public_key; }
  public function getStatus():string { return $this->status; }
  public function getRateLimit():int { return $this->rate_limit; }
  public function getRequestTtl():int { return $this->request_ttl; }
  /** @return list<string>|null */
  public function getAllowedIps():?array { return $this->allowed_ips; }
  /** @return array<string, mixed>|null */
  public function getMetadata():?array { return $this->metadata; }
  public function getCreated():DateTimeImmutable { return $this->_created; }
  public function getUpdated():DateTimeImmutable { return $this->_updated; }
  public function isActive():bool { return $this->status === self::STATUS_ACTIVE; }
  public function isPending():bool { return $this->status === self::STATUS_PENDING; }
  public function isSuspended():bool { return $this->status === self::STATUS_SUSPENDED; }
  public function isRevoked():bool { return $this->status === self::STATUS_REVOKED; }
  public function isSystemDeveloper():bool { return $this->_is_system_developer; }
  public function getDeveloperStatus():?string { return $this->_developer_status; }
  public function isDeveloperActive():bool { return $this->_developer_status === 'active'; }

  public function canAuthenticate(bool $allow_system_in_dev = false):bool {
    return $this->isActive()
      && $this->isDeveloperActive()
      && (!$this->_is_system_developer || $allow_system_in_dev);
  }

  public function isIpAllowed(string $ip):bool {
    if ($this->allowed_ips === null || $this->allowed_ips === []) {
      return true;
    }
    foreach ($this->allowed_ips as $range) {
      if (IpMatcher::contains($range, $ip)) {
        return true;
      }
    }
    return false;
  }

  /** @return array<string, mixed> */
  public function toArray():array {
    return [
      'id' => $this->id,
      'developer_id' => $this->developer_id,
      'name' => $this->name,
      'title' => $this->title,
      'description' => $this->description,
      'domain' => $this->domain,
      'webhook_url' => $this->webhook_url,
      'public_key' => $this->public_key,
      'status' => $this->status,
      'rate_limit' => $this->rate_limit,
      'request_ttl' => $this->request_ttl,
      'allowed_ips' => $this->allowed_ips,
      'metadata' => $this->metadata,
      '_created' => $this->_created->format('Y-m-d H:i:s'),
      '_updated' => $this->_updated->format('Y-m-d H:i:s'),
    ];
  }

  /** @return array<string, mixed> */
  public function jsonSerialize():array { return $this->toArray(); }
  public function __serialize():array { return $this->toArray(); }
  public function __debugInfo():array { return $this->toArray(); }

  private static function positiveInt(mixed $value, string $field):int {
    $parsed = \filter_var($value, \FILTER_VALIDATE_INT, ['options' => ['min_range' => 1]]);
    if (!\is_int($parsed)) {
      throw new \InvalidArgumentException("Invalid application {$field}.");
    }
    return $parsed;
  }

  private static function requiredString(mixed $value, string $field, int $max):string {
    if (!\is_string($value) || $value === '' || \strlen($value) > $max) {
      throw new \InvalidArgumentException("Invalid application {$field}.");
    }
    return $value;
  }

  private static function nullableString(mixed $value):?string {
    if ($value === null) {
      return null;
    }
    if (!\is_string($value)) {
      throw new \InvalidArgumentException('Invalid nullable application field.');
    }
    return $value;
  }

  /** @return list<string>|null */
  private static function decodeAllowedIps(mixed $value):?array {
    $decoded = self::decodeJson($value, 'allowed_ips');
    if ($decoded === null) {
      return null;
    }
    if (!\is_array($decoded) || !\array_is_list($decoded)) {
      throw new \InvalidArgumentException('Application allowed_ips must be a JSON list.');
    }
    $ranges = [];
    foreach ($decoded as $range) {
      if (!\is_string($range) || !IpMatcher::isValidRange($range)) {
        throw new \InvalidArgumentException('Application allowed_ips contains an invalid range.');
      }
      $ranges[] = $range;
    }
    return $ranges;
  }

  /** @return array<string, mixed>|null */
  private static function decodeMetadata(mixed $value):?array {
    $decoded = self::decodeJson($value, 'metadata');
    if ($decoded === null) {
      return null;
    }
    if (!\is_array($decoded)) {
      throw new \InvalidArgumentException('Application metadata must be a JSON object or array.');
    }
    return $decoded;
  }

  private static function decodeJson(mixed $value, string $field):mixed {
    if ($value === null) {
      return null;
    }
    if (!\is_string($value)) {
      return $value;
    }
    try {
      return \json_decode($value, true, 64, \JSON_THROW_ON_ERROR);
    } catch (\JsonException) {
      throw new \InvalidArgumentException("Application {$field} contains malformed JSON.");
    }
  }

  private static function date(mixed $value):DateTimeImmutable {
    if ($value instanceof DateTimeImmutable) {
      return $value;
    }
    return new DateTimeImmutable(\is_string($value) ? $value : 'now');
  }
}
