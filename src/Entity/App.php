<?php

declare(strict_types=1);

namespace TimeFrontiers\Auth\Entity;

use DateTimeImmutable;
use TimeFrontiers\Auth\Client\Credentials;

/**
 * Application entity representing a registered API client.
 */
class App {

  public const STATUS_PENDING = 'pending';
  public const STATUS_ACTIVE = 'active';
  public const STATUS_SUSPENDED = 'suspended';
  public const STATUS_REVOKED = 'revoked';

  protected int $id;
  protected int $developer_id;
  protected string $name;
  protected string $title;
  protected ?string $description;
  protected ?string $domain;
  protected ?string $webhook_url;
  protected string $public_key;
  protected string $secret_key;
  protected string $status;
  protected int $rate_limit;
  protected int $request_ttl;
  protected ?array $allowed_ips;
  protected ?array $metadata;
  protected DateTimeImmutable $_created;
  protected DateTimeImmutable $_updated;

  // Developer info (loaded via join)
  protected ?string $_developer_status = null;
  protected bool $_is_system_developer = false;

  public function __construct(array $data) {
    $this->id = (int) $data['id'];
    $this->developer_id = (int) $data['developer_id'];
    $this->name = $data['name'];
    $this->title = $data['title'];
    $this->description = $data['description'] ?? null;
    $this->domain = $data['domain'] ?? null;
    $this->webhook_url = $data['webhook_url'] ?? null;
    $this->public_key = $data['public_key'];
    $this->secret_key = $data['secret_key'];
    $this->status = $data['status'] ?? self::STATUS_PENDING;
    $this->rate_limit = (int) ($data['rate_limit'] ?? 1000);
    $this->request_ttl = (int) ($data['request_ttl'] ?? 30);
    $this->allowed_ips = isset($data['allowed_ips'])
      ? (\is_string($data['allowed_ips']) ? \json_decode($data['allowed_ips'], true) : $data['allowed_ips'])
      : null;
    $this->metadata = isset($data['metadata'])
      ? (\is_string($data['metadata']) ? \json_decode($data['metadata'], true) : $data['metadata'])
      : null;
    $this->_created = $data['_created'] instanceof DateTimeImmutable
      ? $data['_created']
      : new DateTimeImmutable($data['_created'] ?? 'now');
    $this->_updated = $data['_updated'] instanceof DateTimeImmutable
      ? $data['_updated']
      : new DateTimeImmutable($data['_updated'] ?? 'now');

    // Developer info if loaded
    $this->_developer_status = $data['developer_status'] ?? null;
    $this->_is_system_developer = (bool) ($data['_is_system'] ?? false);
  }

  // === Getters ===

  public function getId():int {
    return $this->id;
  }

  public function getDeveloperId():int {
    return $this->developer_id;
  }

  public function getName():string {
    return $this->name;
  }

  public function getTitle():string {
    return $this->title;
  }

  public function getDescription():?string {
    return $this->description;
  }

  public function getDomain():?string {
    return $this->domain;
  }

  public function getWebhookUrl():?string {
    return $this->webhook_url;
  }

  public function getPublicKey():string {
    return $this->public_key;
  }

  public function getSecretKey():string {
    return $this->secret_key;
  }

  public function getStatus():string {
    return $this->status;
  }

  public function getRateLimit():int {
    return $this->rate_limit;
  }

  public function getRequestTtl():int {
    return $this->request_ttl;
  }

  public function getAllowedIps():?array {
    return $this->allowed_ips;
  }

  public function getMetadata():?array {
    return $this->metadata;
  }

  public function getCreated():DateTimeImmutable {
    return $this->_created;
  }

  public function getUpdated():DateTimeImmutable {
    return $this->_updated;
  }

  // === Status checks ===

  public function isActive():bool {
    return $this->status === self::STATUS_ACTIVE;
  }

  public function isPending():bool {
    return $this->status === self::STATUS_PENDING;
  }

  public function isSuspended():bool {
    return $this->status === self::STATUS_SUSPENDED;
  }

  public function isRevoked():bool {
    return $this->status === self::STATUS_REVOKED;
  }

  public function isSystemDeveloper():bool {
    return $this->_is_system_developer;
  }

  public function getDeveloperStatus():?string {
    return $this->_developer_status;
  }

  public function isDeveloperActive():bool {
    return $this->_developer_status === 'active';
  }

  /**
   * Check if this app can be used for authentication.
   */
  public function canAuthenticate(bool $allow_system_in_dev = false):bool {
    // Both app and developer must be active
    if (!$this->isActive() || !$this->isDeveloperActive()) {
      return false;
    }

    // System developers only allowed in dev mode
    if ($this->_is_system_developer && !$allow_system_in_dev) {
      return false;
    }

    return true;
  }

  /**
   * Check if an IP is allowed for this app.
   */
  public function isIpAllowed(string $ip):bool {
    // No whitelist = all IPs allowed
    if ($this->allowed_ips === null || empty($this->allowed_ips)) {
      return true;
    }

    return \in_array($ip, $this->allowed_ips, true);
  }

  /**
   * Get credentials for client-side use.
   */
  public function toCredentials():Credentials {
    return new Credentials(
      (string) $this->id,
      $this->public_key,
      $this->secret_key
    );
  }

  /**
   * Prevent secret key from appearing in logs.
   */
  public function __debugInfo():array {
    return [
      'id' => $this->id,
      'name' => $this->name,
      'status' => $this->status,
      'public_key' => $this->public_key,
      'secret_key' => '[REDACTED]',
    ];
  }
}
