<?php

declare(strict_types=1);

namespace TimeFrontiers\Auth\Entity;

use DateTimeImmutable;

/**
 * Developer entity representing an API consumer account.
 */
class Developer {

  public const PREFIX = '341';
  public const ALPHA_CODE = 'DEV';
  public const LEGACY_PREFIX = '031';

  public const STATUS_PENDING = 'pending';
  public const STATUS_ACTIVE = 'active';
  public const STATUS_SUSPENDED = 'suspended';
  public const STATUS_BANNED = 'banned';
  public const STATUSES = [
    self::STATUS_PENDING,
    self::STATUS_ACTIVE,
    self::STATUS_SUSPENDED,
    self::STATUS_BANNED,
  ];

  protected int $id;
  protected string $code;
  protected string $status;
  protected string $email;
  protected string $name;
  protected string $surname;
  protected bool $_is_system;
  protected DateTimeImmutable $_created;
  protected DateTimeImmutable $_updated;

  /** @param array<string, mixed> $data */
  public function __construct(array $data) {
    $this->id = (int) $data['id'];
    $code = (string) ($data['code'] ?? '');
    if (!self::isReadableCode($code)) {
      throw new \InvalidArgumentException('Invalid developer public code.');
    }
    $this->code = $code;
    $this->status = (string) ($data['status'] ?? self::STATUS_PENDING);
    if (!\in_array($this->status, self::STATUSES, true)) {
      throw new \InvalidArgumentException('Invalid developer status.');
    }
    $email = $data['email'] ?? null;
    if (!\is_string($email) || \strlen($email) > 255 || \filter_var($email, FILTER_VALIDATE_EMAIL) === false) {
      throw new \InvalidArgumentException('Invalid developer email.');
    }
    $this->email = $email;
    $this->name = self::namePart($data['name'] ?? null);
    $this->surname = self::namePart($data['surname'] ?? null);
    $this->_is_system = (bool) ($data['_is_system'] ?? false);
    $this->_created = ($data['_created'] ?? null) instanceof DateTimeImmutable
      ? $data['_created']
      : new DateTimeImmutable($data['_created'] ?? 'now');
    $this->_updated = ($data['_updated'] ?? null) instanceof DateTimeImmutable
      ? $data['_updated']
      : new DateTimeImmutable($data['_updated'] ?? 'now');
  }

  // === Getters ===

  public function getId():int {
    return $this->id;
  }

  public function getCode():string {
    return $this->code;
  }

  public function getStatus():string {
    return $this->status;
  }

  public function getEmail():string {
    return $this->email;
  }

  public function getName():string {
    return $this->name;
  }

  public function getSurname():string {
    return $this->surname;
  }

  public function getFullName():string {
    return \trim("{$this->name} {$this->surname}");
  }

  public function isSystem():bool {
    return $this->_is_system;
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

  public function isBanned():bool {
    return $this->status === self::STATUS_BANNED;
  }

  /**
   * Check if status can be changed.
   * Banned status is permanent.
   */
  public function canChangeStatus():bool {
    return !$this->isBanned();
  }

  /**
   * Generate a new developer code.
   */
  public static function generateCode():string {
    // PREFIX (3) + random digits (8-12)
    $random_length = \random_int(8, 12);
    $random_digits = '';
    for ($i = 0; $i < $random_length; $i++) {
      $random_digits .= (string) \random_int(0, 9);
    }
    return self::PREFIX . $random_digits;
  }

  public static function isReadableCode(string $code):bool {
    return \preg_match('/\A(?:341|031)[0-9]{8,12}\z/D', $code) === 1;
  }

  public static function isCurrentCode(string $code):bool {
    return \preg_match('/\A341[0-9]{8,12}\z/D', $code) === 1;
  }

  /**
   * Convert to array for serialization.
   */
  /** @return array<string, mixed> */
  public function toArray():array {
    return [
      'code' => $this->code,
      'status' => $this->status,
      'email' => $this->email,
      'name' => $this->name,
      'surname' => $this->surname,
      '_is_system' => $this->_is_system,
      '_created' => $this->_created->format('Y-m-d H:i:s'),
      '_updated' => $this->_updated->format('Y-m-d H:i:s'),
    ];
  }

  private static function namePart(mixed $value):string {
    if (!\is_string($value) || $value === '' || \strlen($value) > 64 || \preg_match('/[\x00-\x1F\x7F]/', $value)) {
      throw new \InvalidArgumentException('Invalid developer name.');
    }
    return $value;
  }
}
