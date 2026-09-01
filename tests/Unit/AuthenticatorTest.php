<?php

declare(strict_types=1);

namespace TimeFrontiers\Auth\Tests\Unit;

use PHPUnit\Framework\TestCase;
use TimeFrontiers\Auth\{Authenticator, Config, Verifier};
use TimeFrontiers\Auth\Client\Signer;
use TimeFrontiers\Auth\Entity\{App, AuthenticationRecord};
use TimeFrontiers\Auth\Exception\{
  InsecureTransportException,
  InvalidRequestException,
  InvalidSignatureException,
  RateLimitExceededException,
  ReplayAttackException
};
use TimeFrontiers\Auth\Nonce\NonceStoreResult;
use TimeFrontiers\Auth\Request\{RequestContext, RequestContextResolverInterface};
use TimeFrontiers\Auth\Tests\Support\{
  FakeAppRepository,
  FakeNonceStore,
  FakeRateLimiter,
  FakeSecretResolver,
  FixedClock,
  RecordingLogger
};

final class AuthenticatorTest extends TestCase {

  public function testLockedSequenceSucceedsAndLaterFailureClearsReusableState():void {
    [$authenticator, $context, $logger] = $this->system();
    self::assertSame(1, $authenticator->authenticate(context: $context)->getId());
    self::assertTrue($authenticator->isAuthenticated());

    $bad_headers = $context->headers;
    $bad_headers['X-Signature'] = \str_repeat('0', 64);
    $bad = new RequestContext($bad_headers, '', 'GET', '/v1/ping?q=one', 'https', '192.0.2.8', '192.0.2.8', null);
    try {
      $authenticator->authenticate(context: $bad);
      self::fail('Invalid signature was accepted.');
    } catch (InvalidSignatureException) {
      self::assertFalse($authenticator->isAuthenticated());
      self::assertNull($authenticator->getApp());
    }
    self::assertSame(['AUTHENTICATED', 'INVALID_SIGNATURE'], \array_column($logger->events, 1));
  }

  public function testPublicSelectorAuthenticatesWithoutExposingDatabaseId():void {
    [$authenticator, $context, $_logger, $repository] = $this->system();
    $headers = $context->headers;
    unset($headers['X-App-Id']);
    $headers['X-App-Selector'] = '1234';
    $headers['X-Signature'] = Signer::sign(
      'test-secret',
      '1234',
      'GET',
      '/v1/ping?q=one',
      1700000000,
      '00112233445566778899aabbccddeeff'
    );

    $selected = new RequestContext(
      $headers, '', 'GET', '/v1/ping?q=one', 'https', '192.0.2.8', '192.0.2.8', null
    );

    self::assertSame(1, $authenticator->authenticate(context: $selected)->getId());
    self::assertSame(1, $repository->calls);
    self::assertSame('name', $repository->lookupType);
    self::assertSame('1234', $repository->lookupValue);
  }

  public function testHttpsIsEnforcedBeforeCredentialLookup():void {
    [$authenticator, $context, $logger, $repository] = $this->system();
    $insecure = new RequestContext(
      $context->headers, '', 'GET', '/v1/ping?q=one', 'http', '192.0.2.8', '192.0.2.8', null
    );
    try {
      $authenticator->authenticate(context: $insecure);
      self::fail('HTTP authentication was accepted.');
    } catch (InsecureTransportException) {
      self::assertSame(0, $repository->calls);
      self::assertSame([[null, 'HTTPS_REQUIRED', 400]], $logger->events);
    }
  }

  public function testDuplicateNonceIsReplayButOutageIsNot():void {
    [$authenticator, $context, $_logger, $_repository, $nonce] = $this->system();
    $nonce->result = NonceStoreResult::DUPLICATE;
    $this->expectException(ReplayAttackException::class);
    $authenticator->authenticate(context: $context);
  }

  public function testLegacyRequestWithoutOptionalPublicKeyStillAuthenticates():void {
    [$authenticator, $context, $_logger, $repository] = $this->system();
    $headers = $context->headers;
    unset($headers['X-Public-Key']);
    $headers['X-App-Id'] = '1234';
    $headers['X-Signature'] = Signer::sign(
      'test-secret',
      '1234',
      'GET',
      '/v1/ping?q=one',
      1700000000,
      '00112233445566778899aabbccddeeff'
    );
    $legacy = new RequestContext(
      $headers, '', 'GET', '/v1/ping?q=one', 'https', '192.0.2.8', '192.0.2.8', null
    );
    self::assertSame(1, $authenticator->authenticate(context: $legacy)->getId());
    self::assertSame('id', $repository->lookupType);
    self::assertSame(1234, $repository->lookupValue);
  }

  public function testOptionalPublicKeyMismatchFailsBeforeRateAndNonce():void {
    [$authenticator, $context] = $this->system();
    $headers = $context->headers;
    $headers['X-Public-Key'] = 'pk_wrong';
    $mismatch = new RequestContext(
      $headers, '', 'GET', '/v1/ping?q=one', 'https', '192.0.2.8', '192.0.2.8', null
    );
    $this->expectException(\TimeFrontiers\Auth\Exception\InvalidAppException::class);
    $authenticator->authenticate(context: $mismatch);
  }

  public function testExplicitContextCannotBypassBodyLimitAndFailureIsAudited():void {
    [$authenticator, $context, $logger, $repository] = $this->system(['max_body_bytes' => 0]);
    $body = 'x';
    $headers = Signer::generateHeaders(
      new \TimeFrontiers\Auth\Client\Credentials('1', 'pk_test', 'test-secret'),
      'POST', '/v1/ping', $body, (new FixedClock())->now(), '00112233445566778899aabbccddeeff'
    );
    $oversized = new RequestContext(
      $headers, $body, 'POST', '/v1/ping', 'https', '192.0.2.8', '192.0.2.8', null
    );

    try {
      $authenticator->authenticate(context: $oversized);
      self::fail('An explicit oversized request context was accepted.');
    } catch (InvalidRequestException) {
      self::assertSame(0, $repository->calls);
      self::assertSame([[null, 'INVALID_REQUEST', 400]], $logger->events);
    }
  }

  public function testResolverFailureUsesMinimalSafeAuditedContext():void {
    $resolver = new class implements RequestContextResolverInterface {
      public function resolve(
        #[\SensitiveParameter] ?array $headers = null,
        #[\SensitiveParameter] ?string $body = null,
        ?string $method = null,
        #[\SensitiveParameter] ?string $request_target = null,
        ?array $server = null
      ):RequestContext {
        throw new \RuntimeException('proxy resolver detail that must not escape');
      }
    };
    [$authenticator, $_context, $logger, $repository] = $this->system(request_resolver: $resolver);

    try {
      $authenticator->authenticate([], 'secret-body', 'POST', '/reset/path-secret?token=query-secret');
      self::fail('A resolver failure was accepted.');
    } catch (InvalidRequestException) {
      self::assertSame(0, $repository->calls);
      self::assertSame([[null, 'INVALID_REQUEST', 400]], $logger->events);
      self::assertSame([], $logger->contexts[0]->headers);
      self::assertSame('', $logger->contexts[0]->body);
      self::assertSame('/', $logger->contexts[0]->requestTarget);
      self::assertNull($logger->contexts[0]->userAgent);
    }
  }

  public function testHeaderAndTargetFailuresAreAuditedBeforeAppLookup():void {
    [$header_authenticator, $context, $header_logger, $header_repository] = $this->system();
    $bad_headers = $context->headers;
    $bad_headers['X-Signature'] = \str_repeat('a', 5000);
    $bad_header_context = new RequestContext(
      $bad_headers, '', 'GET', '/v1/ping', 'https', '192.0.2.8', '192.0.2.8', null
    );
    try {
      $header_authenticator->authenticate(context: $bad_header_context);
      self::fail('Oversized authentication headers were accepted.');
    } catch (InvalidRequestException) {
      self::assertSame(0, $header_repository->calls);
      self::assertSame([[null, 'INVALID_REQUEST', 400]], $header_logger->events);
    }

    [$target_authenticator, $valid, $target_logger, $target_repository] = $this->system();
    $bad_target_context = new RequestContext(
      $valid->headers, '', 'GET', 'https://example.test/path', 'https', '192.0.2.8', '192.0.2.8', null
    );
    try {
      $target_authenticator->authenticate(context: $bad_target_context);
      self::fail('An absolute request target was accepted.');
    } catch (InvalidRequestException) {
      self::assertSame(0, $target_repository->calls);
      self::assertSame([[null, 'INVALID_REQUEST', 400]], $target_logger->events);
    }
  }

  public function testRateLimitRetryMetadataUsesInjectedClock():void {
    [$authenticator, $context, $_logger, $_repository, $_nonce, $rate] = $this->system();
    $rate->allowed = false;
    try {
      $authenticator->authenticate(context: $context);
      self::fail('A denied rate-limit result was accepted.');
    } catch (RateLimitExceededException $exception) {
      self::assertSame(3600, $exception->getRetryAfter());
    }
  }

  /** @param array<string, mixed> $config_options */
  /** @return array{Authenticator, RequestContext, RecordingLogger, FakeAppRepository, FakeNonceStore, FakeRateLimiter} */
  private function system(
    array $config_options = [],
    ?RequestContextResolverInterface $request_resolver = null
  ):array {
    $config = new Config($config_options);
    $clock = new FixedClock();
    $app = new App(AppTest::row(['allowed_ips' => '["192.0.2.0/24"]']));
    $record = new AuthenticationRecord($app, ['legacy_secret_key' => 'test-secret']);
    $repository = new FakeAppRepository($record);
    $nonce = new FakeNonceStore();
    $rate = new FakeRateLimiter();
    $logger = new RecordingLogger();
    $resolver = new FakeSecretResolver(['test-secret']);
    $headers = Signer::generateHeaders(
      new \TimeFrontiers\Auth\Client\Credentials('1', 'pk_test', 'test-secret'),
      'GET', '/v1/ping?q=one', '', $clock->now(), '00112233445566778899aabbccddeeff'
    );
    $context = new RequestContext(
      $headers, '', 'GET', '/v1/ping?q=one', 'https', '192.0.2.8', '192.0.2.8', null
    );
    return [
      new Authenticator(
        $config, new Verifier($config, $clock), $nonce, $repository, $logger,
        request_resolver: $request_resolver,
        rate_limiter: $rate,
        secret_resolver: $resolver,
        clock: $clock
      ),
      $context, $logger, $repository, $nonce, $rate,
    ];
  }
}
