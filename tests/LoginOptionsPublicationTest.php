<?php

declare(strict_types=1);

namespace Componenta\Auth\WebAuthn\Tests;

use Componenta\Auth\Session\Exception\PreAuthenticationLimitExceeded;
use Componenta\Auth\Session\Http\PreAuthenticationCookieTransport;
use Componenta\Auth\Session\Http\PreAuthenticationGrantPublisher;
use Componenta\Auth\Session\PreAuthenticationCredential;
use Componenta\Auth\Session\PreAuthenticationGrant;
use Componenta\Auth\Session\PreAuthenticationManagerInterface;
use Componenta\Auth\Session\PreAuthenticationRequestToken;
use Componenta\Auth\Session\PreAuthenticationTransaction;
use Componenta\Auth\WebAuthn\WebAuthnCeremony;
use Componenta\Auth\WebAuthn\WebAuthnCeremonyType;
use Componenta\Auth\WebAuthn\WebAuthnCodec;
use Componenta\Auth\WebAuthn\WebAuthnConfig;
use Componenta\Auth\WebAuthn\WebAuthnLoginOptionsHandler;
use Componenta\Auth\WebAuthn\WebAuthnService;
use Componenta\Auth\WebAuthn\WebAuthnStoreInterface;
use Componenta\Auth\WebAuthn\WebAuthnValidator;
use Componenta\Identity\UuidFactory;
use Nyholm\Psr7\Factory\Psr17Factory;
use Nyholm\Psr7\ServerRequest;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use Psr\Http\Message\ResponseFactoryInterface;
use Psr\Http\Message\ResponseInterface;
use Psr\Http\Message\StreamInterface;

final class LoginOptionsPublicationTest extends TestCase
{
    /** @return iterable<string, array{bool, int}> */
    public static function preAuthenticationLimits(): iterable
    {
        yield 'issuance rate limit' => [false, 429];
        yield 'storage capacity' => [true, 503];
    }

    #[DataProvider('preAuthenticationLimits')]
    public function testPreAuthenticationLimitResponse(bool $capacityExceeded, int $status): void
    {
        $manager = $this->createMock(PreAuthenticationManagerInterface::class);
        $manager->expects(self::once())->method('create')
            ->willThrowException(new PreAuthenticationLimitExceeded(17, $capacityExceeded));
        $manager->expects(self::never())->method('consume');

        $store = $this->createMock(WebAuthnStoreInterface::class);
        $store->expects(self::never())->method('createCeremony');
        $config = new WebAuthnConfig('example.com', 'Example', ['https://example.com']);
        $service = new WebAuthnService($config, $store, new WebAuthnCodec(), new WebAuthnValidator($config));
        $handler = new WebAuthnLoginOptionsHandler(
            $service,
            $manager,
            new PreAuthenticationGrantPublisher(new PreAuthenticationCookieTransport()),
            new Psr17Factory(),
        );

        $response = $handler->handle(new ServerRequest('POST', 'https://example.com/webauthn/options'));

        self::assertSame($status, $response->getStatusCode());
        self::assertSame('17', $response->getHeaderLine('Retry-After'));
        self::assertSame('no-store', $response->getHeaderLine('Cache-Control'));
        self::assertFalse($response->hasHeader('Set-Cookie'));
        self::assertFalse($response->hasHeader('X-Pre-Auth-Token'));
    }

    /** @return iterable<string, array{string}> */
    public static function publicationFailures(): iterable
    {
        foreach (['body-stalled', 'body-throwing', 'Content-Type', 'Cache-Control', 'Pragma', 'Set-Cookie', 'X-Pre-Auth-Token', 'cancel-failure'] as $stage) {
            yield $stage => [$stage];
        }
    }

    #[DataProvider('publicationFailures')]
    public function testPublicationFailureConsumesTheExactPreAuthenticationGrant(string $stage): void
    {
        $uuids = new UuidFactory();
        $now = new \DateTimeImmutable('2030-01-01T00:00:00Z');
        $grant = new PreAuthenticationGrant(
            new PreAuthenticationTransaction($uuids->generate(), $now, $now->modify('+300 seconds')),
            PreAuthenticationCredential::fromBytes(str_repeat('c', 32)),
            PreAuthenticationRequestToken::fromBytes(str_repeat('t', 32)),
        );
        $active = false;
        $manager = $this->createMock(PreAuthenticationManagerInterface::class);
        $manager->expects(self::once())->method('create')->willReturnCallback(
            static function () use ($grant, &$active): PreAuthenticationGrant {
                $active = true;
                return $grant;
            },
        );
        $manager->expects(self::once())->method('consume')
            ->with(self::identicalTo($grant->credential), self::identicalTo($grant->requestToken))
            ->willReturnCallback(static function () use ($grant, &$active): PreAuthenticationTransaction {
                $active = false;
                return $grant->transaction;
            });
        $manager->method('verify')->willReturnCallback(
            static function () use ($grant, &$active): ?PreAuthenticationTransaction {
                return $active ? $grant->transaction : null;
            },
        );
        $ceremony = new WebAuthnCeremony(
            $uuids->generate(), WebAuthnCeremonyType::Authentication, null, $grant->transaction->uuid,
            '{"challenge":"synthetic"}', $now, $now->modify('+300 seconds'),
        );
        $cleanupFailure = new \RuntimeException('Synthetic ceremony cancellation failed.');
        $store = $this->createMock(WebAuthnStoreInterface::class);
        $store->method('createCeremony')->willReturn($ceremony);
        $cancellation = $store->expects(self::once())->method('consumeCeremony')
            ->with(self::identicalTo($ceremony->uuid), WebAuthnCeremonyType::Authentication);
        if ($stage === 'cancel-failure') {
            $cancellation->willThrowException($cleanupFailure);
        } else {
            $cancellation->willReturn(true);
        }
        $config = new WebAuthnConfig('example.com', 'Example', ['https://example.com']);
        $service = new WebAuthnService($config, $store, new WebAuthnCodec(), new WebAuthnValidator($config));
        $failure = new \RuntimeException('Synthetic WebAuthn login publication failed.');
        $stream = $this->createStub(StreamInterface::class);
        $stream->method('isWritable')->willReturn(true);
        $stream->method('write')->willReturnCallback(
            static function (string $bytes) use ($stage, $failure): int {
                if ($stage === 'body-stalled' || $stage === 'cancel-failure') return 0;
                if ($stage === 'body-throwing') throw $failure;
                return strlen($bytes);
            },
        );
        $response = $this->createStub(ResponseInterface::class);
        $response->method('getBody')->willReturn($stream);
        $response->method('getHeader')->willReturn([]);
        $response->method('withoutHeader')->willReturn($response);
        foreach (['withHeader', 'withAddedHeader'] as $method) {
            $response->method($method)->willReturnCallback(
                static function (string $name, mixed $value) use ($stage, $failure, $response): ResponseInterface {
                    if ($name === $stage) throw $failure;
                    return $response;
                },
            );
        }
        $responses = $this->createStub(ResponseFactoryInterface::class);
        $responses->method('createResponse')->willReturn($response);
        $handler = new WebAuthnLoginOptionsHandler(
            $service, $manager,
            new PreAuthenticationGrantPublisher(new PreAuthenticationCookieTransport()),
            $responses,
        );
        $observed = null;

        try {
            $handler->handle(new ServerRequest('POST', 'https://example.com/webauthn/options'));
        } catch (\RuntimeException $exception) {
            $observed = $exception;
        }

        self::assertInstanceOf(\RuntimeException::class, $observed);
        if ($stage === 'cancel-failure') {
            self::assertSame($cleanupFailure, $observed);
        } elseif (str_starts_with($stage, 'body-')) {
            self::assertSame('Could not write a complete authentication response.', $observed->getMessage());
            self::assertNull($observed->getPrevious());
        } elseif ($stage === 'Set-Cookie') {
            self::assertInstanceOf(\Componenta\Auth\Http\Exception\TransportException::class, $observed);
            self::assertSame('Could not publish authentication cookie.', $observed->getMessage());
            self::assertNull($observed->getPrevious());
        } elseif ($stage === 'X-Pre-Auth-Token') {
            self::assertInstanceOf(\Componenta\Auth\Http\Exception\TransportException::class, $observed);
            self::assertSame('Could not publish pre-authentication request token.', $observed->getMessage());
            self::assertNull($observed->getPrevious());
        } else {
            self::assertInstanceOf(\Componenta\Auth\Http\Exception\TransportException::class, $observed);
            self::assertSame('Could not apply authentication response headers.', $observed->getMessage());
            self::assertNull($observed->getPrevious());
        }
        self::assertNull(
            $manager->verify($grant->credential, $grant->requestToken),
            'The unpublished pre-authentication transaction must be consumed.',
        );
    }
}
