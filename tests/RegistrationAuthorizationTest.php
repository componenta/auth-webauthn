<?php

declare(strict_types=1);

namespace Componenta\Auth\WebAuthn\Tests;

use Componenta\Auth\WebAuthn\WebAuthnCodec;
use Componenta\Auth\WebAuthn\WebAuthnConfig;
use Componenta\Auth\WebAuthn\WebAuthnRegistrationCompleteHandler;
use Componenta\Auth\WebAuthn\WebAuthnRegistrationOptionsHandler;
use Componenta\Auth\WebAuthn\WebAuthnService;
use Componenta\Auth\WebAuthn\WebAuthnStoreInterface;
use Componenta\Auth\WebAuthn\WebAuthnValidator;
use Componenta\Identity\IdentityInterface;
use Componenta\Identity\UuidFactory;
use Componenta\Identity\UuidInterface;
use Nyholm\Psr7\Factory\Psr17Factory;
use Nyholm\Psr7\ServerRequest;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

final class RegistrationAuthorizationTest extends TestCase
{
    /** @return iterable<string, array{string, int}> */
    public static function deniedRequests(): iterable
    {
        yield 'GET cannot register credentials' => ['GET', 405];
        yield 'identity alone cannot register credentials' => ['POST', 401];
    }

    #[DataProvider('deniedRequests')]
    public function testOptionsRequireAuthorization(string $method, int $status): void
    {
        $store = $this->createMock(WebAuthnStoreInterface::class);
        $store->expects(self::never())->method('allCredentials');
        $handler = new WebAuthnRegistrationOptionsHandler($this->service($store), new Psr17Factory(), $this->factorManagement());
        $response = $handler->handle($this->request($method)->withParsedBody(['username' => 'user', 'display_name' => 'User']));
        self::assertSame($status, $response->getStatusCode());
    }

    #[DataProvider('deniedRequests')]
    public function testCompletionRequiresAuthorization(string $method, int $status): void
    {
        $store = $this->createMock(WebAuthnStoreInterface::class);
        $store->expects(self::never())->method('findCeremony');
        $handler = new WebAuthnRegistrationCompleteHandler($this->service($store), new Psr17Factory(), $this->factorManagement());
        $response = $handler->handle($this->request($method)->withParsedBody(['ceremony_id' => (new UuidFactory())->generate()->toString(), 'credential' => '{}']));
        self::assertSame($status, $response->getStatusCode());
    }

    /** @return iterable<string, array{string}> */
    public static function completionPreparationFailures(): iterable
    {
        yield 'response factory' => ['factory'];
        yield 'cache header' => ['Cache-Control'];
        yield 'pragma header' => ['Pragma'];
    }

    #[DataProvider('completionPreparationFailures')]
    public function testCompletionDoesNotEnterCeremonyWhenResponsePreparationFails(string $stage): void
    {
        $store = $this->createMock(WebAuthnStoreInterface::class);
        $store->expects(self::never())->method('findCeremony');
        $store->expects(self::never())->method('consumeCeremony');
        $store->expects(self::never())->method('insertCredential');
        $request = $this->request('POST');
        $identity = $request->getAttribute(IdentityInterface::class);
        self::assertInstanceOf(IdentityInterface::class, $identity);
        $clock = new \Componenta\Clock\FrozenClock('2030-01-01T00:00:00+00:00', 'UTC');
        $now = $clock->now();
        $session = new \Componenta\Auth\Session\AuthSession(
            (new UuidFactory())->generate(),
            $identity->uuid,
            new \Componenta\Auth\AuthenticationEvidence(['password']),
            1,
            $now,
            null,
            $now,
            $now->modify('+30 minutes'),
            $now->modify('+8 hours'),
        );
        $registry = $this->createStub(\Componenta\Auth\Session\AuthSessionRegistryInterface::class);
        $registry->method('find')->willReturn($session);
        $identities = $this->createStub(\Componenta\Identity\IdentityProviderInterface::class);
        $identities->method('findByUuid')->willReturn($identity);
        $guard = $this->createStub(\Componenta\Auth\AuthenticationGuardInterface::class);
        $guard->method('check')->willReturn(null);
        $key = str_repeat('k', 32);
        $factorManagement = new \Componenta\Auth\Session\Http\FactorManagementGuard(
            $registry,
            new \Componenta\Auth\AuthenticationAdmission($identities, $guard),
            new \Componenta\Auth\Session\AssuranceRequirement(['password'], maxAge: 300),
            $clock,
            new Psr17Factory(),
            $key,
        );
        $request = $request
            ->withAttribute(\Componenta\Auth\Session\AuthSession::class, $session)
            ->withHeader('Origin', 'https://example.com')
            ->withHeader('Content-Type', 'application/x-www-form-urlencoded')
            ->withHeader('X-CSRF-Token', (new \Componenta\Auth\Session\Http\Csrf\AuthSessionCsrfTokenManager($session, $key))->generate())
            ->withParsedBody([
                'ceremony_id' => (new UuidFactory())->generate()->toString(),
                'credential' => '{}',
            ]);

        $failure = new \RuntimeException('Synthetic registration response failure.');
        $responses = $this->createMock(\Psr\Http\Message\ResponseFactoryInterface::class);
        $factory = $responses->expects(self::once())->method('createResponse')->with(204);
        if ($stage === 'factory') {
            $factory->willThrowException($failure);
        } else {
            $staged = $this->createStub(\Psr\Http\Message\ResponseInterface::class);
            $staged->method('withHeader')->willReturnCallback(
                static function (string $name, mixed $value) use ($stage, $staged, $failure): \Psr\Http\Message\ResponseInterface {
                    if ($name === $stage) {
                        throw $failure;
                    }
                    return $staged;
                },
            );
            $factory->willReturn($staged);
        }

        try {
            (new WebAuthnRegistrationCompleteHandler($this->service($store), $responses, $factorManagement))->handle($request);
            self::fail('Response preparation failure must propagate before entering the ceremony.');
        } catch (\RuntimeException $observed) {
            if ($stage === 'factory') {
                self::assertSame($failure, $observed);
            } else {
                self::assertInstanceOf(\Componenta\Auth\Http\Exception\TransportException::class, $observed);
                self::assertSame('Could not apply authentication response headers.', $observed->getMessage());
                self::assertNull($observed->getPrevious());
            }
        }
    }

    private function service(WebAuthnStoreInterface $store): WebAuthnService
    {
        $config = new WebAuthnConfig('example.com', 'Example', ['https://example.com']);
        return new WebAuthnService($config, $store, new WebAuthnCodec(), new WebAuthnValidator($config));
    }

    private function request(string $method): ServerRequest
    {
        $identity = new class((new UuidFactory())->generate()) implements IdentityInterface {
            public function __construct(public readonly UuidInterface $uuid) {}
        };
        return (new ServerRequest($method, 'https://example.com/factors/webauthn'))->withAttribute(IdentityInterface::class, $identity);
    }
    private function factorManagement(): \Componenta\Auth\Session\Http\FactorManagementGuard
    {
        return new \Componenta\Auth\Session\Http\FactorManagementGuard(
            $this->createStub(\Componenta\Auth\Session\AuthSessionRegistryInterface::class),
            new \Componenta\Auth\AuthenticationAdmission(
                $this->createStub(\Componenta\Identity\IdentityProviderInterface::class),
                $this->createStub(\Componenta\Auth\AuthenticationGuardInterface::class),
            ),
            new \Componenta\Auth\Session\AssuranceRequirement(['password'], maxAge: 300),
            new \Componenta\Clock\FrozenClock('2030-01-01T00:00:00+00:00', 'UTC'),
            new Psr17Factory(),
            str_repeat('k', 32),
        );
    }

}
