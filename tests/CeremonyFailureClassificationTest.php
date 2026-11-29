<?php

declare(strict_types=1);

namespace Componenta\Auth\WebAuthn\Tests;

use Componenta\Auth\WebAuthn\WebAuthnCeremony;
use Componenta\Auth\WebAuthn\WebAuthnCeremonyType;
use Componenta\Auth\WebAuthn\WebAuthnCodec;
use Componenta\Auth\WebAuthn\WebAuthnConfig;
use Componenta\Auth\WebAuthn\WebAuthnService;
use Componenta\Auth\WebAuthn\WebAuthnStoreInterface;
use Componenta\Auth\WebAuthn\WebAuthnValidator;
use Componenta\Identity\UuidFactory;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use Symfony\Component\Serializer\SerializerInterface;

final class CeremonyFailureClassificationTest extends TestCase
{
    /** @return iterable<string, array{bool}> */
    public static function operations(): iterable
    {
        yield 'registration' => [true];
        yield 'authentication' => [false];
    }

    #[DataProvider('operations')]
    public function testStoredOptionsFailurePropagatesWithoutConsumingCeremony(bool $registration): void
    {
        $uuids = new UuidFactory();
        $subject = $uuids->generate();
        $id = $uuids->generate();
        $type = $registration ? WebAuthnCeremonyType::Registration : WebAuthnCeremonyType::Authentication;
        $now = new \DateTimeImmutable('2030-01-01T00:00:00Z');
        $ceremony = new WebAuthnCeremony($id, $type, $subject, null, '{"stored":true}', $now, $now->modify('+5 minutes'));
        $store = $this->createMock(WebAuthnStoreInterface::class);
        $store->expects(self::once())->method('findCeremony')->with($id, $type)->willReturn($ceremony);
        $store->expects(self::never())->method('consumeCeremony');
        $store->expects(self::never())->method('insertCredential');
        $store->expects(self::never())->method('findCredential');
        $store->expects(self::never())->method('updateCredential');

        $failure = new \RuntimeException('Synthetic server-side options decoding failure.');
        $serializer = $this->createMock(SerializerInterface::class);
        $serializer->expects(self::once())->method('deserialize')->with(
            $ceremony->optionsJson,
            $registration ? \Webauthn\PublicKeyCredentialCreationOptions::class : \Webauthn\PublicKeyCredentialRequestOptions::class,
            'json',
        )->willThrowException($failure);
        $config = new WebAuthnConfig('example.com', 'Example', ['https://example.com']);
        $service = new WebAuthnService($config, $store, new WebAuthnCodec($serializer), new WebAuthnValidator($config));

        $this->expectExceptionObject($failure);
        if ($registration) {
            $service->completeRegistration($subject, $id, '{}', 'example.com');
        } else {
            $service->validateAuthentication($id, '{}', 'example.com');
        }
    }

    #[DataProvider('operations')]
    public function testMalformedBrowserInputRemainsADenialWithoutConsumingCeremony(bool $registration): void
    {
        $uuids = new UuidFactory();
        $subject = $uuids->generate();
        $id = $uuids->generate();
        $type = $registration ? WebAuthnCeremonyType::Registration : WebAuthnCeremonyType::Authentication;
        $now = new \DateTimeImmutable('2030-01-01T00:00:00Z');
        $codec = new WebAuthnCodec();
        $config = new WebAuthnConfig('example.com', 'Example', ['https://example.com']);
        $options = $registration
            ? $codec->encodeCreationOptions(\Webauthn\PublicKeyCredentialCreationOptions::create(
                rp: \Webauthn\PublicKeyCredentialRpEntity::create('Example', 'example.com'),
                user: \Webauthn\PublicKeyCredentialUserEntity::create('user', $subject->toString(), 'User'),
                challenge: random_bytes(32),
                pubKeyCredParams: [\Webauthn\PublicKeyCredentialParameters::createPk(-7)],
            ))
            : $codec->encodeRequestOptions(\Webauthn\PublicKeyCredentialRequestOptions::create(
                challenge: random_bytes(32),
                rpId: 'example.com',
            ));
        $ceremony = new WebAuthnCeremony($id, $type, $subject, null, $options, $now, $now->modify('+5 minutes'));
        $store = $this->createMock(WebAuthnStoreInterface::class);
        $store->expects(self::once())->method('findCeremony')->with($id, $type)->willReturn($ceremony);
        $store->expects(self::never())->method('consumeCeremony');
        $store->expects(self::never())->method('insertCredential');
        $store->expects(self::never())->method('findCredential');
        $store->expects(self::never())->method('updateCredential');
        $service = new WebAuthnService($config, $store, $codec, new WebAuthnValidator($config));

        if ($registration) {
            self::assertFalse($service->completeRegistration($subject, $id, '{invalid', 'example.com'));
        } else {
            self::assertNull($service->validateAuthentication($id, '{invalid', 'example.com'));
        }
    }
}
