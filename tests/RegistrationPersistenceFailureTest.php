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
use Componenta\Identity\UuidInterface;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use Webauthn\CredentialRecord;

final class RegistrationPersistenceFailureTest extends TestCase
{
    /** @return iterable<string, array{bool, array<string, mixed>, bool}> */
    public static function insertionOutcomes(): iterable
    {
        yield 'successful insertion' => [false, [], true];
        yield 'infrastructure failure' => [true, [], true];
        yield 'cross-origin without topOrigin' => [false, ['crossOrigin' => true], false];
        yield 'cross-origin with allowed origin' => [false, ['crossOrigin' => true, 'topOrigin' => 'https://example.com'], false];
        yield 'cross-origin with other origin' => [false, ['crossOrigin' => true, 'topOrigin' => 'https://other.example'], false];
        yield 'unexpected topOrigin' => [false, ['topOrigin' => 'https://example.com'], false];
    }

    /** @param array<string, mixed> $context */
    #[DataProvider('insertionOutcomes')]
    public function testRegistrationChecksEmbeddingContextBeforeConsumingProofAndPropagatesInsertionFailure(
        bool $fail,
        array $context,
        bool $allowed,
    ): void {
        $uuids = new UuidFactory();
        $subject = $uuids->generate();
        $id = $uuids->generate();
        $type = WebAuthnCeremonyType::Registration;
        $now = new \DateTimeImmutable('2030-01-01T00:00:00Z');
        $store = $this->createMock(WebAuthnStoreInterface::class);
        $store->expects(self::once())->method('allCredentials')->with($subject)->willReturn([]);
        $store->expects(self::once())->method('createCeremony')->willReturnCallback(
            static fn(WebAuthnCeremonyType $kind, ?UuidInterface $owner, ?UuidInterface $binding, string $options, int $ttl): WebAuthnCeremony =>
                new WebAuthnCeremony($id, $kind, $owner, $binding, $options, $now, $now->modify(sprintf('+%d seconds', $ttl))),
        );
        $config = new WebAuthnConfig('example.com', 'Example', ['https://example.com']);
        $codec = new WebAuthnCodec();
        $service = new WebAuthnService($config, $store, $codec, new WebAuthnValidator($config));
        $ceremony = $service->beginRegistration($subject, 'user', 'User');
        $lookup = $store->expects($allowed ? self::exactly(2) : self::once())->method('findCeremony')->with($id, $type);
        if ($allowed) {
            $lookup->willReturn($ceremony, null);
        } else {
            $lookup->willReturn($ceremony);
        }

        $consumed = false;
        $store->expects($allowed ? self::once() : self::never())->method('consumeCeremony')->with($id, $type)->willReturnCallback(
            static function () use (&$consumed): bool {
                $consumed = true;
                return true;
            },
        );

        $key = openssl_pkey_new(['private_key_type' => OPENSSL_KEYTYPE_EC, 'curve_name' => 'prime256v1']);
        self::assertInstanceOf(\OpenSSLAsymmetricKey::class, $key);
        $details = openssl_pkey_get_details($key);
        self::assertIsArray($details);
        $credentialId = random_bytes(32);
        $publicKey = hex2bin('a5010203262001215820')
            . str_pad($details['ec']['x'], 32, "\0", STR_PAD_LEFT)
            . hex2bin('225820')
            . str_pad($details['ec']['y'], 32, "\0", STR_PAD_LEFT);
        $authData = hash('sha256', 'example.com', true)
            . chr(0x45) // UP, UV, attested credential data
            . pack('N', 0)
            . str_repeat("\0", 16)
            . pack('n', strlen($credentialId))
            . $credentialId
            . $publicKey;
        // CBOR map: fmt="none", attStmt={}, authData=<byte string>.
        // The public key and challenge are generated independently of the service.
        self::assertLessThan(256, strlen($authData));
        $attestation = hex2bin('a363666d74646e6f6e656761747453746d74a068617574684461746158')
            . chr(strlen($authData)) . $authData;
        $options = $codec->decodeCreationOptions($ceremony->optionsJson);
        $clientData = json_encode([
            'type' => 'webauthn.create',
            'challenge' => self::base64url($options->challenge),
            'origin' => 'https://example.com',
            'crossOrigin' => false,
            ...$context,
        ], JSON_THROW_ON_ERROR);
        $credential = json_encode([
            'id' => self::base64url($credentialId),
            'rawId' => self::base64url($credentialId),
            'type' => 'public-key',
            'response' => [
                'clientDataJSON' => self::base64url($clientData),
                'attestationObject' => self::base64url($attestation),
                'transports' => ['internal'],
            ],
            'clientExtensionResults' => new \stdClass(),
        ], JSON_THROW_ON_ERROR);

        $failure = new \RuntimeException('Synthetic credential insertion failure.');
        $store->expects($allowed ? self::once() : self::never())->method('insertCredential')->with(
            $subject,
            self::callback(static fn(CredentialRecord $record): bool =>
                $record->userHandle === $subject->toString()
                && $record->publicKeyCredentialId === $credentialId
                && $record->counter === 0
            ),
        )->willReturnCallback(static function () use (&$consumed, $fail, $failure): void {
            self::assertTrue($consumed, 'A verified ceremony must be consumed before credential insertion.');
            if ($fail) {
                throw $failure;
            }
        });

        $accepted = null;
        $observed = null;
        try {
            $accepted = $service->completeRegistration($subject, $id, $credential, 'example.com');
        } catch (\RuntimeException $exception) {
            $observed = $exception;
        }

        if (!$allowed) {
            self::assertNull($observed);
            self::assertFalse($accepted);
            self::assertFalse($consumed);
            return;
        }

        if ($fail) {
            self::assertSame($failure, $observed);
            self::assertNull($accepted);
        } else {
            self::assertNull($observed);
            self::assertTrue($accepted);
        }
        self::assertTrue($consumed);
        self::assertFalse($service->completeRegistration($subject, $id, $credential, 'example.com'));
    }

    private static function base64url(string $bytes): string
    {
        return rtrim(strtr(base64_encode($bytes), '+/', '-_'), '=');
    }
}
