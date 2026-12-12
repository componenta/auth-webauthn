<?php

declare(strict_types=1);

namespace Componenta\Auth\WebAuthn\Tests;

use Componenta\Auth\WebAuthn\DatabaseWebAuthnStore;
use Componenta\Auth\WebAuthn\Tests\Support\SqliteDatabaseFixture;
use Componenta\Auth\WebAuthn\WebAuthnCeremonyType;
use Componenta\Auth\WebAuthn\WebAuthnCodec;
use Componenta\Clock\FrozenClock;
use Componenta\Identity\Uuid;
use Componenta\Identity\UuidFactory;
use PHPUnit\Framework\Attributes\TestWith;
use PHPUnit\Framework\TestCase;
use Symfony\Component\Uid\Uuid as SymfonyUuid;
use Webauthn\CredentialRecord;
use Webauthn\TrustPath\EmptyTrustPath;

final class DatabaseWebAuthnStoreTest extends TestCase
{
    #[TestWith(['', 'credentials'])]
    #[TestWith(['_ceremonies', 'tenant.credentials'])]
    public function testRejectsInvalidNamesForEitherTable(string $ceremonies, string $credentials): void
    {
        self::requireSqlite();
        $database = SqliteDatabaseFixture::create();
        $clock = new FrozenClock('2030-01-01T00:00:00Z', 'UTC');

        $this->expectException(\InvalidArgumentException::class);
        $this->expectExceptionMessage('WebAuthn table name is invalid.');

        new DatabaseWebAuthnStore($database, $clock, new UuidFactory(), new WebAuthnCodec(), $ceremonies, $credentials);
    }

    public function testCleanupBatchesUsedAndExpiredCeremoniesAndKeepsActiveCeremonies(): void
    {
        self::requireSqlite();
        $clock = new FrozenClock('2030-01-01T00:00:00+00:00', 'UTC');
        $store = new DatabaseWebAuthnStore(
            SqliteDatabaseFixture::create(),
            $clock,
            new UuidFactory(),
            new WebAuthnCodec(),
        );
        $type = WebAuthnCeremonyType::Authentication;
        $store->createCeremony($type, null, null, '{}', 30);
        $used = $store->createCeremony($type, null, null, '{}', 300);
        $active = $store->createCeremony($type, null, null, '{}', 300);
        self::assertTrue($store->consumeCeremony($used->uuid, $type));
        $clock->advance('+30 seconds');

        self::assertSame(1, $store->cleanupCeremonies(limit: 1));
        self::assertSame(1, $store->cleanupCeremonies(limit: 1));
        self::assertSame(0, $store->cleanupCeremonies());
        self::assertNotNull($store->findCeremony($active->uuid, $type));
    }

    public function testCeremonyIsSingleUse(): void
    {
        self::requireSqlite();
        $store = self::store();
        $subject = Uuid::fromString(
            '018f6d5d-3f7a-7a9b-8c2f-123456789abc',
        );
        $binding = Uuid::fromString(
            '018f6d5d-3f7a-7a9b-8c2f-123456789abd',
        );
        $ceremony = $store->createCeremony(
            WebAuthnCeremonyType::Authentication,
            $subject,
            $binding,
            '{"challenge":"test"}',
            300,
        );

        self::assertNotNull($ceremony->bindingId);
        self::assertTrue($ceremony->bindingId->equals($binding));

        $stored = $store->findCeremony(
            $ceremony->uuid,
            WebAuthnCeremonyType::Authentication,
        );
        self::assertNotNull($stored);
        self::assertNotNull($stored->bindingId);
        self::assertTrue($stored->bindingId->equals($binding));
        self::assertTrue($store->consumeCeremony(
            $ceremony->uuid,
            WebAuthnCeremonyType::Authentication,
        ));
        self::assertFalse($store->consumeCeremony(
            $ceremony->uuid,
            WebAuthnCeremonyType::Authentication,
        ));
        self::assertNull($store->findCeremony(
            $ceremony->uuid,
            WebAuthnCeremonyType::Authentication,
        ));
    }

    public function testCredentialUpdateUsesCounterCas(): void
    {
        self::requireSqlite();
        $store = self::store();
        $subject = Uuid::fromString(
            '018f6d5d-3f7a-7a9b-8c2f-123456789abc',
        );
        $record = self::record($subject->toString(), 1);

        $store->insertCredential($subject, $record);

        $loaded = $store->findCredential(
            $record->publicKeyCredentialId,
        );
        self::assertNotNull($loaded);
        self::assertSame(1, $loaded->record->counter);

        $updated = self::record($subject->toString(), 2);

        self::assertTrue(
            $store->updateCredential($subject, $updated, 1),
        );
        self::assertFalse(
            $store->updateCredential($subject, self::record(
                $subject->toString(),
                3,
            ), 1),
        );
    }

    private static function store(): DatabaseWebAuthnStore
    {
        return new DatabaseWebAuthnStore(
            SqliteDatabaseFixture::create(),
            new FrozenClock('2030-01-01T00:00:00+00:00', 'UTC'),
            new UuidFactory(),
            new WebAuthnCodec(),
        );
    }

    private static function record(
        string $userHandle,
        int $counter,
    ): CredentialRecord {
        return CredentialRecord::create(
            publicKeyCredentialId: 'credential-id',
            type: 'public-key',
            transports: ['internal'],
            attestationType: 'none',
            trustPath: EmptyTrustPath::create(),
            aaguid: SymfonyUuid::fromString(
                '00000000-0000-0000-0000-000000000000',
            ),
            credentialPublicKey: 'credential-public-key',
            userHandle: $userHandle,
            counter: $counter,
            backupEligible: true,
            backupStatus: true,
            uvInitialized: true,
        );
    }

    public function testInvalidStoredExpiryCannotAuthorizeCeremony(): void
    {
        self::requireSqlite();
        $database = SqliteDatabaseFixture::create();
        $clock = new FrozenClock('2030-01-01T00:00:00Z', 'UTC');
        $store = new DatabaseWebAuthnStore($database, $clock, new UuidFactory(), new WebAuthnCodec());
        $type = WebAuthnCeremonyType::Authentication;
        $ceremony = $store->createCeremony($type, null, null, '{"challenge":"test"}', 300);

        foreach (['2030-02-30 00:00:00', '2030-01-01 24:00:00.000000'] as $expiry) {
            $database->update('auth_webauthn_ceremonies')->values(['expires_at' => $expiry])->run();
            foreach (['findCeremony', 'consumeCeremony'] as $operation) {
                try {
                    $store->{$operation}($ceremony->uuid, $type);
                    self::fail('Invalid stored expiry was accepted.');
                } catch (\UnexpectedValueException $exception) {
                    self::assertSame('Persisted WebAuthn timestamp is invalid.', $exception->getMessage());
                }
                self::assertSame(1, $database->select()->from('auth_webauthn_ceremonies')->where('used_at', null)->count());
            }
        }

        $database->update('auth_webauthn_ceremonies')->values(['expires_at' => '2030-01-01 00:05:00.1'])->run();
        $stored = $store->findCeremony($ceremony->uuid, $type);
        self::assertNotNull($stored);
        self::assertSame('2030-01-01 00:05:00.100000', $stored->expiresAt->format('Y-m-d H:i:s.u'));
        self::assertTrue($store->consumeCeremony($ceremony->uuid, $type));
    }

    private static function requireSqlite(): void
    {
        if (!extension_loaded('pdo_sqlite')) {
            self::markTestSkipped('pdo_sqlite is required.');
        }
    }
}
