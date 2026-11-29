<?php

declare(strict_types=1);

namespace Componenta\Auth\WebAuthn\Tests;

use Componenta\Auth\WebAuthn\DatabaseWebAuthnStore;
use Componenta\Auth\WebAuthn\Tests\Support\ChangedRowSqliteDriver;
use Componenta\Auth\WebAuthn\Tests\Support\SqliteDatabaseFixture;
use Componenta\Auth\WebAuthn\WebAuthnCodec;
use Componenta\Clock\FrozenClock;
use Componenta\Identity\Uuid;
use Componenta\Identity\UuidFactory;
use Cycle\Database\Config\SQLiteDriverConfig;
use Cycle\Database\Database;
use Cycle\Database\DatabaseInterface;
use PHPUnit\Framework\TestCase;
use Psr\Clock\ClockInterface;
use PHPUnit\Framework\Attributes\DataProvider;
use Symfony\Component\Uid\Uuid as SymfonyUuid;
use Webauthn\CredentialRecord;
use Webauthn\TrustPath\EmptyTrustPath;

final class ChangedRowCredentialUpdateTest extends TestCase
{
    public function testRepeatedZeroCounterUpdateSucceedsAtTheSameTime(): void
    {
        $store = self::store();
        $subject = self::subject();
        $record = self::record($subject->toString(), 0);
        $store->insertCredential($subject, $record);

        self::assertTrue($store->updateCredential($subject, $record, 0));
        self::assertTrue($store->updateCredential($subject, $record, 0));

        $loaded = $store->findCredential($record->publicKeyCredentialId);
        self::assertNotNull($loaded);
        self::assertSame(0, $loaded->record->counter);
    }

    public function testStaleCounterCannotOverwriteAnUpdatedCredential(): void
    {
        $store = self::store();
        $subject = self::subject();
        $record = self::record($subject->toString(), 1);
        $store->insertCredential($subject, $record);

        self::assertTrue($store->updateCredential(
            $subject,
            self::record($subject->toString(), 2),
            1,
        ));
        self::assertFalse($store->updateCredential(
            $subject,
            self::record($subject->toString(), 3),
            1,
        ));

        $loaded = $store->findCredential($record->publicKeyCredentialId);
        self::assertNotNull($loaded);
        self::assertSame(2, $loaded->record->counter);
    }

    /** @return iterable<string, array{bool}> */
    public static function replacementBoundaries(): iterable
    {
        yield 'replacement before update' => [false];
        yield 'replacement between read and conditional write' => [true];
    }

    #[DataProvider('replacementBoundaries')]
    public function testOldProofCannotOverwriteAReplacementWithTheSameIdentifierAndCounter(bool $duringWrite): void
    {
        self::requireSqlite();
        $database = SqliteDatabaseFixture::create();
        $clock = new FrozenClock('2030-01-01T00:00:00Z', 'UTC');
        $codec = new WebAuthnCodec();
        $uuids = new UuidFactory();
        $writer = new DatabaseWebAuthnStore($database, $clock, $uuids, $codec);
        $subject = self::subject();
        $original = self::record($subject->toString(), 0);
        $writer->insertCredential($subject, $original);
        $staleProof = clone $original;
        $staleProof->counter = 1;
        $replacement = clone $original;
        $replacement->credentialPublicKey = 'replacement-public-key';
        $replace = static function () use ($writer, $subject, $original, $replacement): void {
            $writer->removeCredential($subject, $original->publicKeyCredentialId);
            $writer->insertCredential($subject, $replacement);
        };
        $replaced = false;
        $operationClock = $this->createStub(ClockInterface::class);
        $operationClock->method('now')->willReturnCallback(
            static function () use ($clock, $replace, $duringWrite, &$replaced): \DateTimeImmutable {
                if ($duringWrite && !$replaced) {
                    $replace();
                    $replaced = true;
                }
                return $clock->now();
            },
        );
        if (!$duringWrite) {
            $replace();
            $replaced = true;
        }
        $reader = new DatabaseWebAuthnStore($database, $operationClock, $uuids, $codec);

        self::assertFalse($reader->updateCredential($subject, $staleProof, 0));
        self::assertTrue($replaced, 'The replacement must actually occur.');
        $loaded = $writer->findCredential($original->publicKeyCredentialId);
        self::assertNotNull($loaded);
        self::assertSame('replacement-public-key', $loaded->record->credentialPublicKey);
        self::assertSame(0, $loaded->record->counter);
        $valid = clone $replacement;
        $valid->counter = 1;
        self::assertTrue($writer->updateCredential($subject, $valid, 0));
        self::assertSame(1, $writer->findCredential($original->publicKeyCredentialId)?->record->counter);
    }

    public function testAuthenticationUpdateCannotRegressOrRepeatPositiveCounterOrReplaceRegistrationMetadata(): void
    {
        $store = self::store();
        $subject = self::subject();
        $original = self::record($subject->toString(), 5);
        $store->insertCredential($subject, $original);

        foreach ([4, 5] as $counter) {
            $stale = clone $original;
            $stale->counter = $counter;
            self::assertFalse($store->updateCredential($subject, $stale, 5));
        }

        $updated = clone $original;
        $updated->counter = 6;
        $updated->transports = ['usb'];
        $updated->backupStatus = false;
        self::assertTrue($store->updateCredential($subject, $updated, 5));
        $loaded = $store->findCredential($original->publicKeyCredentialId);
        self::assertNotNull($loaded);
        self::assertSame(6, $loaded->record->counter);
        self::assertSame($original->transports, $loaded->record->transports);
        self::assertFalse($loaded->record->backupStatus);
        self::assertSame($original->credentialPublicKey, $loaded->record->credentialPublicKey);
    }

    public function testDifferentSubjectCannotUpdateAnExistingCredential(): void
    {
        $store = self::store();
        $subject = self::subject();
        $otherSubject = Uuid::fromString(
            '018f6d5d-3f7a-7a9b-8c2f-123456789abd',
        );
        $record = self::record($subject->toString(), 0);
        $store->insertCredential($subject, $record);

        self::assertFalse($store->updateCredential(
            $otherSubject,
            self::record($otherSubject->toString(), 1),
            0,
        ));

        $loaded = $store->findCredential($record->publicKeyCredentialId);
        self::assertNotNull($loaded);
        self::assertTrue($loaded->subjectId->equals($subject));
        self::assertSame(0, $loaded->record->counter);
    }

    public function testRemovedCredentialCannotBeUpdated(): void
    {
        $store = self::store();
        $subject = self::subject();
        $record = self::record($subject->toString(), 0);
        $store->insertCredential($subject, $record);
        $store->removeCredential($subject, $record->publicKeyCredentialId);

        self::assertFalse($store->updateCredential($subject, $record, 0));
        self::assertNull($store->findCredential($record->publicKeyCredentialId));
    }

    public function testMigrationPreservesAnExistingCredential(): void
    {
        self::requireSqlite();
        $database = new Database(
            'legacy',
            '',
            ChangedRowSqliteDriver::create(new SQLiteDriverConfig()),
        );
        $database->execute(<<<'SQL'
            CREATE TABLE auth_webauthn_credentials (
                credential_hash TEXT PRIMARY KEY,
                subject_uuid TEXT NOT NULL,
                record_json TEXT NOT NULL,
                counter INTEGER NOT NULL,
                created_at TEXT NOT NULL,
                last_used_at TEXT NULL
            )
            SQL);
        $store = self::store($database);
        $subject = self::subject();
        $record = self::record($subject->toString(), 0);
        $store->insertCredential($subject, $record);
        $before = $store->findCredential($record->publicKeyCredentialId);
        self::assertNotNull($before);

        $migration = file_get_contents(
            dirname(__DIR__)
            . '/resources/migrations/2026-11-26-credential-revision/sqlite.sql',
        );
        self::assertIsString($migration);
        $database->execute($migration);

        self::assertEquals(
            $before,
            $store->findCredential($record->publicKeyCredentialId),
        );
        self::assertTrue($store->updateCredential($subject, $record, 0));
        self::assertTrue($store->updateCredential($subject, $record, 0));
    }

    private static function store(
        ?DatabaseInterface $database = null,
    ): DatabaseWebAuthnStore
    {
        self::requireSqlite();

        return new DatabaseWebAuthnStore(
            $database ?? SqliteDatabaseFixture::create(new SQLiteDriverConfig(
                driver: ChangedRowSqliteDriver::class,
            )),
            new FrozenClock('2030-01-01T00:00:00+00:00', 'UTC'),
            new UuidFactory(),
            new WebAuthnCodec(),
        );
    }

    private static function requireSqlite(): void
    {
        if (!extension_loaded('pdo_sqlite')) {
            self::markTestSkipped('pdo_sqlite is required.');
        }
    }

    private static function subject(): Uuid
    {
        return Uuid::fromString('018f6d5d-3f7a-7a9b-8c2f-123456789abc');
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
}
