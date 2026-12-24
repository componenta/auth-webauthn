<?php

declare(strict_types=1);

namespace Componenta\Auth\WebAuthn\Tests;

use Componenta\Auth\WebAuthn\WebAuthnConfig;
use PHPUnit\Framework\Attributes\TestWith;
use PHPUnit\Framework\TestCase;

final class WebAuthnConfigTest extends TestCase
{
    public function testAcceptsExactOriginForRpOrSubdomain(): void
    {
        $config = new WebAuthnConfig(
            rpId: 'example.com',
            rpName: 'Example',
            allowedOrigins: [
                'https://example.com',
                'https://admin.example.com:8443',
            ],
        );

        self::assertSame('example.com', $config->rpId);
    }

    public function testRejectsOriginWithPath(): void
    {
        $this->expectException(\InvalidArgumentException::class);

        new WebAuthnConfig(
            rpId: 'example.com',
            rpName: 'Example',
            allowedOrigins: ['https://example.com/login'],
        );
    }

    public function testStoresCanonicalHttpsOriginsAndKeepsNonDefaultPorts(): void
    {
        $config = new WebAuthnConfig('example.com', 'Example', [
            'HTTPS://EXAMPLE.COM:443',
            'https://Admin.Example.Com:8443',
        ]);

        self::assertSame(['https://example.com', 'https://admin.example.com:8443'], $config->allowedOrigins);
    }

    #[TestWith(['https://example.com:'])]
    #[TestWith(['https://example.com:0'])]
    #[TestWith(['https://admin..example.com'])]
    #[TestWith(['http://example.com'])]
    #[TestWith(['null'])]
    public function testRejectsInvalidHttpsOrigins(string $origin): void
    {
        $this->expectException(\InvalidArgumentException::class);
        $this->expectExceptionMessage('WebAuthn allowed origin must be an exact HTTPS origin.');

        new WebAuthnConfig('example.com', 'Example', [$origin]);
    }

    public function testRejectsInvalidRpHostDuringConfiguration(): void
    {
        $this->expectException(\InvalidArgumentException::class);
        $this->expectExceptionMessage('WebAuthn RP ID is invalid.');

        new WebAuthnConfig('example..com', 'Example', ['https://example..com']);
    }

    public function testRejectsOriginOutsideRpId(): void
    {
        $this->expectException(\InvalidArgumentException::class);

        new WebAuthnConfig(
            rpId: 'example.com',
            rpName: 'Example',
            allowedOrigins: ['https://evil.example.net'],
        );
    }

    public function testAllowedOriginsRemainTheValidatedConfigurationWhenInputReferenceChanges(): void
    {
        $origin = 'https://admin.example.com:8443';
        $config = new WebAuthnConfig(
            rpId: 'example.com',
            rpName: 'Example',
            allowedOrigins: ['https://example.com', &$origin],
        );

        $origin = 'http://outside.example.net';

        self::assertSame([
            'https://example.com',
            'https://admin.example.com:8443',
        ], $config->allowedOrigins);
    }
}
