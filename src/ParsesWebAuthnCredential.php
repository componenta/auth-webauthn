<?php

declare(strict_types=1);

namespace Componenta\Auth\WebAuthn;

use Componenta\Identity\Uuid;
use Componenta\Identity\UuidInterface;

trait ParsesWebAuthnCredential
{
    /** @return array{UuidInterface, string}|null */
    private static function parseCredential(
        #[\SensitiveParameter]
        mixed $body,
    ): ?array {
        if (!is_array($body) || !is_string($body['ceremony_id'] ?? null)) {
            return null;
        }

        try {
            $ceremonyId = Uuid::fromString($body['ceremony_id']);
        } catch (\InvalidArgumentException) {
            return null;
        }

        $credential = $body['credential'] ?? null;
        if (is_array($credential)) {
            try {
                $credential = json_encode($credential, JSON_THROW_ON_ERROR);
            } catch (\JsonException) {
                return null;
            }
        }

        return is_string($credential) ? [$ceremonyId, $credential] : null;
    }
}
