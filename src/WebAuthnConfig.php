<?php

declare(strict_types=1);

namespace Componenta\Auth\WebAuthn;

use Componenta\Http\Origin;

final readonly class WebAuthnConfig
{
    /** @var list<string> */
    public array $allowedOrigins;

    /**
     * @param list<string> $allowedOrigins
     */
    public function __construct(
        public string $rpId,
        public string $rpName,
        array $allowedOrigins,
        public int $ceremonyTtl = 300,
        public int $timeoutMs = 300_000,
    ) {
        if (
            $this->rpId === ''
            || strlen($this->rpId) > 253
            || preg_match('/\A[a-z0-9.-]+\z/D', $this->rpId) !== 1
            || Origin::fromComponents('https', $this->rpId) === null
        ) {
            throw new \InvalidArgumentException('WebAuthn RP ID is invalid.');
        }

        if (
            $this->rpName === ''
            || strlen($this->rpName) > 128
            || preg_match('/[\x00-\x1F\x7F]/', $this->rpName) === 1
        ) {
            throw new \InvalidArgumentException('WebAuthn RP name is invalid.');
        }

        if ($allowedOrigins === []) {
            throw new \InvalidArgumentException(
                'WebAuthn requires at least one allowed origin.',
            );
        }

        $origins = [];

        foreach ($allowedOrigins as $origin) {
            $parsed = Origin::fromSerialized($origin);
            if ($parsed === null || $parsed->scheme() !== 'https') {
                throw new \InvalidArgumentException(
                    'WebAuthn allowed origin must be an exact HTTPS origin.',
                );
            }

            $host = parse_url((string) $parsed, PHP_URL_HOST);
            if (
                !is_string($host)
                || ($host !== $this->rpId && !str_ends_with($host, '.' . $this->rpId))
            ) {
                throw new \InvalidArgumentException(
                    'WebAuthn allowed origin must belong to the RP ID.',
                );
            }
            $origins[] = (string) $parsed;
        }

        if (
            $this->ceremonyTtl < 30
            || $this->ceremonyTtl > 900
            || $this->timeoutMs < 1_000
            || $this->timeoutMs > 900_000
        ) {
            throw new \InvalidArgumentException(
                'WebAuthn ceremony timing is invalid.',
            );
        }

        $this->allowedOrigins = $origins;
    }
}
