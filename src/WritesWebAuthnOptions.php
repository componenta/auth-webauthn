<?php

declare(strict_types=1);

namespace Componenta\Auth\WebAuthn;

use Componenta\Auth\Http\CredentialResponseHeaders;
use Componenta\Auth\Http\JsonResponseBody;
use Psr\Http\Message\ResponseInterface;

trait WritesWebAuthnOptions
{
    private static function writeOptions(
        #[\SensitiveParameter]
        ResponseInterface $response,
        #[\SensitiveParameter]
        WebAuthnCeremony $ceremony,
    ): ResponseInterface {
        JsonResponseBody::write($response, [
            'ceremony_id' => $ceremony->uuid->toString(),
            'options' => json_decode($ceremony->optionsJson, true, 64, JSON_THROW_ON_ERROR),
        ]);

        return CredentialResponseHeaders::applyJson($response);
    }
}
