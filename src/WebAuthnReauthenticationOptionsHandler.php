<?php

declare(strict_types=1);

namespace Componenta\Auth\WebAuthn;

use Componenta\Auth\Http\CredentialResponseHeaders;
use Componenta\Auth\Http\JsonResponseBody;
use Componenta\Auth\Session\AuthSession;
use Componenta\Identity\IdentityInterface;
use Psr\Http\Message\ResponseFactoryInterface;
use Psr\Http\Message\ResponseInterface;
use Psr\Http\Message\ServerRequestInterface;
use Psr\Http\Server\RequestHandlerInterface;

final readonly class WebAuthnReauthenticationOptionsHandler implements
    RequestHandlerInterface
{
    public function __construct(
        private WebAuthnService $webauthn,
        private ResponseFactoryInterface $responses,
    ) {}

    #[\Override]
    public function handle(
        #[\SensitiveParameter]
        ServerRequestInterface $request,
    ): ResponseInterface {
        $identity = $request->getAttribute(IdentityInterface::class);
        $session = $request->getAttribute(AuthSession::class);

        if (
            !$identity instanceof IdentityInterface
            || !$session instanceof AuthSession
            || !$identity->uuid->equals($session->subjectId)
        ) {
            return CredentialResponseHeaders::apply($this->responses->createResponse(401));
        }

        $ceremony = $this->webauthn->beginAuthentication($identity->uuid, $session->uuid);
        try {
            $response = $this->responses->createResponse(200);
            JsonResponseBody::write($response, [
                'ceremony_id' => $ceremony->uuid->toString(),
                'options' => json_decode(
                    $ceremony->optionsJson,
                    true,
                    64,
                    JSON_THROW_ON_ERROR,
                ),
            ]);

            return CredentialResponseHeaders::applyJson($response);
        } catch (\Throwable $exception) {
            $this->webauthn->cancelCeremony($ceremony);

            throw $exception;
        }
    }
}
