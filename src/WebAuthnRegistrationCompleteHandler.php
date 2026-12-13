<?php

declare(strict_types=1);

namespace Componenta\Auth\WebAuthn;

use Componenta\Auth\Http\CredentialResponseHeaders;
use Componenta\Auth\Session\Http\FactorManagementGuard;
use Componenta\Identity\IdentityInterface;
use Psr\Http\Message\ResponseFactoryInterface;
use Psr\Http\Message\ResponseInterface;
use Psr\Http\Message\ServerRequestInterface;
use Psr\Http\Server\RequestHandlerInterface;

final readonly class WebAuthnRegistrationCompleteHandler implements
    RequestHandlerInterface
{
    use ParsesWebAuthnCredential;

    public function __construct(
        private WebAuthnService $webauthn,
        private ResponseFactoryInterface $responses,
        private FactorManagementGuard $factorManagement,
    ) {}

    #[\Override]
    public function handle(
        #[\SensitiveParameter]
        ServerRequestInterface $request,
    ): ResponseInterface {
        $denial = $this->factorManagement->check($request);

        if ($denial !== null) {
            return $denial;
        }

        $identity = $request->getAttribute(IdentityInterface::class);
        $body = $request->getParsedBody();

        if (!$identity instanceof IdentityInterface) {
            return $this->denied();
        }

        $payload = self::parseCredential($body);
        if ($payload === null) {
            return $this->denied();
        }
        [$ceremonyId, $credential] = $payload;

        // Prepare the successful response before consuming the ceremony or
        // registering a new credential.
        $response = CredentialResponseHeaders::apply($this->responses->createResponse(204));

        if (!$this->webauthn->completeRegistration(
            $identity->uuid,
            $ceremonyId,
            $credential,
            $request->getUri()->getHost(),
        )) {
            return $this->denied();
        }

        return $response;
    }

    private function denied(): ResponseInterface
    {
        return CredentialResponseHeaders::apply($this->responses->createResponse(400));
    }
}
