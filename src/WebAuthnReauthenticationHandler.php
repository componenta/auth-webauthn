<?php

declare(strict_types=1);

namespace Componenta\Auth\WebAuthn;

use Closure;
use Componenta\Auth\AuthenticationEvidence;
use Componenta\Auth\Session\AuthSession;
use Componenta\Auth\Session\AuthenticatedSessionIssuer;
use Componenta\Auth\Session\Http\AuthSessionGrantPublisher;
use Componenta\Auth\Session\Http\SessionReauthentication;
use Componenta\Identity\IdentityInterface;
use Componenta\Identity\Uuid;
use Psr\Http\Message\ResponseFactoryInterface;
use Psr\Http\Message\ResponseInterface;
use Psr\Http\Message\ServerRequestInterface;
use Psr\Http\Server\RequestHandlerInterface;

final readonly class WebAuthnReauthenticationHandler implements
    RequestHandlerInterface
{
    private SessionReauthentication $reauthentication;

    public function __construct(
        private WebAuthnService $webauthn,
        AuthenticatedSessionIssuer $sessionIssuer,
        AuthSessionGrantPublisher $publisher,
        ResponseFactoryInterface $responses,
    ) {
        $this->reauthentication = new SessionReauthentication($sessionIssuer, $publisher, $responses);
    }

    #[\Override]
    public function handle(
        #[\SensitiveParameter]
        ServerRequestInterface $request,
    ): ResponseInterface {
        return $this->reauthentication->handle($request, $this->prepare(...));
    }

    /**
     * @param array<array-key, mixed> $body
     * @return (Closure(): (AuthenticationEvidence|null))|null
     */
    private function prepare(
        array $body,
        IdentityInterface $identity,
        AuthSession $session,
        #[\SensitiveParameter]
        ServerRequestInterface $request,
    ): ?Closure {
        if (!is_string($body['ceremony_id'] ?? null)) {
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
                $credential = json_encode(
                    $credential,
                    JSON_THROW_ON_ERROR,
                );
            } catch (\JsonException) {
                return null;
            }
        }

        if (!is_string($credential)) {
            return null;
        }

        $attempt = $this->webauthn->validateAuthentication(
            $ceremonyId,
            $credential,
            $request->getUri()->getHost(),
        );

        if (
            $attempt === null
            || $attempt->bindingId === null
            || !$attempt->bindingId->equals($session->uuid)
            || !$attempt->subjectId->equals($identity->uuid)
        ) {
            return null;
        }

        return fn (): ?AuthenticationEvidence => $this->webauthn->commitAuthentication($attempt)
            ? $attempt->evidence
            : null;
    }
}
