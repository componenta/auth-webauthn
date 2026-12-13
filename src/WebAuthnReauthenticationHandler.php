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
use Psr\Http\Message\ResponseFactoryInterface;
use Psr\Http\Message\ResponseInterface;
use Psr\Http\Message\ServerRequestInterface;
use Psr\Http\Server\RequestHandlerInterface;

final readonly class WebAuthnReauthenticationHandler implements
    RequestHandlerInterface
{
    use ParsesWebAuthnCredential;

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
        $payload = self::parseCredential($body);
        if ($payload === null) {
            return null;
        }
        [$ceremonyId, $credential] = $payload;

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
