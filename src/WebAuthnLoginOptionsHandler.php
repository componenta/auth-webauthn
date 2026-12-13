<?php

declare(strict_types=1);

namespace Componenta\Auth\WebAuthn;

use Componenta\Auth\Session\Exception\PreAuthenticationLimitExceeded;
use Componenta\Auth\Session\Http\PreAuthenticationGrantPublisher;
use Componenta\Auth\Session\Http\PreAuthenticationLimitResponse;
use Componenta\Auth\Session\PreAuthenticationManagerInterface;
use Psr\Http\Message\ResponseFactoryInterface;
use Psr\Http\Message\ResponseInterface;
use Psr\Http\Message\ServerRequestInterface;
use Psr\Http\Server\RequestHandlerInterface;

final readonly class WebAuthnLoginOptionsHandler implements RequestHandlerInterface
{
    use WritesWebAuthnOptions;

    public function __construct(
        private WebAuthnService $webauthn,
        private PreAuthenticationManagerInterface $preAuthentication,
        private PreAuthenticationGrantPublisher $preAuthenticationPublisher,
        private ResponseFactoryInterface $responses,
    ) {}

    #[\Override]
    public function handle(
        #[\SensitiveParameter]
        ServerRequestInterface $request,
    ): ResponseInterface {
        $response = $this->responses->createResponse(200);
        try {
            $preAuth = $this->preAuthentication->create();
        } catch (PreAuthenticationLimitExceeded $limit) {
            return PreAuthenticationLimitResponse::create($this->responses, $limit);
        }
        $ceremony = null;

        try {
            $ceremony = $this->webauthn->beginAuthentication(
                bindingId: $preAuth->transaction->uuid,
            );

            return $this->preAuthenticationPublisher->publish(
                self::writeOptions($response, $ceremony),
                $preAuth,
            );
        } catch (\Throwable $exception) {
            // Both independently persisted grants must be cancelled, even
            // when cancelling the ceremony fails.
            try {
                if ($ceremony !== null) {
                    $this->webauthn->cancelCeremony($ceremony);
                }
            } finally {
                $this->preAuthentication->consume(
                    $preAuth->credential,
                    $preAuth->requestToken,
                );
            }

            throw $exception;
        }
    }
}
