<?php

declare(strict_types=1);

namespace Componenta\Auth\WebAuthn;

use Componenta\Auth\Http\CredentialResponseHeaders;
use Componenta\Auth\Http\JsonResponseBody;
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

            JsonResponseBody::write($response, [
                'ceremony_id' => $ceremony->uuid->toString(),
                'options' => json_decode(
                    $ceremony->optionsJson,
                    true,
                    64,
                    JSON_THROW_ON_ERROR,
                ),
            ]);

            return $this->preAuthenticationPublisher->publish(
                CredentialResponseHeaders::applyJson($response),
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
