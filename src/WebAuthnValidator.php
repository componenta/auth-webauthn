<?php

declare(strict_types=1);

namespace Componenta\Auth\WebAuthn;

use Webauthn\AuthenticatorAssertionResponse;
use Webauthn\AuthenticatorAssertionResponseValidator;
use Webauthn\AuthenticatorAttestationResponse;
use Webauthn\AuthenticatorAttestationResponseValidator;
use Webauthn\CeremonyStep\CeremonyStepManagerFactory;
use Webauthn\CredentialRecord;
use Webauthn\CollectedClientData;
use Webauthn\Exception\AuthenticatorResponseVerificationException;
use Webauthn\PublicKeyCredentialCreationOptions;
use Webauthn\PublicKeyCredentialRequestOptions;

final readonly class WebAuthnValidator
{
    private AuthenticatorAttestationResponseValidator $registration;
    private AuthenticatorAssertionResponseValidator $authentication;

    public function __construct(WebAuthnConfig $config)
    {
        $factory = new CeremonyStepManagerFactory();
        $factory->setAllowedOrigins($config->allowedOrigins);

        $this->registration = new AuthenticatorAttestationResponseValidator(
            $factory->creationCeremony(),
        );
        $this->authentication = new AuthenticatorAssertionResponseValidator(
            $factory->requestCeremony(),
        );
    }

    public function register(
        AuthenticatorAttestationResponse $response,
        PublicKeyCredentialCreationOptions $options,
        string $host,
    ): CredentialRecord {
        self::assertSameOriginContext($response->clientDataJSON);

        return $this->registration->check($response, $options, $host);
    }

    /**
     * @param string|null $userHandle User handle identified by the server before
     * the ceremony, or null for discoverable authentication.
     */
    public function authenticate(
        CredentialRecord $record,
        AuthenticatorAssertionResponse $response,
        PublicKeyCredentialRequestOptions $options,
        string $host,
        ?string $userHandle,
    ): CredentialRecord {
        self::assertSameOriginContext($response->clientDataJSON);

        return $this->authentication->check(
            $record,
            $response,
            $options,
            $host,
            $userHandle,
        );
    }

    private static function assertSameOriginContext(#[\SensitiveParameter] CollectedClientData $clientData): void
    {
        // This profile configures allowed ceremony origins, not trusted
        // embedding sites. Cross-origin ceremonies require an explicit
        // policy for the top-level origin and are not supported here.
        if (
            $clientData->crossOrigin
            || ($clientData->has('crossOrigin') && $clientData->get('crossOrigin') !== false)
            || $clientData->has('topOrigin')
        ) {
            throw AuthenticatorResponseVerificationException::create(
                'Cross-origin WebAuthn ceremonies are not supported.',
            );
        }
    }
}
