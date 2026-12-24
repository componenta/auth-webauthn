# Componenta Auth WebAuthn

WebAuthn/passkey registration, authentication and reauthentication for
Componenta Auth 5.

Configure `WebAuthnConfig` with a lowercase RP hostname and exact HTTPS
origins on that host or its subdomains. `Componenta\Http\Origin` validates
each origin, lowercases the host and omits the default port 443.
Non-default ports are preserved. Omit paths, including a trailing slash.

Cryptographic ceremony validation is delegated to `web-auth/webauthn-lib`.
Componenta owns only RP/origin configuration, short-lived one-time ceremonies,
credential persistence, identity binding, session issuance/rotation and
AuthenticationEvidence.

Discoverable browser login ceremonies are bound server-side to the exact
pre-authentication transaction that requested them, preventing assertion
forwarding/session-swapping across browsers.

Evidence reflects what the authenticator actually proved. A successful WebAuthn
assertion adds `webauthn`, `possession` and `phishing_resistant`.
`user_verified` is added separately only when the assertion's UV flag is set,
so privileged policy can explicitly require both phishing resistance and user
verification.

## Authentication service contract

`WebAuthnService::validateAuthentication()` returns a
`WebAuthnAuthenticationAttempt` or `null`. After checking admission and browser
binding, call `commitAuthentication()`; issue or rotate a session only when it
returns `true`. The unused preliminary `WebAuthnAuthentication` DTO has been removed.

For authentication started with a known subject, including reauthentication,
the stored ceremony subject supplies the expected user handle. The authenticator
may omit its returned handle; a supplied handle must match the credential owner.
Discoverable authentication still requires a matching returned handle. An empty
non-null handle is rejected in either flow.

Ceremony consumption reads its deadline from the writer and rechecks expiry after
the conditional single-use UPDATE. A ceremony that expires while that write waits
cannot authorize authentication; the claimed ceremony remains consumed. This
check adds one writer SELECT without changing the schema or public API.

## Database schema upgrade

`DatabaseWebAuthnStore` requires a `revision` column in the credential table.
Each accepted credential update increments it in the same conditional SQL update.
This preserves successful authentication for authenticators with a zero signature
counter when the credential record and timestamp remain unchanged, including on
drivers that report only changed rows. Credential identity, subject and expected
counter remain conditions of that update; the revision is internal storage state.

New databases should use the current files in `resources/schema`. For an existing
database, apply the matching migration **before deploying the updated PHP code**:

- [MySQL 8.4 migration](resources/migrations/2026-11-26-credential-revision/mysql-8.4.sql)
- [PostgreSQL migration](resources/migrations/2026-11-26-credential-revision/postgresql.sql)
- [SQLite migration](resources/migrations/2026-11-26-credential-revision/sqlite.sql)

Run the migration once. If the store uses a custom credential table name or a
Cycle database prefix, adjust the migration's table name accordingly. Existing
credentials receive the default revision of zero. Older package code remains
compatible with the added column, so the schema can be upgraded first.

## Requirements

PHP 8.4 or newer and the coordinated Componenta Auth 4 dependencies:
`componenta/auth ^5.0`, `componenta/auth-session ^2.1` and
`componenta/auth-session-http ^4.0`. The browser transport uses
`componenta/http-csrf-middleware ^4.0.2`. Unsafe CSRF-protected requests require
valid Origin/Referer evidence and an admitted CSRF token.

Upgrade these packages together. Session issuance uses the shared Componenta
Auth session APIs. See [CHANGELOG.md](CHANGELOG.md) for migration details.

See [UPGRADING.md](UPGRADING.md) for factor-management and storage migration requirements.

JSON response bodies use the shared `Componenta\Auth\Http\JsonResponseBody`.
Encoding and stream failures abort publication with sanitized exceptions;
credential lifecycle and compensation remain owned by the mechanism.

Unpublished WebAuthn options are cancelled by exact ceremony ID and type when
response preparation fails. The login handler independently compensates its
pre-authentication grant even if ceremony cancellation throws. An unrelated
previous ceremony remains valid. Already expired or consumed ceremonies need
no additional cancellation. Storage failures propagate; network delivery
failure after successful response preparation is not covered by this guarantee.

Registration completion prepares the successful 204 response and its
non-cacheable headers before entering the service. A response preparation
failure therefore cannot consume the ceremony or insert a credential. This
guarantee does not cover delivery failures after registration has committed.

WebAuthn reauthentication options require an authenticated identity and a
matching authentication session. The ceremony is bound to the stable session
UUID in addition to the subject. Verification rejects unbound ceremonies and
ceremonies initiated by another session, even for the same subject, without
consuming the proof or updating the authenticator counter. Existing unbound
reauthentication ceremonies must be restarted after upgrading.

Server-owned ceremony options must decode successfully. Invalid persisted
options and credential insertion failures propagate as errors rather than
being reported as an invalid browser proof. An insertion failure after
successful consumption does not make the ceremony reusable. Invalid browser
credential decoding still returns a denial.

Ceremony lookup rechecks expiry after reading and hydrating the stored state.
An expired lookup returns null without consuming the ceremony, even if it
was active when the SELECT started.

Ceremony creation checks the deadline after persistence. An expired or failed
completion removes only the newly created unused ceremony, without consuming
or cancelling earlier ceremonies. A completion-clock failure propagates after
compensation; compensation does not consult the failed clock.

Authentication validation copies the stored credential record before calling
the upstream validator, which mutates its input. A cached store record is
therefore unchanged until commitAuthentication() succeeds. The service also
requires the returned record ID and user handle to match the lookup and stored
subject; an inconsistent store result is an error, not a valid proof.

Credential authentication updates first read the authoritative credential row
and verify the existing subject, ID, public key and expected counter. Only
counter and mutable authenticator flags are updated; registration metadata is
preserved. The write matches both revision and the exact serialized record
snapshot, preventing a delayed update from overwriting a reinserted different
key with the same ID, counter and initial revision. Positive counters must
advance, while zero-counter authenticators remain supported. This does not
introduce a new schema; the existing revision migration remains required.

Once the browser assertion and persisted request options have been decoded,
assertion verification distinguishes WebAuthn verification/counter rejections
and COSE invalid-argument failures (including malformed DER signatures) from
unexpected verifier failures. The latter throw a sanitized RuntimeException
without a chained credential-bearing cause. This is deliberately limited to
the assertion verification boundary: the upstream decoder and registration
path can use generic exceptions for malformed browser-supplied binary data.
COSE invalid-argument errors can still represent either malformed input or an
invalid key; the current dependency does not expose a fully typed taxonomy.

### Embedding policy

This profile supports same-origin WebAuthn ceremonies only. Registration and
assertion verification reject crossOrigin=true and any supplied topOrigin,
before consuming a ceremony or changing credentials. Legacy client data may
omit crossOrigin. An explicit crossOrigin member must be false. The allowed
origins configuration authorizes ceremony origins, not embedding sites.
Supporting cross-origin iframes requires a separate, explicit embedding policy
that checks the expected top-level origin (WebAuthn Level 3, sections 7.1,
7.2 and 13.4.9). Same-origin iframe use is not prohibited.
