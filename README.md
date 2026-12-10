# @idun-org/altid

Danish AltID identity-presentation and login-flow foundation under Idun, built on [@idun-org/eudi-verifier](https://github.com/idun-org/eudi-verifier). Source: [@idun-org/altid](https://github.com/idun-org/altid). This is a separate repository from both the generic library and the public Idun website.

## Current milestone

Implemented: explicit PID claim selection, Danish namespace mapping, test/production app links, certificate-derived `x509_hash` client identifiers, RS256 JWT request objects, RPR verifier-info inclusion, ephemeral response-encryption metadata, and same-device redirect completion bound to the initiating HTTP session. A successful wallet POST produces a one-time completion code, not an application login session.

**Not production ready.** Credential cryptography, issuer trust and status validation require an explicitly configured `MdocVerificationBackend` from the generic library. There is no bundled backend, HTTP server, browser UI, database adapter or account-matching policy. Real AltID test access and interoperability testing are still required. Tests exercise actual request signing and JWE encryption, with synthetic certificates and an explicitly marked credential-backend stand-in.

## Development

Build the sibling library first, then install this repository. The initial local dependency is `file:../eudi-verifier`.

```sh
cd ../eudi-verifier
bun install
bun run build
cd ../altid
bun install
bun run check
bun test
bun run build
```

After changing the generic library, rebuild it and run `bun install --force` here to refresh Bun's local dependency copy. Both packages export built ESM JavaScript and declarations. The GitHub repositories are public; both packages retain `private: true` and remain unpublished while the license, package scope and release process are agreed. Local package names and imports currently use the `@idun` scope.

## Local credential check

Copy `.env.example` to the Git-ignored `.env.local` and set the environment plus paths to the registration-token file, encrypted PKCS#12 container and the exact `.cer` uploaded during registration. Keep the actual credentials outside the repository. The shared sibling directory `../eudi-credentials/` can hold credentials for multiple countries: use AltID-specific filenames and `ALTID_` configuration keys for this integration. Keep directory permissions 700 and credential file permissions 600. This Bun-only development command reads those paths from environment variables; a future SvelteKit adapter must instead use SvelteKit's private environment modules.

```dotenv
ALTID_ENVIRONMENT=test
ALTID_REGISTRATION_TOKEN_FILE=../eudi-credentials/altid-token.txt
ALTID_PKCS12_FILE=../eudi-credentials/altid.p12
ALTID_REGISTERED_CERTIFICATE_FILE=../eudi-credentials/altid.cer
```

Use `test` only if the registration token was issued by the test registry; otherwise select the matching environment. No password belongs in this file. Relative paths above assume commands are run from this repository's root; absolute paths also work.

```sh
bun run credentials:check
```

For PKCS#12, the command prompts for the password without echoing it in an interactive terminal. Keep the `.p12` encrypted on disk: the adapter sends its bytes to OpenSSL on stdin and the password on a separate pipe, receives plaintext only in process memory, and imports the key as a non-extractable CryptoKey. It writes no plaintext key files. Neither the password nor private key is placed in command arguments or environment variables. JavaScript/process memory is not guaranteed to be securely erased. For automated use, an explicit `--password-stdin` option reads a bounded password from stdin; do not put the password itself in a shell command, test log or environment variable.

The OpenSSL adapter currently requires OpenSSL 3+ on macOS/Linux; optionally set `ALTID_OPENSSL_PATH` to its trusted executable. It preserves PKCS#12 MAC/integrity validation, does not automatically enable legacy ciphers, matches the registered `.cer` (DER or PEM) to the signing key, orders available intermediates, and removes a self-signed root from the outgoing signing chain. It does not discover missing intermediates or establish OCES trust. Obtain the complete intermediate chain separately if the container does not include it. Unsupported older containers need an explicit import decision; failed imports never fall back to bypassing integrity checks.

The check performs no network calls. It signs and locally verifies an ephemeral request to confirm that the key, certificate and token subject match, and that their expiry allows the request lifetime. It prints only a status summary. It does not authenticate the RPR token, check revocation, establish the token's registry environment, test issuer trust, or run the wallet flow. Explicitly confirm that the token was issued for the wallet environment you select. Having an AltID test user does not by itself establish the registration token's environment.

The original PEM setup remains available as an alternative via `ALTID_SIGNING_CERTIFICATE_CHAIN_FILE` and `ALTID_SIGNING_PRIVATE_KEY_FILE`. Leave those variables blank when using PKCS#12. An HSM or encrypted standalone PEM needs its own signing/import adapter. Do not copy real credentials into test fixtures or paste them into chat.

The public `loadAltIdPkcs12()` function accepts container bytes, a password and an optional uploaded certificate. It returns the signing key and available certificate chain for `createAltIdLoginRequest()`. It does not read files, environment variables or passwords itself. No mdoc credential-verification backend is added by this adapter.

## Intended server flow

1. Establish an unpredictable server-side browser session with a Secure, HttpOnly cookie suitable for top-level redirects. On a CSRF-protected login-start operation, generate a unique request URL and call `createAltIdLoginRequest()` with the server session id, browser, environment, registered OCES signing leaf/intermediates, matching RSA private key, RPR token, configured URLs and minimum necessary claims. There are no default claims and no automatic CPR request.
2. Keep the returned `session` server-side. Store a mapping from the request URL to its request object, and from the ephemeral key id to the session. Return only `walletUrl` to the browser. Serve `requestObjectJwt` to the wallet with `Content-Type: application/oauth-authz-req+jwt`, `Cache-Control: no-store`, expiry enforcement and HTTPS. Never return the private CryptoKey or browser-session id.
3. Extract the wallet form body's `response` value. Load the original session, then call `receiveAltIdLoginResponse()` with a trusted credential backend, shared atomic replay guard and short-lived login store. Return the resulting `{ redirect_uri, browser }` as HTTP 200 JSON. This response contains no identity claims.
4. On that redirect, call `completeAltIdLogin()` with its `response_code` and the current server-side browser-session id obtained from the cookie. `takePending()` must remove the record atomically, including when no cookie exists or the browser is wrong. Only a matching, unexpired completion can return the verified PID claims.
5. Apply an explicit account-recognition or signup policy, then rotate/create the consuming application's authentication session. Account matching is not provided here. Names and birth dates are not suitable unique account keys. Never merge accounts by matching email or name. Existing-account linking requires proof of control of both accounts.

`createAltIdLoginRequest()` requires a claim list such as `[{ attribute: 'full_name', retain: false }]`; this is suitable for testing presentation mechanics, **not sufficient for unique returning-account recognition**. Decide which verified identifier may be used, its data-minimization requirements, handling when absent, recovery, retention and any pseudonymization before enabling returning-user login. The documented `personal_administrative_number` is optional and contains a CPR number when present; no claim of a universal AltID `sub` is made.

There is deliberately no cross-device PID login API. The integration profile's same-device redirect/browser binding is required for the login use case. Age-only verification is a distinct future profile and cannot establish a returning account. Private/incognito browser tabs can lose the initiating session on redirect, so an HTTP/UI adapter needs a clear restart message.

### Certificates, tokens and trust

Request signing uses RS256 with `typ: oauth-authz-req+jwt`, the OCES leaf and intermediates in `x5c`, and no root. The builder checks certificate parsing, dates, supplied-chain ordering and signing-key correspondence. It checks the configured registration token's shape, subject and expiry. **It does not validate that token's RPR signature/status or establish OCES trust/certification.** Provision registered credentials through a trusted process; the wallet authenticates the real RPR token. Issuer trust anchors for received credentials are separate from the OCES chain used to authenticate requests.

Never mix test and production issuer anchors or registrations. Configure the credential backend for the selected environment, `mso_mdoc`, ES256 issuer/device signatures, the final OpenID4VP transcript, certificate/MSO validity and signed Token Status Lists. AltID status 1 is revoked. For status 3 (updated data available), this first login integration should use a backend policy that rejects stale data. Unknown status and unavailable required checks must fail closed. No network trust discovery is implemented by this package.

### Storage and HTTP adapter requirements

The replay guard and `AltIdLoginStore` are host-supplied contracts. A production adapter must implement their atomic operations with shared state, delete expired records and minimize identity-claim storage. The current generic private CryptoKey is process-local, so durable key persistence/multi-worker routing must be solved before deployment. An in-memory test store is not a production substitute.

Return HTTP 400 for malformed/cryptographically invalid wallet responses with safe user-facing errors. Application-level claim failures are represented by `VerificationError.code === 'claims_not_satisfied'` and must be mapped to HTTP 200 at the wallet endpoint, as required by the integration document. No raw technical exception or personal data should reach the user or production logs. The adapter must also handle wallet cancellation, expired transactions, rate limits and redirect failures. Completion URLs and raw response codes should not leak via logs/referrers or third-party resources.

## Documentation basis

- User-supplied **Integrating with AltID version 1.0.2**, particularly sections 4.2, 4.3.1.1, 5.6, 5.7 and appendices D, E and G. The updated test issuer certificate appears in appendix G; this repository does not hardcode it.
- User-supplied **DesignSchemeAltID**, service-provider guidelines v1.0. [UI implementation notes](docs/design.md) record the relevant requirements for the future frontend adapter.
- [Official AltID integration and test-access page](https://www.digitaliser.dk/altid/vejledninger-altid).

No deployment or registry publication is configured.
