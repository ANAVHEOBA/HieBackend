# Hie wallet setup

Run `cargo run --locked` with `DATABASE_URL`, `HIE_WEBAUTHN_RP_ID`, and `HIE_WEBAUTHN_ORIGIN` set. The server applies the PostgreSQL migrations on startup. `HIE_STELLAR_RPC_URL` defaults to `https://mainnet.sorobanrpc.com`. Serve the browser and API from the configured WebAuthn origin so requests carry the setup cookies and the expected `Origin` header.

## Google sign-in

Set `GOOGLE_CLIENT_ID` and `GOOGLE_CLIENT_SECRET` in the backend `.env` or process environment. In the Google Cloud OAuth web client, register the callback at `/auth/google/callback` on `HIE_WEBAUTHN_ORIGIN`. For `http://localhost:3000`, the full redirect URI is `http://localhost:3000/auth/google/callback`. Use the production HTTPS origin in the deployed app. [Google OpenID Connect setup](https://developers.google.com/identity/openid-connect/openid-connect)

Point the Google sign-in button to `GET /auth/google/start` as a top-level navigation. The callback creates a Hie session and redirects to `GET /auth/me`, which returns `user_id` and `has_passkey`. The next passkey registration attaches to that signed-in user. `POST /auth/sign-out` ends the current session.

## Stellar wallet activation

1. Call `POST /auth/passkeys/register/start`, create the passkey using the returned `publicKey` options, then send `registration_id` and `credential` to `POST /auth/passkeys/register/finish`. Keep the returned `user_id`. Successful registration issues a 15-minute HTTP-only wallet setup cookie.
2. Set `HIE_STELLAR_SOURCE_ACCOUNT` in the backend `.env` to the public `G…` address of a funded Stellar mainnet account you control. Restart the backend and call `POST /wallet/stellar/prepare` with `{}` to reuse it. An explicit `{"source_account":"G…"}` overrides the default for that request. The response includes `unsigned_transaction_xdr`, `network_passphrase`, and `fee_stroops`. The source signs the transaction in its wallet and submits it to Stellar mainnet. The Hie passkey is the resulting smart account’s sole initial signer.
3. Call `POST /wallet/stellar/confirm` with `{"transaction_hash":"…"}`. Hie checks the confirmed deployment and its live signer and rules before saving the contract address. If Stellar has yet to confirm the transaction, retry with the same hash after `deployment_not_confirmed`. This endpoint also links a compatible account whose deployment transaction is available in the configured RPC’s history and whose sole signer is the same Hie passkey.
4. Call `GET /wallet/stellar` to retrieve the saved wallet. `{"wallet":null}` means the setup is pending.

To resume after the cookie expires, send `user_id` to `POST /auth/passkeys/wallet-access/start`. Use the returned `publicKey` options to get a WebAuthn assertion, then send `challenge_id` and `credential` to `POST /auth/passkeys/wallet-access/finish` for a new setup cookie.



claude --resume 4296737b-909f-4837-b33f-030e1be1b066