# Hie backend

**Hie is a dollar wallet for Nigeria on Stellar. You share your wallet with family, not your keys.**

Mum can take up to $50 a week with her own passkey, and the wallet itself refuses the 51st dollar. No seed phrase and no shared password.

[Open the app](https://hie-frontend-alpha.vercel.app) · [Frontend code](https://github.com/ANAVHEOBA/hie-frontend) · [API: live](https://hiebackend-production.up.railway.app/auth/me)

This repository is the API, in Rust (axum, PostgreSQL). It prepares each payment, checks the passkey, pays the network fee and follows the payment until the network has settled it.

## What it does

| Feature | What the user gets | Where the rule lives |
|---|---|---|
| **Family access** | Someone you trust takes USDC from your wallet, up to a limit for a day, a week or a month | On your wallet, on Stellar |
| **Split Pay** | One link; the first people to join each get the same share | On your wallet: a total and an end date |
| **Earn** | USDC lent through Blend, taken back whenever there is money free in the pool | Your wallet holds the position |
| **Hie tags** | Pay `@name` in seconds | Your passkey signs each payment |
| **Any Stellar wallet** | Pay a `G…`, `M…` or `C…` address, with a memo for exchanges | Your passkey signs each payment |
| **Naira in and out** | Pay in from, or cash out to, a Nigerian bank account | Linq moves the naira |

## How it uses Stellar

Every user has a **smart wallet**: OpenZeppelin's `stellar-accounts` v0.8.0 contract, whose first signer is the user's passkey. The passkey's signature is checked by a contract on Stellar, not by us. Hie pays the network fee, so users never need XLM.

```mermaid
sequenceDiagram
    participant P as Phone (passkey)
    participant H as Hie backend
    participant S as Stellar
    P->>H: What I want to do
    H->>S: Read balances and rules
    H-->>P: The exact action, as a challenge
    P->>P: Face ID or fingerprint signs it
    P->>H: Signature
    H->>S: Simulate, pay the fee, send
    S->>S: The wallet contract checks the signature and its rules
    S-->>H: Settled
    H-->>P: Receipt
```

### Family access: a limit the server can't break

1. The owner approves a new **context rule** on their wallet. It holds the family member's passkeys and covers only the USDC contract.
2. OpenZeppelin's **spending-limit policy** is attached to that rule with an amount and a rolling period.
3. When the member takes money, they sign with their own passkey. Stellar checks the signature **and** the limit.

The limit doesn't depend on our server. Even if it were hacked, this access could never pay out more than the limit, or anything at all without the member's passkey. The owner can change the limit, pause or remove the person at any time.

### Split Pay

A link is a rule of the same kind, but its key belongs to this server, because the people who will join aren't known yet. The owner's one approval fixes the total and the end date on the wallet. The money stays in the wallet until someone joins.

### Earn

The user's wallet supplies USDC to a [Blend](https://www.blend.capital) pool in its own name. One passkey approval covers the deposit and the USDC transfer inside it. The rate and the balance are read from the pool, never from our database.

### Contracts on Stellar mainnet

Hie wrote no contracts of its own. It builds on published ones.

| What | Address |
|---|---|
| Smart wallet code (`stellar-accounts` v0.8.0) | WASM `c514d35ea67eaea9bfc1fb3327854c0c06111bc1ddebd4fe217c504c1004b9e1` |
| Passkey verifier | [`CB7HENHJ…Q5YR`](https://stellar.expert/explorer/public/contract/CB7HENHJ7NF34I5FFXQK7D5I3WWQRGB5O5XO77D3NXMT7LM7LOKRQ5YR) |
| Spending-limit policy | [`CDB2CVES…3UG`](https://stellar.expert/explorer/public/contract/CDB2CVES2QMAL73US4EEAM43B4V3MBEP4K6I2UM7XZ25O4GGQE5CY3UG) |
| USDC | [`CCW67TSZ…MI75`](https://stellar.expert/explorer/public/contract/CCW67TSZV3SSS2HXMBQ5JFGCKJNXKZM7UQUWUZPUTHXSTZLEO7SJMI75) |
| Blend pool used by Earn ("Fixed v2.1") | [`CBAKAZUE…QWAO`](https://stellar.expert/explorer/public/contract/CBAKAZUEJBAFA2DCGBRS2WKJT3FNIMJBHTFL76AY7XMAVEINQNNIQWAO) |
| Circle CCTP forwarder | [`CBZL2IH7…DF5T`](https://stellar.expert/explorer/public/contract/CBZL2IH7F6BIDAA3WBNXYKIXSATJGMSW7K5P5MJ6STX5RXN47TZJDF5T) |

The server compares the wallet and verifier code on the network with pinned hashes before it uses them.

## Run it

You need the latest stable Rust and PostgreSQL.

```bash
git clone https://github.com/ANAVHEOBA/HieBackend && cd HieBackend
createdb hie
```

Put this in `.env`:

```bash
DATABASE_URL=postgres://localhost/hie
HIE_WEBAUTHN_RP_ID=localhost
HIE_WEBAUTHN_ORIGIN=http://localhost:3005
HIE_BIND_ADDR=127.0.0.1:8080
```

```bash
cargo run --locked
```

The database tables are created on startup. Then run the [frontend](https://github.com/ANAVHEOBA/hie-frontend) and open `http://localhost:3005`. `HIE_WEBAUTHN_ORIGIN` must be the exact address in the browser, or sign-in is refused.

This is enough to start the API. Signing in needs the Google keys, and moving money needs a funded fee wallet:

| Setting | Needed for |
|---|---|
| `GOOGLE_CLIENT_ID`, `GOOGLE_CLIENT_SECRET` | Sign-in. Register `<origin>/auth/google/callback` with Google |
| `HIE_STELLAR_SOURCE_ACCOUNT`, `HIE_STELLAR_SOURCE_SECRET` | The account that pays network fees |
| `HIE_STELLAR_RPC_URL` | Your own Stellar RPC. Default: `https://mainnet.sorobanrpc.com` |
| `LINQ_API_KEY`, `LINQ_API_WEBHOOK_SECRET`, `LINQ_BASE_URL` | Identity checks and naira |
| `HIE_STELLAR_SOURCE_MNEMONIC`, `HIE_BASE_FUNDER_PRIVATE_KEY`, `HIE_RPC_<CHAIN>` | Deposits from other chains (not in the app yet) |
| `HIE_DISABLE_WORKERS` | Set it to run the API without background jobs |
| `PORT` | Set by most hosts. Wins over `HIE_BIND_ADDR` |

> The server always talks to Stellar **mainnet**, where money is real. Only the tests can use the test network.

A `Dockerfile` is included. Production runs on Railway and deploys from `main`.

## Test it

The tests make their own databases, so the PostgreSQL user must be allowed to create them.

```bash
DATABASE_URL=postgres://localhost/postgres HIE_DISABLE_WORKERS=1 cargo test --lib --tests
```

Family, Split and Earn each also have a test that runs the whole feature against the real contracts on **Stellar's test network**: it makes wallets, signs with a software passkey, moves play money and, for Family, checks that the network refuses to go over the limit.

```bash
export HIE_TEST_NETWORK=testnet HIE_DISABLE_WORKERS=1
export HIE_STELLAR_SOURCE_ACCOUNT=G…  # a funded test account
export HIE_STELLAR_SOURCE_SECRET=S…   # it issues the play USDC
export HIE_TEST_EARN_POOL=C…          # a Blend test pool for that USDC (Earn only)
cargo test --lib the_test_network -- --ignored --test-threads=1
```

## API

Requests carry a session cookie. Errors look like `{"error":"insufficient_balance"}`. Anything that moves money has two steps: the first returns exactly what will be signed, the second takes the passkey's signature.

| Group | Endpoints |
|---|---|
| Sign-in | `GET /auth/google/start`, `GET /auth/me`, `POST /auth/sign-out`, `POST /auth/passkeys/{register,add,login}/{start,finish}`, `POST /auth/username`, `/auth/pin` |
| Wallet | `POST /wallet/stellar/deploy`, `GET /wallet/stellar`, `GET /wallet/balance` |
| Hie tags | `GET /transfers/recipients/{tag}`, `POST /transfers/prepare`, `POST /transfers/{id}/send`, `GET /transfers` |
| Stellar wallets | `GET /crypto/recipients/{address}`, `POST /crypto/intents`, `POST /crypto/intents/{id}/send`, `/crypto/saved-addresses` |
| Family | `GET /family`, `POST /family/prepare`, `POST /family/{id}/changes`, `POST /family/changes/{id}/approve`, `POST /family/{id}/take` |
| Split | `/split-links`, `POST /split-links/{id}/approve`, `POST /split-links/{id}/cancel`, `/split-links/join/{code}` |
| Earn | `GET /earn`, `/earn/moves`, `POST /earn/moves/{id}/approve` |
| Naira | `/kyc`, `GET /offramp/quote`, `/offramp/orders`, `GET /onramp/quote`, `/onramp/orders`, `POST /webhooks/linq` |

The full list is in [`src/auth/routes.rs`](src/auth/routes.rs).

## Money safety

- **What was shown is what is signed.** The action is stored when it is shown and rebuilt from there, never from what the browser sends back.
- **Two taps can't pay twice.** A payment is claimed once in the database, and its approval works once on Stellar.
- **No lost payments.** The transaction's hash is saved before it is sent. If the answer never comes, a background job asks the network what happened.
- **Closing the app doesn't stop a payment** that was already approved.
- **PINs** are stored as Argon2id hashes and lock after 5 wrong tries.

## What to know

- Hie holds the money for a moment in two cases: naira deposits reach our account before we forward them, and payments that need a memo pass through it, because a smart wallet can't attach one.
- Money in Earn is not insured. Borrowers may fail to repay, or Blend's contracts may have a bug. Withdrawals wait if the whole pool is lent out.
- Relaying USDC from other chains with Circle's CCTP is written, but the app doesn't offer it yet.
- There has been no independent security audit of Hie.

## Where things are

```
src/stellar/    wallets, payments, family rules, split rules, Earn: everything signed
src/auth/       endpoints, sessions, limits, background jobs
migrations/     the database, applied on startup
tests/          whole-API tests
```
