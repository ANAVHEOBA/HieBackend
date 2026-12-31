# Hie backend

**Hie is a dollar wallet for Nigeria on Stellar. You share your wallet with family, not your keys.**

Mum can take up to $50 a week with her own passkey, and the wallet itself refuses the 51st dollar. No seed phrase and no shared password.

**[Open the app: usehie.xyz](https://usehie.xyz)** · **[Watch the demo (1:33)](https://youtu.be/W5U40W7bHBE)** · [Frontend code](https://github.com/ANAVHEOBA/hie-frontend) · [API: live](https://hiebackend-production.up.railway.app/auth/me)

This repository is the API, in Rust (axum, PostgreSQL). It prepares each payment, checks the passkey, pays the network fee and follows the payment until the network has settled it.

![A family member tries to take $51 from a $50 limit and the wallet refuses. Then $50 goes through.](docs/the-51st-dollar.gif)

## For judges

| What you score | Where to check it |
|---|---|
| **Working product** | Live on Stellar mainnet with real USDC: [usehie.xyz](https://usehie.xyz). [Demo video](https://youtu.be/W5U40W7bHBE). [Transactions you can open](#check-it-yourself). One command runs Family and Split on Stellar, **with no keys**: [`./scripts/check-on-stellar.sh`](#test-it) |
| **Innovation** | A limit kept by the owner's wallet, and used with the family member's own passkey: [what is new here](#what-is-new-here) |
| **Market fit** | [Who it is for](#who-it-is-for) |
| **Code quality** | [Tests](#test-it), including races, replays and tampered payments. [How money is kept safe](#money-safety). [Where things are](#where-things-are) |

**Not finished, or not ours:** see [What to know](#what-to-know). The post-quantum key is a test and is not in the app. We wrote no contracts of our own.

| The owner sets a limit | Mum sees it at home | $51 is refused | $50 arrives |
|:---:|:---:|:---:|:---:|
| <img src="docs/added.jpg" width="200" alt="Hie app: Mum can now take up to $50 a week from the owner's wallet"> | <img src="docs/mum-home.jpg" width="200" alt="Hie app on Mum's phone: @ada shares with you, $50 you can take, with a Take button"> | <img src="docs/take51.jpg" width="200" alt="Hie app: 51 dollars shown in red with the message That's too much. You can take $50 now"> | <img src="docs/taken.jpg" width="200" alt="Hie app: $50 is yours. It is in your Hie wallet, ready to use"> |

<sub>Real app screens with sample names and amounts.</sub>

**Contents:** [Who it is for](#who-it-is-for) · [What is new here](#what-is-new-here) · [What it does](#what-it-does) · [How it uses Stellar](#how-it-uses-stellar) · [Check it yourself](#check-it-yourself) · [Post-quantum backup key](#post-quantum-backup-key-experimental) · [Run it](#run-it) · [Test it](#test-it) · [API](#api) · [Money safety](#money-safety) · [What to know](#what-to-know)

## Who it is for

**The person in a family who holds the money.** A daughter working in Lagos, or abroad, whose mum asks for money every week. Today she can send it again and again, or hand over her card and PIN and hope.

**The person who asks.** Mum opens the app, sees what she can take, and takes it. She doesn't have to call and ask, and she never holds the key to everything.

**Why dollars, and why Nigeria.** Nigeria ranks third in the world in [Chainalysis' 2026 crypto adoption index](https://www.chainalysis.com/blog/2026-global-crypto-adoption-index/). In its [2025 report on the region](https://www.chainalysis.com/blog/subsaharan-africa-crypto-adoption-2025/), Chainalysis says inflation and trouble getting foreign currency have made stablecoins attractive there.

**What makes it usable for a parent:** Face ID instead of a seed phrase, no XLM to buy, and naira in from and out to a Nigerian bank account.

## What is new here

Shared wallets and spending limits are not new, and other teams work on family money too. This is what Hie does differently:

| The usual way | Hie |
|---|---|
| The limit is a number in a company's database | The limit is a rule in the owner's own wallet contract. Our server can't go past it |
| You share a card, a PIN or a key | Each person uses their own passkey, and it only opens what they were given |
| You send the allowance first, and it is gone | The money stays with the owner until it is taken |
| Taking access back means changing the key or the card | Pausing or removing someone is one approval on the wallet |

The same idea also powers **Split Pay**: a link is a rule on the wallet with a fixed total and an end date, so money for ten people doesn't have to leave the wallet first.

On Stellar, this joins OpenZeppelin's context rules and spending-limit policy with passkeys in a consumer app that is live on mainnet. The code is in [`src/stellar/family.rs`](src/stellar/family.rs) and [`src/stellar/split.rs`](src/stellar/split.rs).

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

<img src="docs/split.jpg" width="200" alt="Hie app: Split Pay, $50 for 10 people, each person gets $5"> <img src="docs/earn.jpg" width="200" alt="Hie app: savings of $25.12 at about 4.6% a year, with Take out and Add money">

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

## Check it yourself

These are from a run of our own tests on Stellar's **test network** on 31 December 2026, with play money. Open any of them:

| What happened | Transaction |
|---|---|
| The owner adds a family member with a limit of 5 a week | [`045348fa…`](https://stellar.expert/explorer/testnet/tx/045348fac7c4a507f7438a1842fda2fec10a75df03f22f8e83fde1f6bfc21f93) |
| The member takes 3 with their own passkey | [`c0867b3b…`](https://stellar.expert/explorer/testnet/tx/c0867b3bdef5fdee43b829e3c05244464f6060799816bfe0f235c1ca73bb5113) |
| The member takes the last 2 | [`149a7dc1…`](https://stellar.expert/explorer/testnet/tx/149a7dc15b599ed444d947c8dbdcfc9f31fea4ac6361cd9ac7abc061482f3658) |
| The owner raises the limit | [`d48db7dc…`](https://stellar.expert/explorer/testnet/tx/d48db7dc635aebb15fbdc5ff60fb1a328e15b68be1723e33e03c0777bb6bc3e1) |
| The owner pauses the member | [`c686bc8d…`](https://stellar.expert/explorer/testnet/tx/c686bc8dbebfff0341180fcd58f4f7032ee7ee12e0d48b0e81a9cfd840ff19c5) |
| The owner removes the member | [`3d6808fc…`](https://stellar.expert/explorer/testnet/tx/3d6808fc24ebda3c5f4839be4925db1e4a8af5f83e63e8e9f73c9f27542f3623) |
| A Split link is approved, with a total and an end date | [`c8b4e55d…`](https://stellar.expert/explorer/testnet/tx/c8b4e55d08327d217e349011af1b511a951243824d906aed20fa2140a7abd2cc) |
| The first person on the link gets their share | [`be4269c2…`](https://stellar.expert/explorer/testnet/tx/be4269c2ad6c5f38e64181718e130bb98b89e606d0b2aba3a8e191c8690c7708) |
| Stellar checks a post-quantum (ML-DSA-65) signature made by our code | [`75cec0f4…`](https://stellar.expert/explorer/testnet/tx/75cec0f46a962a69af31bfe3712b9e74b2b842447a92fd77bc5d0525bd151c00) |

The two transactions in the [demo video](https://youtu.be/W5U40W7bHBE): [the limit is saved](https://stellar.expert/explorer/testnet/tx/e249a3595b1dc083b93144fe9fc6648288e6f15d7466a0ebbca5527ad2f87968), [Mum takes $1](https://stellar.expert/explorer/testnet/tx/0f47c2e0eb6a72eafeb652fee8d7f05e527cb6a0ccf65a12e2befb268b461cc3).

A refused payment has no transaction to link: the network turns it down in simulation, so it is never sent. The test asks for it directly, skipping our own checks, and passes only if the wallet refuses.

The live app uses the same code on mainnet, with the contracts listed above.

## Post-quantum backup key (experimental)

> This is **not in the live app**. It is code and tests for the next step.

Passkeys use P-256 signatures, which a large quantum computer could one day forge. Stellar's Protocol 30 can check ML-DSA, a signature standard (NIST FIPS 204) built to resist that.

[`src/stellar/ml_dsa.rs`](src/stellar/ml_dsa.rs) prepares a **backup key** of that kind for a Hie wallet:

- The private key would stay on the user's device. The server only sees the public key and signatures.
- An ML-DSA-65 public key is 1,952 bytes, too big for the wallet's 256-byte limit. So the wallet would store a 33-byte fingerprint, and the full key travels with each signature.
- It signs the same 32-byte challenge a passkey signs, so the payment flow doesn't change.

**What works today:** our code makes a signature in the exact format, and a verifier contract on Stellar's test network accepts it and refuses it after one changed bit. See the last transaction in the table above.

**What is missing:** adding the key to a wallet, and a screen for it. It would also be a backup, not full protection: while the passkey can still sign alone, the wallet is only as strong as the passkey.

The verifier contract is not ours. It is [Bellwether](https://github.com/UranusLin/bellwether) (MIT), another project in this hackathon.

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

### See it work on Stellar, with no keys

```bash
./scripts/check-on-stellar.sh
```

It makes a throwaway account on **Stellar's test network**, then runs Family access, Split Pay and the ML-DSA check with play money: real wallets, a software passkey, real transactions. For Family it also asks the wallet directly for more than the limit, skipping our own checks, and passes only if the wallet refuses. At the end it prints a link to every transaction it sent.

You need Rust, the [Stellar CLI](https://developers.stellar.org/docs/tools/cli/install-cli), and either Docker or PostgreSQL. With your own PostgreSQL, set `DATABASE_URL`. The tests take about two minutes after the first build.

Earn has a test like this too (`the_test_network_takes_savings_in_and_gives_them_back`). It isn't in the script because it needs a Blend pool set up for the play USDC, in `HIE_TEST_EARN_POOL`.

| Tests | What they check | Last run |
|---|---|---|
| Local | Sign-in, payments, limits, usernames, naira orders, split shares | 31 Dec 2026: 59 passed |
| Family, test network | Limit, two takes at once, pause, new phone, removal, and that the wallet refuses to go over | 31 Dec 2026: passed |
| Split, test network | Everyone is paid once and never more than the total | 31 Dec 2026: passed |
| ML-DSA, test network | A good signature is accepted, a changed one refused | 31 Dec 2026: passed |
| Earn, test network | Money goes into Blend and comes back | Needs a test pool, so not part of that run |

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
- If you lose every device that holds your passkey, Hie can't recover the wallet. Passkeys saved to iCloud or Google come back when you sign in on a new phone.
- There has been no independent security audit of Hie.

## Where things are

```
src/stellar/    wallets, payments, family rules, split rules, Earn: everything signed
src/auth/       endpoints, sessions, limits, background jobs
migrations/     the database, applied on startup
tests/          whole-API tests
scripts/        check-on-stellar.sh: the features on the test network, in one command
```
