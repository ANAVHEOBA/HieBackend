use axum::{
    Router,
    http::{HeaderValue, header},
    middleware,
    response::Response,
    routing::{get, post},
};
use std::sync::Arc;

use super::{
    pin,
    controller::{self, AuthState},
    crypto, deposits, earn, family, google, linq, offramp, passkey_login, reconfig, session, split, transfers, username, wallet,
    wallet_access,
};

pub(super) fn router(state: AuthState) -> Router {
    let state = Arc::new(state);
    // Background workers that sign/move funds on-chain or against the live DB.
    // Disabled when HIE_DISABLE_WORKERS is set, so a second (e.g. local-rescue)
    // instance pointed at the production DB cannot duplicate the money-movers
    // the deployed instance already runs. Prod leaves the var unset → unchanged.
    if std::env::var_os("HIE_DISABLE_WORKERS").is_none() {
        // Deploy wallets for accounts that predate auto-deploy (or whose
        // deploy failed every retry).
        wallet::spawn_backfill(state.clone());
        // Relay USDC arriving on per-user Base addresses to Stellar via CCTP.
        deposits::spawn_deposit_watcher(state.clone());
        // Safety net for offramp orders: drain stored webhooks and poll open orders.
        offramp::spawn_offramp_reconciler(state.clone());
        transfers::spawn_reconciler(state.clone());
        family::spawn_reconciler(state.clone());
        split::spawn_reconciler(state.clone());
        earn::spawn_reconciler(state.clone());
    } else {
        tracing::warn!("HIE_DISABLE_WORKERS set — background wallet/deposit/offramp workers are OFF");
    }
    // Keep the NGN rate and bank list warm so quote/banks answer from memory.
    offramp::spawn_rate_refresher();
    offramp::spawn_banks_loader();
    Router::new()
        .route("/auth/google/start", get(google::start))
        .route("/auth/google/callback", get(google::callback))
        .route("/auth/me", get(session::me))
        .route("/auth/sign-out", post(session::sign_out))
        .route(
            "/auth/passkeys/register/start",
            post(controller::start_registration),
        )
        .route(
            "/auth/passkeys/register/finish",
            post(controller::finish_registration),
        )
        .route(
            "/auth/passkeys/add/start",
            post(controller::start_add_passkey),
        )
        .route(
            "/auth/passkeys/add/finish",
            post(controller::finish_add_passkey),
        )
        .route("/auth/passkeys/login/start", post(passkey_login::start))
        .route("/auth/passkeys/login/finish", post(passkey_login::finish))
        .route(
            "/auth/passkeys/login/start-discoverable",
            post(passkey_login::start_discoverable),
        )
        .route(
            "/auth/passkeys/login/finish-discoverable",
            post(passkey_login::finish_discoverable),
        )
        .route(
            "/auth/passkeys/wallet-access/start",
            post(wallet_access::start),
        )
        .route(
            "/auth/passkeys/wallet-access/finish",
            post(wallet_access::finish),
        )
        .route("/auth/pin", get(pin::status).post(pin::set))
        .route("/auth/pin/verify", post(pin::verify))
        .route("/auth/username", post(username::claim))
        .route("/users/{username}", get(username::lookup))
        .route("/kyc", get(linq::status))
        .route("/kyc/customer", post(linq::create_customer))
        .route("/kyc/verify", post(linq::verify))
        .route("/offramp/quote", get(offramp::quote))
        .route("/offramp/banks", get(offramp::banks))
        .route("/offramp/verify-bank", post(offramp::verify_bank))
        .route(
            "/offramp/beneficiaries",
            post(offramp::create_beneficiary).get(offramp::list_beneficiaries),
        )
        .route(
            "/offramp/beneficiaries/{id}",
            axum::routing::delete(offramp::delete_beneficiary),
        )
        .route("/offramp/orders/authorize", post(offramp::authorize))
        .route("/offramp/orders/prepare", post(offramp::prepare_payment))
        .route("/offramp/orders", post(offramp::create).get(offramp::list))
        .route("/offramp/orders/{id}", get(offramp::get))
        .route("/offramp/orders/{id}/refresh", post(offramp::refresh))
        .route("/offramp/orders/{id}/receipt", get(offramp::receipt))
        .route("/offramp/orders/{id}/send", post(offramp::submit_send))
        .route("/onramp/quote", get(offramp::quote_onramp))
        .route(
            "/onramp/orders",
            post(offramp::create_onramp).get(offramp::list_onramp),
        )
        .route("/onramp/orders/{id}", get(offramp::get_onramp))
        .route("/onramp/orders/{id}/refresh", post(offramp::refresh_onramp))
        .route("/onramp/orders/{id}/receipt", get(offramp::receipt_onramp))
        .route("/webhooks/linq", post(offramp::webhook))
        .route("/transfers", get(transfers::list))
        .route("/transfers/prepare", post(transfers::prepare))
        .route("/transfers/people", get(transfers::people))
        .route("/transfers/recipients/{tag}", get(transfers::recipient))
        .route("/transfers/{id}", get(transfers::get))
        .route("/transfers/{id}/send", post(transfers::send))
        .route("/family", get(family::list))
        .route("/family/prepare", post(family::prepare_add))
        .route("/family/{id}/changes", post(family::prepare_change))
        .route("/family/{id}/name", post(family::rename))
        .route("/family/{id}/take", post(family::prepare_take))
        .route("/family/changes/{id}", get(family::get_change))
        .route("/family/changes/{id}/approve", post(family::approve))
        .route("/split-links", get(split::list).post(split::create))
        .route("/split-links/{id}", get(split::get))
        .route("/split-links/{id}/approve", post(split::approve))
        .route("/split-links/{id}/cancel", post(split::cancel))
        .route("/split-links/join/{code}", get(split::preview).post(split::join))
        .route("/earn", get(earn::summary))
        .route("/earn/moves", get(earn::list).post(earn::create))
        .route("/earn/moves/{id}", get(earn::get))
        .route("/earn/moves/{id}/approve", post(earn::approve))
        .route("/crypto/recipients/{address}", get(crypto::recipient))
        .route("/crypto/intents", post(crypto::create_intent))
        .route("/crypto/intents/{id}", get(transfers::get))
        .route("/crypto/intents/{id}/send", post(transfers::send))
        .route(
            "/crypto/saved-addresses",
            get(crypto::list_saved).post(crypto::save),
        )
        .route(
            "/crypto/saved-addresses/{id}",
            axum::routing::delete(crypto::delete_saved),
        )
        .route("/wallet/addresses", get(deposits::addresses))
        .route("/wallet/deposits", get(deposits::list))
        .route("/wallet/balance", get(wallet::balance))
        .route("/wallet/stellar", get(wallet::status))
        .route("/wallet/stellar/prepare", post(wallet::prepare))
        .route("/wallet/stellar/confirm", post(wallet::confirm))
        .route("/wallet/stellar/deploy", post(wallet::deploy))
        .route("/wallet/reconfig/prepare", post(reconfig::prepare))
        .route("/wallet/reconfig/sign", post(reconfig::sign))
        .layer(middleware::map_response(no_store))
        .with_state(state)
}

async fn no_store(mut response: Response) -> Response {
    response
        .headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    response.headers_mut().insert(
        header::REFERRER_POLICY,
        HeaderValue::from_static("no-referrer"),
    );
    response
}
