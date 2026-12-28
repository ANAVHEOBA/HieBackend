use sqlx::PgPool;
use uuid::Uuid;
use webauthn_rs::prelude::Webauthn;

use super::{
    crud,
    error::AuthError,
    models::{RegisteredUser, RegistrationFinish, RegistrationOptions},
    session,
};

pub(super) struct AuthService {
    pool: PgPool,
    pub(super) webauthn: Webauthn,
}

impl AuthService {
    pub(super) fn new(pool: PgPool, webauthn: Webauthn) -> Self {
        Self { pool, webauthn }
    }

    pub(super) async fn start_registration(
        &self,
        browser_id: Uuid,
        existing_user: Option<Uuid>,
    ) -> Result<RegistrationOptions, AuthError> {
        let registration_id = Uuid::new_v4();
        let user_id = existing_user.unwrap_or_else(Uuid::new_v4);
        let (mut options, state) = self
            .webauthn
            .start_passkey_registration(user_id, "Hie account", "Hie account", None)
            .map_err(AuthError::ChallengeGeneration)?;
        // COSE -7 is ES256, the P-256 algorithm supported by the Stellar verifier.
        options
            .public_key
            .pub_key_cred_params
            .retain(|parameter| parameter.alg == -7);

        crud::insert_challenge(
            &self.pool,
            registration_id,
            browser_id,
            user_id,
            existing_user.is_some(),
            &state,
        )
        .await?;

        Ok(RegistrationOptions {
            registration_id,
            options,
        })
    }

    pub(super) async fn finish_registration(
        &self,
        browser_id: Uuid,
        session_hash: Option<&[u8; 32]>,
        require_session: bool,
        input: RegistrationFinish,
    ) -> Result<(RegisteredUser, Uuid, webauthn_rs::prelude::Passkey), AuthError> {
        let challenge =
            crud::find_challenge(&self.pool, input.registration_id, browser_id, session_hash)
                .await?;
        if require_session && challenge.user_id.is_none() {
            return Err(AuthError::AppSessionRequired);
        }
        let state = challenge
            .registration_state
            .ok_or(AuthError::RegistrationUnavailable)?
            .0;

        let Some(passkey) = self
            .webauthn
            .finish_passkey_registration(&input.credential, &state)
            .ok()
            .filter(crate::stellar::is_wallet_passkey)
        else {
            // A terminal verification failure consumes the attempt without creating a user.
            let discarded =
                crud::discard_challenge(&self.pool, input.registration_id, browser_id).await?;
            return Err(if discarded {
                AuthError::CredentialRejected
            } else {
                AuthError::RegistrationUnavailable
            });
        };

        let token = Uuid::new_v4();
        let user_id = crud::complete_registration(
            &self.pool,
            input.registration_id,
            browser_id,
            session_hash,
            &passkey,
            &session::token_hash(token),
        )
        .await?
        .ok_or(AuthError::RegistrationUnavailable)?;

        Ok((RegisteredUser { user_id }, token, passkey))
    }
}
