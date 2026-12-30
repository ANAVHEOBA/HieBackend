use sqlx::PgPool;
use sqlx::types::Json as DbJson;
use uuid::Uuid;
use webauthn_rs::prelude::{CredentialID, Passkey, Webauthn};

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

    /// What the device's passkey picker shows. Phones share passkeys between
    /// browsers, so two accounts must not look the same.
    async fn passkey_names(&self, user: Option<Uuid>) -> Result<(String, String), AuthError> {
        let (email, tag): (Option<String>, Option<String>) =
            sqlx::query_as("SELECT email, username FROM users WHERE id = $1")
                .bind(user)
                .fetch_optional(&self.pool)
                .await?
                .unwrap_or_default();
        let tag = tag.map(|tag| format!("@{tag}"));
        let name = email
            .or_else(|| tag.clone())
            .unwrap_or_else(|| "Hie account".to_owned());
        Ok((name.clone(), tag.unwrap_or(name)))
    }

    pub(super) async fn start_registration(
        &self,
        browser_id: Uuid,
        existing_user: Option<Uuid>,
    ) -> Result<RegistrationOptions, AuthError> {
        let (name, label) = self.passkey_names(existing_user).await?;
        let registration_id = Uuid::new_v4();
        let user_id = existing_user.unwrap_or_else(Uuid::new_v4);
        let (mut options, state) = self
            .webauthn
            .start_passkey_registration(user_id, &name, &label, None)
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

    /// Start enrolling an additional passkey for a signed-in user — the
    /// "use Face ID on this phone" path. Existing credentials ride the
    /// exclude list so the authenticator creates a new key instead of
    /// offering the one that lives on another device.
    pub(super) async fn start_add_passkey(
        &self,
        browser_id: Uuid,
        user_id: Uuid,
    ) -> Result<RegistrationOptions, AuthError> {
        let existing: Vec<DbJson<Passkey>> = sqlx::query_scalar(
            "SELECT credential FROM passkeys WHERE user_id = $1",
        )
        .bind(user_id)
        .fetch_all(&self.pool)
        .await?;
        if existing.is_empty() {
            // First passkey goes through registration proper (wallet setup).
            return Err(AuthError::RegistrationUnavailable);
        }
        let exclude: Vec<CredentialID> = existing
            .iter()
            .map(|DbJson(passkey)| passkey.cred_id().clone())
            .collect();

        let (name, label) = self.passkey_names(Some(user_id)).await?;
        let registration_id = Uuid::new_v4();
        let (mut options, state) = self
            .webauthn
            .start_passkey_registration(user_id, &name, &label, Some(exclude))
            .map_err(AuthError::ChallengeGeneration)?;
        // COSE -7 is ES256 — keep every credential wallet-eligible.
        options
            .public_key
            .pub_key_cred_params
            .retain(|parameter| parameter.alg == -7);

        crud::insert_challenge(&self.pool, registration_id, browser_id, user_id, true, &state)
            .await?;

        Ok(RegistrationOptions {
            registration_id,
            options,
        })
    }

    pub(super) async fn finish_add_passkey(
        &self,
        browser_id: Uuid,
        session_hash: &[u8; 32],
        user_id: Uuid,
        input: RegistrationFinish,
    ) -> Result<(), AuthError> {
        let challenge =
            crud::find_challenge(&self.pool, input.registration_id, browser_id, Some(session_hash))
                .await?;
        if challenge.user_id != Some(user_id) {
            return Err(AuthError::RegistrationUnavailable);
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
            let discarded =
                crud::discard_challenge(&self.pool, input.registration_id, browser_id).await?;
            return Err(if discarded {
                AuthError::CredentialRejected
            } else {
                AuthError::RegistrationUnavailable
            });
        };

        if crud::insert_added_passkey(&self.pool, input.registration_id, browser_id, user_id, &passkey)
            .await?
        {
            Ok(())
        } else {
            Err(AuthError::RegistrationUnavailable)
        }
    }
}
