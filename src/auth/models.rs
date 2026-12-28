use serde::{Deserialize, Serialize};
use uuid::Uuid;
use webauthn_rs::prelude::{CreationChallengeResponse, RegisterPublicKeyCredential};

#[derive(Serialize)]
pub(super) struct RegistrationOptions {
    pub registration_id: Uuid,
    #[serde(flatten)]
    pub options: CreationChallengeResponse,
}

#[derive(Deserialize)]
pub(super) struct RegistrationFinish {
    pub registration_id: Uuid,
    pub credential: RegisterPublicKeyCredential,
}

#[derive(Serialize)]
pub(super) struct RegisteredUser {
    pub user_id: Uuid,
}
