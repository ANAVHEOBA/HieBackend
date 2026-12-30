use axum::{
    Json,
    http::StatusCode,
    response::{IntoResponse, Response},
};
use serde::Serialize;
use webauthn_rs::prelude::WebauthnError;

pub(super) enum AuthError {
    OriginRejected,
    RegistrationUnavailable,
    CredentialRejected,
    AppSessionRequired,
    PasskeyAlreadyRegistered,
    GoogleSignInDisabled,
    GoogleSignInRejected,
    GoogleUnavailable,
    WalletAccessRequired,
    PasskeyLoginFailed,
    UsernameInvalid,
    UsernameTaken,
    UsernameAlreadySet,
    UsernameNotFound,
    /// Linq is not configured on this deployment (no API key). Shared by KYC
    /// and the offramp.
    LinqUnavailable,
    /// Linq refused the request (bad NIN, bad bank/refund address, etc.); its
    /// message, when present, is relayed to the client.
    LinqRejected(Option<String>),
    /// Linq rate limit hit.
    LinqRateLimited,
    /// Transport failure, decode failure, or an upstream/credential problem on
    /// our side — retryable, details stay in the logs.
    LinqProviderUnavailable,
    /// Tried to verify before creating the Linq customer.
    KycProfileRequired,
    /// KYC pre-flight validation failed; the payload names the field.
    KycInvalidInput(&'static str),
    /// The before-checker gate: the user's tier is below what the action needs.
    KycUpgradeRequired { current: i16, required: i16 },
    /// Offramp pre-flight validation failed; the payload names the field.
    OfframpInvalidInput(&'static str),
    /// No transaction PIN is set for this account yet.
    PinNotSet,
    /// Too many wrong PINs — temporarily locked.
    PinLocked,
    /// Wrong transaction PIN; the payload is attempts remaining.
    PinIncorrect(u8),
    /// PIN set/change validation failed; the payload names the problem.
    PinInvalidInput(&'static str),
    /// No offramp order with that id belongs to this user.
    OfframpOrderNotFound,
    /// An onramp payout instruction was invalid; the field names the problem.
    OnrampInvalidInput(&'static str),
    /// No onramp order with that id belongs to this user.
    OnrampOrderNotFound,
    /// A concurrent create for the same idempotency key is still in flight.
    OnrampProcessing,
    /// No saved beneficiary with that id belongs to this user.
    BeneficiaryNotFound,
    /// A payment needs a passkey to authorize it, and the user has none.
    PaymentAuthRequired,
    /// The user has no linked Stellar smart wallet to send the deposit from.
    WalletNotLinked,
    /// No second passkey on the account to register as a wallet signer.
    AddSignerNoTarget,
    /// The offramp deposit can only be sent on-chain for a Stellar order.
    OfframpSendUnsupportedChain,
    /// The order isn't in a state where we send its deposit (manual deposit,
    /// already sent, or terminal/expired).
    OfframpNotSendable,
    /// A concurrent submit-send for this order is already broadcasting.
    OfframpSendInProgress,
    /// The on-chain deposit send failed; the variant carries the reason.
    Transfer(crate::stellar::TransferError),
    /// A Hie tag payment the user has to correct; the code says how.
    TransferInvalid(&'static str),
    TransferNotFound,
    TransferRateLimited,
    /// The payment authorization is missing, expired, or already used.
    PaymentAuthInvalid,
    /// A webhook arrived but no secret is configured to verify it.
    LinqWebhookUnconfigured,
    /// A webhook's X-Linq-Signature was missing or did not match.
    LinqWebhookSignatureInvalid,
    /// A signature-valid webhook whose body was not parseable JSON.
    LinqWebhookBadPayload,
    Wallet(crate::stellar::WalletError),
    Storage(sqlx::Error),
    ChallengeGeneration(WebauthnError),
}

impl From<sqlx::Error> for AuthError {
    fn from(error: sqlx::Error) -> Self {
        Self::Storage(error)
    }
}

#[derive(Serialize)]
struct ErrorBody {
    error: &'static str,
    /// A human-readable detail, used by the KYC errors that relay an upstream
    /// message or name a rejected field. Omitted from the JSON when absent.
    #[serde(skip_serializing_if = "Option::is_none")]
    message: Option<String>,
}

impl IntoResponse for AuthError {
    fn into_response(self) -> Response {
        // KYC errors that carry a message are handled first so the rest can
        // stay simple `(status, code)` pairs.
        let (status, error, message): (StatusCode, &'static str, Option<String>) = match self {
            Self::KycInvalidInput(field) => {
                return (
                    StatusCode::BAD_REQUEST,
                    Json(ErrorBody {
                        error: "kyc_invalid_input",
                        message: Some(field.to_owned()),
                    }),
                )
                    .into_response();
            }
            Self::OfframpInvalidInput(field) => {
                return (
                    StatusCode::BAD_REQUEST,
                    Json(ErrorBody {
                        error: "offramp_invalid_input",
                        message: Some(field.to_owned()),
                    }),
                )
                    .into_response();
            }
            Self::OnrampInvalidInput(field) => {
                return (
                    StatusCode::BAD_REQUEST,
                    Json(ErrorBody {
                        error: "onramp_invalid_input",
                        message: Some(field.to_owned()),
                    }),
                )
                    .into_response();
            }
            Self::PinNotSet => {
                return (
                    StatusCode::BAD_REQUEST,
                    Json(ErrorBody {
                        error: "pin_not_set",
                        message: None,
                    }),
                )
                    .into_response();
            }
            Self::PinLocked => {
                return (
                    StatusCode::FORBIDDEN,
                    Json(ErrorBody {
                        error: "pin_locked",
                        message: Some("Too many attempts — try again in 15 minutes.".to_owned()),
                    }),
                )
                    .into_response();
            }
            Self::PinIncorrect(remaining) => {
                return (
                    StatusCode::BAD_REQUEST,
                    Json(ErrorBody {
                        error: "incorrect_pin",
                        message: Some(remaining.to_string()),
                    }),
                )
                    .into_response();
            }
            Self::PinInvalidInput(field) => {
                return (
                    StatusCode::BAD_REQUEST,
                    Json(ErrorBody {
                        error: "pin_invalid_input",
                        message: Some(field.to_owned()),
                    }),
                )
                    .into_response();
            }
            Self::LinqRejected(detail) => {
                return (
                    StatusCode::BAD_REQUEST,
                    Json(ErrorBody {
                        error: "linq_rejected",
                        message: detail,
                    }),
                )
                    .into_response();
            }
            Self::KycUpgradeRequired { current, required } => {
                return (
                    StatusCode::FORBIDDEN,
                    Json(ErrorBody {
                        error: "kyc_upgrade_required",
                        message: Some(format!("tier {required} required (currently tier {current})")),
                    }),
                )
                    .into_response();
            }
            _ => match self {
                Self::OriginRejected => (StatusCode::FORBIDDEN, "origin_rejected", None),
                Self::RegistrationUnavailable => {
                    (StatusCode::GONE, "registration_unavailable", None)
                }
                Self::CredentialRejected => (StatusCode::BAD_REQUEST, "credential_rejected", None),
                // Handled with bodies in the outer match; listed for exhaustiveness.
                Self::PinNotSet | Self::PinLocked | Self::PinIncorrect(_) | Self::PinInvalidInput(_) => {
                    (StatusCode::BAD_REQUEST, "pin_rejected", None)
                }
                Self::AppSessionRequired => (StatusCode::UNAUTHORIZED, "sign_in_required", None),
                Self::PasskeyAlreadyRegistered => {
                    (StatusCode::CONFLICT, "passkey_already_registered", None)
                }
                Self::GoogleSignInDisabled => {
                    (StatusCode::NOT_FOUND, "google_sign_in_disabled", None)
                }
                Self::GoogleSignInRejected => {
                    (StatusCode::BAD_REQUEST, "google_sign_in_rejected", None)
                }
                Self::GoogleUnavailable => {
                    (StatusCode::SERVICE_UNAVAILABLE, "google_unavailable", None)
                }
                Self::WalletAccessRequired => {
                    (StatusCode::UNAUTHORIZED, "wallet_access_required", None)
                }
                Self::PasskeyLoginFailed => (StatusCode::UNAUTHORIZED, "passkey_login_failed", None),
                Self::UsernameInvalid => (StatusCode::BAD_REQUEST, "username_invalid", None),
                Self::UsernameTaken => (StatusCode::CONFLICT, "username_taken", None),
                Self::UsernameAlreadySet => (StatusCode::CONFLICT, "username_already_set", None),
                Self::UsernameNotFound => (StatusCode::NOT_FOUND, "username_not_found", None),
                Self::LinqUnavailable => (StatusCode::SERVICE_UNAVAILABLE, "linq_unavailable", None),
                Self::LinqRateLimited => (StatusCode::TOO_MANY_REQUESTS, "linq_rate_limited", None),
                Self::LinqProviderUnavailable => {
                    (StatusCode::SERVICE_UNAVAILABLE, "linq_provider_unavailable", None)
                }
                Self::KycProfileRequired => (StatusCode::CONFLICT, "kyc_profile_required", None),
                Self::BeneficiaryNotFound => {
                    (StatusCode::NOT_FOUND, "beneficiary_not_found", None)
                }
                Self::PaymentAuthRequired => {
                    (StatusCode::FORBIDDEN, "payment_authorization_required", None)
                }
                Self::PaymentAuthInvalid => {
                    (StatusCode::GONE, "payment_authorization_invalid", None)
                }
                Self::OfframpOrderNotFound => {
                    (StatusCode::NOT_FOUND, "offramp_order_not_found", None)
                }
                Self::OnrampOrderNotFound => {
                    (StatusCode::NOT_FOUND, "onramp_order_not_found", None)
                }
                Self::OnrampProcessing => (StatusCode::CONFLICT, "onramp_processing", None),
                Self::LinqWebhookUnconfigured => {
                    (StatusCode::SERVICE_UNAVAILABLE, "linq_webhook_unconfigured", None)
                }
                Self::LinqWebhookSignatureInvalid => {
                    (StatusCode::UNAUTHORIZED, "invalid_signature", None)
                }
                Self::LinqWebhookBadPayload => (StatusCode::BAD_REQUEST, "invalid_payload", None),
                Self::WalletNotLinked => (StatusCode::CONFLICT, "wallet_not_linked", None),
                Self::TransferInvalid(code) => (StatusCode::BAD_REQUEST, code, None),
                Self::TransferNotFound => (StatusCode::NOT_FOUND, "transfer_not_found", None),
                Self::TransferRateLimited => {
                    (StatusCode::TOO_MANY_REQUESTS, "transfer_rate_limited", None)
                }
                Self::AddSignerNoTarget => (StatusCode::CONFLICT, "no_device_to_add", None),
                Self::OfframpSendUnsupportedChain => {
                    (StatusCode::BAD_REQUEST, "offramp_send_unsupported_chain", None)
                }
                Self::OfframpNotSendable => {
                    (StatusCode::CONFLICT, "offramp_not_sendable", None)
                }
                Self::OfframpSendInProgress => {
                    (StatusCode::CONFLICT, "offramp_send_in_progress", None)
                }
                Self::Wallet(error) => {
                    let (status, code) = error.http_error();
                    (status, code, None)
                }
                Self::Transfer(error) => {
                    let (status, code) = error.http_error();
                    (status, code, None)
                }
                Self::Storage(source) => {
                    tracing::error!(error = %source, "auth database operation failed");
                    (StatusCode::INTERNAL_SERVER_ERROR, "registration_failed", None)
                }
                Self::ChallengeGeneration(source) => {
                    tracing::error!(error = %source, "WebAuthn registration start failed");
                    (StatusCode::INTERNAL_SERVER_ERROR, "registration_failed", None)
                }
                // The message-bearing variants return early above.
                Self::KycInvalidInput(_)
                | Self::OfframpInvalidInput(_)
                | Self::OnrampInvalidInput(_)
                | Self::LinqRejected(_)
                | Self::KycUpgradeRequired { .. } => {
                    unreachable!("handled before the inner match")
                }
            },
        };

        (status, Json(ErrorBody { error, message })).into_response()
    }
}
