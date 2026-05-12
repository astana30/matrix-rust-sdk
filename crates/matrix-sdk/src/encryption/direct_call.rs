// Copyright 2026 The Matrix.org Foundation C.I.C.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

//! Direct-call media key envelope helpers.
//!
//! These helpers deliberately do not expose Matrix event JSON, device maps, or
//! Olm internals to SDK consumers. The caller is expected to carry the returned
//! opaque envelope through a separately encrypted room signal.

use std::fmt;
#[cfg(feature = "experimental-send-custom-to-device")]
use std::{collections::BTreeMap, iter, ops::Deref};

use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use matrix_sdk_base::crypto::CollectStrategy;
#[cfg(feature = "experimental-send-custom-to-device")]
use matrix_sdk_base::crypto::EncryptionSyncChanges;
#[cfg(feature = "experimental-send-custom-to-device")]
use matrix_sdk_common::deserialized_responses::ProcessedToDeviceEvent;
#[cfg(feature = "experimental-send-custom-to-device")]
use ruma::{RoomId, UserId, events::AnyToDeviceEvent, serde::Raw, to_device::DeviceIdOrAllDevices};
use serde::{Deserialize, Serialize};
use serde_json::Value;
#[cfg(feature = "experimental-send-custom-to-device")]
use serde_json::{json, value::to_raw_value};
#[cfg(feature = "experimental-send-custom-to-device")]
use zeroize::Zeroize;

use super::Encryption;
use crate::Result;

#[cfg(feature = "experimental-send-custom-to-device")]
const DIRECT_CALL_MEDIA_KEY_EVENT_TYPE: &str = "kz.salemx.direct_call.media_key.v1";
const DIRECT_CALL_MEDIA_KEY_ENVELOPE_VERSION: u8 = 1;
const DIRECT_CALL_MEDIA_KEY_ENVELOPE_ALGORITHM: &str = "m.olm.v1.curve25519-aes-sha2";

/// Conservative device collection policy for direct-call key wrapping.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DirectCallMediaKeyTrustRequirement {
    /// Only devices trusted by cross-signing or local trust may receive the key.
    OnlyTrustedDevices,
    /// Testing/prototype mode that allows all known devices.
    AllDevices,
}

impl From<DirectCallMediaKeyTrustRequirement> for CollectStrategy {
    fn from(value: DirectCallMediaKeyTrustRequirement) -> Self {
        match value {
            DirectCallMediaKeyTrustRequirement::OnlyTrustedDevices => Self::OnlyTrustedDevices,
            DirectCallMediaKeyTrustRequirement::AllDevices => Self::AllDevices,
        }
    }
}

/// Information needed to wrap a per-call media key for a peer.
#[derive(Clone)]
pub struct DirectCallMediaKeyWrapInfo {
    /// Matrix room ID whose encrypted direct-call signal will carry the envelope.
    pub room_id: String,
    /// Direct-call session identifier.
    pub call_id: String,
    /// Matrix user ID of the peer receiving the wrapped media key.
    pub recipient_user_id: String,
    /// Direct-call media intent, for example `audio`.
    pub intent: String,
    /// Opaque identifier for this media key.
    pub key_id: String,
    /// Envelope expiry as milliseconds since the Unix epoch.
    pub expires_at_ms: u64,
    /// Raw media key material, consumed only inside the SDK encryption boundary.
    pub media_key: String,
    /// Device trust policy to apply while selecting recipient devices.
    pub trust_requirement: DirectCallMediaKeyTrustRequirement,
}

impl fmt::Debug for DirectCallMediaKeyWrapInfo {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DirectCallMediaKeyWrapInfo")
            .field("room_id", &"<redacted>")
            .field("call_id", &self.call_id)
            .field("recipient_user_id", &"<redacted>")
            .field("intent", &self.intent)
            .field("key_id", &self.key_id)
            .field("expires_at_ms", &self.expires_at_ms)
            .field("media_key", &"<redacted>")
            .field("trust_requirement", &self.trust_requirement)
            .finish()
    }
}

/// Information needed to unwrap an incoming direct-call media key envelope.
#[derive(Clone, Debug)]
pub struct DirectCallMediaKeyUnwrapInfo {
    /// Expected Matrix room ID from the direct-call signal.
    pub room_id: String,
    /// Expected direct-call session identifier.
    pub call_id: String,
    /// Expected Matrix user ID of the envelope sender.
    pub expected_sender_user_id: String,
    /// Expected Matrix user ID of the local recipient.
    pub expected_recipient_user_id: String,
    /// Expected direct-call media intent, for example `audio`.
    pub intent: String,
    /// Expected opaque media key identifier.
    pub key_id: String,
    /// Local receive time as milliseconds since the Unix epoch.
    pub received_at_ms: u64,
}

/// Opaque envelope that can be carried in a direct-call room signal.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DirectCallMediaKeyEnvelope {
    /// Envelope format version.
    pub version: u8,
    /// Encryption algorithm label for the opaque envelope.
    pub algorithm: String,
    /// Matrix room ID whose encrypted direct-call signal carries this envelope.
    pub room_id: String,
    /// Direct-call session identifier.
    pub call_id: String,
    /// Matrix user ID of the sender.
    pub sender_user_id: String,
    /// Matrix user ID of the recipient.
    pub recipient_user_id: String,
    /// Direct-call media intent, for example `audio`.
    pub intent: String,
    /// Opaque identifier for this media key.
    pub key_id: String,
    /// Envelope expiry as milliseconds since the Unix epoch.
    pub expires_at_ms: u64,
    /// Opaque encrypted per-device envelope data.
    pub opaque_ciphertext: String,
}

impl fmt::Debug for DirectCallMediaKeyEnvelope {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DirectCallMediaKeyEnvelope")
            .field("version", &self.version)
            .field("algorithm", &self.algorithm)
            .field("room_id", &"<redacted>")
            .field("call_id", &self.call_id)
            .field("sender_user_id", &"<redacted>")
            .field("recipient_user_id", &"<redacted>")
            .field("intent", &self.intent)
            .field("key_id", &self.key_id)
            .field("expires_at_ms", &self.expires_at_ms)
            .field("opaque_ciphertext", &"<redacted>")
            .finish()
    }
}

/// Result of unwrapping a direct-call media key envelope.
#[derive(Clone)]
pub struct DirectCallMediaKeyUnwrapResult {
    /// Opaque identifier for the unwrapped media key.
    pub key_id: String,
    /// Raw media key material returned only to the SDK consumer's encryption boundary.
    pub media_key: String,
    /// Matrix user ID of the verified envelope sender.
    pub sender_user_id: String,
    /// Matrix device ID of the sender if present in the decrypted envelope.
    pub sender_device_id: Option<String>,
}

impl fmt::Debug for DirectCallMediaKeyUnwrapResult {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DirectCallMediaKeyUnwrapResult")
            .field("key_id", &self.key_id)
            .field("media_key", &"<redacted>")
            .field("sender_user_id", &"<redacted>")
            .field("sender_device_id", &"<redacted>")
            .finish()
    }
}

#[derive(Debug, thiserror::Error)]
/// Errors returned by direct-call media key envelope operations.
pub enum DirectCallMediaKeyEnvelopeError {
    /// The Matrix session is missing.
    #[error("the Matrix session is missing")]
    MissingSession,
    /// The Olm machine is missing.
    #[error("the Olm machine is missing")]
    MissingOlmMachine,
    /// The envelope metadata is invalid or does not match expectations.
    #[error("the direct-call envelope metadata is invalid")]
    InvalidMetadata,
    /// The envelope version or algorithm is unsupported.
    #[error("the direct-call envelope version is unsupported")]
    UnsupportedVersion,
    /// No eligible recipient devices were found.
    #[error("no eligible recipient devices were found")]
    NoEligibleDevices,
    /// The selected device trust policy rejected one or more devices.
    #[error("recipient device trust failed")]
    TrustViolation,
    /// Media key encryption failed.
    #[error("direct-call media key encryption failed")]
    EncryptionFailed,
    /// Media key decryption failed.
    #[error("direct-call media key decryption failed")]
    DecryptionFailed,
    /// The opaque envelope could not be decoded or parsed.
    #[error("the direct-call media key envelope is malformed")]
    MalformedEnvelope,
    /// The current device is not an intended recipient.
    #[error("this device is not an intended recipient")]
    NotIntendedRecipient,
    /// The envelope expired.
    #[error("the direct-call media key envelope expired")]
    Expired,
}

#[cfg(feature = "experimental-send-custom-to-device")]
#[derive(Serialize)]
struct DirectCallMediaKeyPlaintext<'a> {
    version: u8,
    room_id: &'a str,
    call_id: &'a str,
    sender_user_id: &'a str,
    sender_device_id: Option<&'a str>,
    recipient_user_id: &'a str,
    intent: &'a str,
    key_id: &'a str,
    expires_at_ms: u64,
    media_key: &'a str,
}

#[cfg(feature = "experimental-send-custom-to-device")]
#[derive(Deserialize)]
struct DirectCallMediaKeyPlaintextOwned {
    version: u8,
    room_id: String,
    call_id: String,
    sender_user_id: String,
    sender_device_id: Option<String>,
    recipient_user_id: String,
    intent: String,
    key_id: String,
    expires_at_ms: u64,
    media_key: String,
}

#[derive(Serialize, Deserialize)]
struct OpaqueEnvelope {
    version: u8,
    messages: Vec<OpaqueEnvelopeMessage>,
}

#[derive(Serialize, Deserialize)]
struct OpaqueEnvelopeMessage {
    recipient_device_id: String,
    event_type: String,
    encrypted_content: Value,
}

impl Encryption {
    /// Wrap a direct-call media key into an opaque envelope suitable for room signalling.
    #[cfg(feature = "experimental-send-custom-to-device")]
    pub async fn wrap_direct_call_media_key(
        &self,
        mut info: DirectCallMediaKeyWrapInfo,
    ) -> Result<DirectCallMediaKeyEnvelope, DirectCallMediaKeyEnvelopeError> {
        validate_required_metadata(&info.room_id, &info.call_id, &info.intent, &info.key_id)?;

        let room_id = RoomId::parse(&info.room_id)
            .map_err(|_| DirectCallMediaKeyEnvelopeError::InvalidMetadata)?;
        let recipient_user_id = UserId::parse(&info.recipient_user_id)
            .map_err(|_| DirectCallMediaKeyEnvelopeError::InvalidMetadata)?;
        let sender_user_id = self
            .client
            .user_id()
            .ok_or(DirectCallMediaKeyEnvelopeError::MissingSession)?
            .to_owned();
        let sender_device_id = self.client.device_id().map(ToOwned::to_owned);

        if sender_user_id == recipient_user_id {
            return Err(DirectCallMediaKeyEnvelopeError::InvalidMetadata);
        }

        let room = self
            .client
            .get_room(&room_id)
            .ok_or(DirectCallMediaKeyEnvelopeError::InvalidMetadata)?;
        let encryption_state = room
            .latest_encryption_state()
            .await
            .map_err(|_| DirectCallMediaKeyEnvelopeError::InvalidMetadata)?;
        if !encryption_state.is_encrypted() {
            return Err(DirectCallMediaKeyEnvelopeError::InvalidMetadata);
        }

        self.client
            .claim_one_time_keys(iter::once(recipient_user_id.as_ref()))
            .await
            .map_err(|_| DirectCallMediaKeyEnvelopeError::EncryptionFailed)?;

        let user_devices = self
            .get_user_devices(&recipient_user_id)
            .await
            .map_err(|_| DirectCallMediaKeyEnvelopeError::EncryptionFailed)?;
        let recipient_devices: Vec<_> = user_devices.devices().collect();
        if recipient_devices.is_empty() {
            return Err(DirectCallMediaKeyEnvelopeError::NoEligibleDevices);
        }

        let sender_user_id_string = sender_user_id.to_string();
        let sender_device_id_string = sender_device_id.as_ref().map(ToString::to_string);
        let media_key = std::mem::take(&mut info.media_key);
        let plaintext = DirectCallMediaKeyPlaintext {
            version: DIRECT_CALL_MEDIA_KEY_ENVELOPE_VERSION,
            room_id: &info.room_id,
            call_id: &info.call_id,
            sender_user_id: &sender_user_id_string,
            sender_device_id: sender_device_id_string.as_deref(),
            recipient_user_id: &info.recipient_user_id,
            intent: &info.intent,
            key_id: &info.key_id,
            expires_at_ms: info.expires_at_ms,
            media_key: &media_key,
        };
        let plaintext_value = serde_json::to_value(&plaintext)
            .map_err(|_| DirectCallMediaKeyEnvelopeError::EncryptionFailed)?;

        let olm = self.client.olm_machine().await;
        let olm = olm.as_ref().ok_or(DirectCallMediaKeyEnvelopeError::MissingOlmMachine)?;
        let (requests, withhelds) = olm
            .encrypt_content_for_devices(
                recipient_devices.iter().map(|device| device.deref().clone()).collect(),
                DIRECT_CALL_MEDIA_KEY_EVENT_TYPE,
                &plaintext_value,
                info.trust_requirement.into(),
            )
            .await
            .map_err(|_| DirectCallMediaKeyEnvelopeError::EncryptionFailed)?;

        drop(plaintext_value);
        let mut media_key_to_zeroize = media_key;
        media_key_to_zeroize.zeroize();

        if !withhelds.is_empty() {
            return Err(DirectCallMediaKeyEnvelopeError::TrustViolation);
        }

        let opaque_ciphertext = encode_opaque_envelope(requests)?;
        if opaque_ciphertext.is_empty() {
            return Err(DirectCallMediaKeyEnvelopeError::NoEligibleDevices);
        }

        Ok(DirectCallMediaKeyEnvelope {
            version: DIRECT_CALL_MEDIA_KEY_ENVELOPE_VERSION,
            algorithm: DIRECT_CALL_MEDIA_KEY_ENVELOPE_ALGORITHM.to_owned(),
            room_id: info.room_id,
            call_id: info.call_id,
            sender_user_id: sender_user_id_string,
            recipient_user_id: info.recipient_user_id,
            intent: info.intent,
            key_id: info.key_id,
            expires_at_ms: info.expires_at_ms,
            opaque_ciphertext,
        })
    }

    /// Unwrap a direct-call media key envelope for the current device.
    #[cfg(feature = "experimental-send-custom-to-device")]
    pub async fn unwrap_direct_call_media_key_envelope(
        &self,
        info: DirectCallMediaKeyUnwrapInfo,
        envelope: DirectCallMediaKeyEnvelope,
    ) -> Result<DirectCallMediaKeyUnwrapResult, DirectCallMediaKeyEnvelopeError> {
        validate_unwrap_metadata(&info, &envelope)?;

        let current_user_id =
            self.client.user_id().ok_or(DirectCallMediaKeyEnvelopeError::MissingSession)?;
        let current_device_id =
            self.client.device_id().ok_or(DirectCallMediaKeyEnvelopeError::MissingSession)?;

        if info.expected_recipient_user_id != current_user_id.as_str() {
            return Err(DirectCallMediaKeyEnvelopeError::NotIntendedRecipient);
        }

        let opaque = decode_opaque_envelope(&envelope.opaque_ciphertext)?;
        let message = opaque
            .messages
            .into_iter()
            .find(|message| message.recipient_device_id == current_device_id.as_str())
            .ok_or(DirectCallMediaKeyEnvelopeError::NotIntendedRecipient)?;

        if message.event_type != "m.room.encrypted" {
            return Err(DirectCallMediaKeyEnvelopeError::MalformedEnvelope);
        }

        let encrypted_event = json!({
            "sender": envelope.sender_user_id,
            "type": message.event_type,
            "content": message.encrypted_content,
        });
        let raw_event: Raw<AnyToDeviceEvent> = Raw::from_json(
            to_raw_value(&encrypted_event)
                .map_err(|_| DirectCallMediaKeyEnvelopeError::MalformedEnvelope)?,
        );

        let olm = self.client.olm_machine().await;
        let olm = olm.as_ref().ok_or(DirectCallMediaKeyEnvelopeError::MissingOlmMachine)?;
        let changed_devices = Default::default();
        let one_time_keys_counts: BTreeMap<_, _> = Default::default();
        let sync_changes = EncryptionSyncChanges {
            to_device_events: vec![raw_event],
            changed_devices: &changed_devices,
            one_time_keys_counts: &one_time_keys_counts,
            unused_fallback_keys: None,
            next_batch_token: None,
        };

        let (processed, _) = olm
            .receive_sync_changes(sync_changes, &self.client.base_client().decryption_settings)
            .await
            .map_err(|_| DirectCallMediaKeyEnvelopeError::DecryptionFailed)?;

        let (decrypted, sender_user_id, sender_device_id) = processed
            .into_iter()
            .find_map(|event| match event {
                ProcessedToDeviceEvent::Decrypted { raw, encryption_info } => {
                    Some((raw, encryption_info.sender, encryption_info.sender_device))
                }
                _ => None,
            })
            .ok_or(DirectCallMediaKeyEnvelopeError::DecryptionFailed)?;
        if sender_user_id.as_str() != info.expected_sender_user_id {
            return Err(DirectCallMediaKeyEnvelopeError::InvalidMetadata);
        }
        let decrypted_value = to_raw_value(&decrypted)
            .map_err(|_| DirectCallMediaKeyEnvelopeError::MalformedEnvelope)?;
        let decrypted_value: Value = serde_json::from_str(decrypted_value.get())
            .map_err(|_| DirectCallMediaKeyEnvelopeError::MalformedEnvelope)?;

        if decrypted_value.get("type").and_then(Value::as_str)
            != Some(DIRECT_CALL_MEDIA_KEY_EVENT_TYPE)
        {
            return Err(DirectCallMediaKeyEnvelopeError::MalformedEnvelope);
        }

        let content = decrypted_value
            .get("content")
            .ok_or(DirectCallMediaKeyEnvelopeError::MalformedEnvelope)?;
        let plaintext: DirectCallMediaKeyPlaintextOwned =
            serde_json::from_value(content.clone())
                .map_err(|_| DirectCallMediaKeyEnvelopeError::MalformedEnvelope)?;
        validate_plaintext_metadata(&info, &envelope, current_user_id.as_str(), &plaintext)?;

        Ok(DirectCallMediaKeyUnwrapResult {
            key_id: plaintext.key_id,
            media_key: plaintext.media_key,
            sender_user_id: plaintext.sender_user_id,
            sender_device_id: sender_device_id
                .map(|device_id| device_id.to_string())
                .or(plaintext.sender_device_id),
        })
    }
}

fn validate_required_metadata(
    room_id: &str,
    call_id: &str,
    intent: &str,
    key_id: &str,
) -> Result<(), DirectCallMediaKeyEnvelopeError> {
    if room_id.is_empty() || call_id.is_empty() || intent.is_empty() || key_id.is_empty() {
        return Err(DirectCallMediaKeyEnvelopeError::InvalidMetadata);
    }

    Ok(())
}

fn validate_unwrap_metadata(
    info: &DirectCallMediaKeyUnwrapInfo,
    envelope: &DirectCallMediaKeyEnvelope,
) -> Result<(), DirectCallMediaKeyEnvelopeError> {
    validate_required_metadata(&info.room_id, &info.call_id, &info.intent, &info.key_id)?;

    if envelope.version != DIRECT_CALL_MEDIA_KEY_ENVELOPE_VERSION {
        return Err(DirectCallMediaKeyEnvelopeError::UnsupportedVersion);
    }
    if envelope.algorithm != DIRECT_CALL_MEDIA_KEY_ENVELOPE_ALGORITHM {
        return Err(DirectCallMediaKeyEnvelopeError::UnsupportedVersion);
    }
    if info.received_at_ms > envelope.expires_at_ms {
        return Err(DirectCallMediaKeyEnvelopeError::Expired);
    }
    if envelope.room_id != info.room_id
        || envelope.call_id != info.call_id
        || envelope.sender_user_id != info.expected_sender_user_id
        || envelope.recipient_user_id != info.expected_recipient_user_id
        || envelope.intent != info.intent
        || envelope.key_id != info.key_id
    {
        return Err(DirectCallMediaKeyEnvelopeError::InvalidMetadata);
    }

    Ok(())
}

#[cfg(feature = "experimental-send-custom-to-device")]
fn validate_plaintext_metadata(
    info: &DirectCallMediaKeyUnwrapInfo,
    envelope: &DirectCallMediaKeyEnvelope,
    current_user_id: &str,
    plaintext: &DirectCallMediaKeyPlaintextOwned,
) -> Result<(), DirectCallMediaKeyEnvelopeError> {
    if plaintext.version != DIRECT_CALL_MEDIA_KEY_ENVELOPE_VERSION {
        return Err(DirectCallMediaKeyEnvelopeError::UnsupportedVersion);
    }
    if plaintext.room_id != info.room_id
        || plaintext.call_id != info.call_id
        || plaintext.sender_user_id != info.expected_sender_user_id
        || plaintext.recipient_user_id != info.expected_recipient_user_id
        || plaintext.recipient_user_id != current_user_id
        || plaintext.intent != info.intent
        || plaintext.key_id != info.key_id
        || plaintext.expires_at_ms != envelope.expires_at_ms
    {
        return Err(DirectCallMediaKeyEnvelopeError::InvalidMetadata);
    }

    Ok(())
}

#[cfg(feature = "experimental-send-custom-to-device")]
fn encode_opaque_envelope(
    requests: Vec<matrix_sdk_base::crypto::types::requests::ToDeviceRequest>,
) -> Result<String, DirectCallMediaKeyEnvelopeError> {
    let mut messages = Vec::new();

    for request in requests {
        for (_user_id, device_map) in request.messages {
            for (device_id, encrypted_content) in device_map {
                let DeviceIdOrAllDevices::DeviceId(device_id) = device_id else {
                    return Err(DirectCallMediaKeyEnvelopeError::MalformedEnvelope);
                };

                messages.push(OpaqueEnvelopeMessage {
                    recipient_device_id: device_id.to_string(),
                    event_type: request.event_type.to_string(),
                    encrypted_content: encrypted_content
                        .deserialize_as::<Value>()
                        .map_err(|_| DirectCallMediaKeyEnvelopeError::EncryptionFailed)?,
                });
            }
        }
    }

    if messages.is_empty() {
        return Err(DirectCallMediaKeyEnvelopeError::NoEligibleDevices);
    }

    let envelope = OpaqueEnvelope { version: DIRECT_CALL_MEDIA_KEY_ENVELOPE_VERSION, messages };
    serde_json::to_vec(&envelope)
        .map(|bytes| URL_SAFE_NO_PAD.encode(bytes))
        .map_err(|_| DirectCallMediaKeyEnvelopeError::EncryptionFailed)
}

fn decode_opaque_envelope(value: &str) -> Result<OpaqueEnvelope, DirectCallMediaKeyEnvelopeError> {
    let bytes = URL_SAFE_NO_PAD
        .decode(value)
        .map_err(|_| DirectCallMediaKeyEnvelopeError::MalformedEnvelope)?;
    let envelope: OpaqueEnvelope = serde_json::from_slice(&bytes)
        .map_err(|_| DirectCallMediaKeyEnvelopeError::MalformedEnvelope)?;

    if envelope.version != DIRECT_CALL_MEDIA_KEY_ENVELOPE_VERSION {
        return Err(DirectCallMediaKeyEnvelopeError::UnsupportedVersion);
    }

    Ok(envelope)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(all(feature = "experimental-send-custom-to-device", not(target_family = "wasm")))]
    use crate::{Client, test_utils::mocks::MatrixMockServer};
    #[cfg(all(feature = "experimental-send-custom-to-device", not(target_family = "wasm")))]
    use matrix_sdk_test::{
        DEFAULT_TEST_ROOM_ID, JoinedRoomBuilder, async_test, event_factory::EventFactory,
    };
    #[cfg(all(feature = "experimental-send-custom-to-device", not(target_family = "wasm")))]
    use ruma::device_id;

    fn envelope() -> DirectCallMediaKeyEnvelope {
        DirectCallMediaKeyEnvelope {
            version: DIRECT_CALL_MEDIA_KEY_ENVELOPE_VERSION,
            algorithm: DIRECT_CALL_MEDIA_KEY_ENVELOPE_ALGORITHM.to_owned(),
            room_id: "!room:example.org".to_owned(),
            call_id: "call-1".to_owned(),
            sender_user_id: "@alice:example.org".to_owned(),
            recipient_user_id: "@bob:example.org".to_owned(),
            intent: "audio".to_owned(),
            key_id: "key-1".to_owned(),
            expires_at_ms: 2_000,
            opaque_ciphertext: "opaque".to_owned(),
        }
    }

    fn unwrap_info() -> DirectCallMediaKeyUnwrapInfo {
        DirectCallMediaKeyUnwrapInfo {
            room_id: "!room:example.org".to_owned(),
            call_id: "call-1".to_owned(),
            expected_sender_user_id: "@alice:example.org".to_owned(),
            expected_recipient_user_id: "@bob:example.org".to_owned(),
            intent: "audio".to_owned(),
            key_id: "key-1".to_owned(),
            received_at_ms: 1_000,
        }
    }

    #[test]
    fn debug_output_redacts_sensitive_fields() {
        let wrap = DirectCallMediaKeyWrapInfo {
            room_id: "!room:example.org".to_owned(),
            call_id: "call-1".to_owned(),
            recipient_user_id: "@bob:example.org".to_owned(),
            intent: "audio".to_owned(),
            key_id: "key-1".to_owned(),
            expires_at_ms: 2_000,
            media_key: "sensitive-sample-material".to_owned(),
            trust_requirement: DirectCallMediaKeyTrustRequirement::AllDevices,
        };
        let result = DirectCallMediaKeyUnwrapResult {
            key_id: "key-1".to_owned(),
            media_key: "sensitive-sample-material".to_owned(),
            sender_user_id: "@alice:example.org".to_owned(),
            sender_device_id: Some("ALICEDEVICE".to_owned()),
        };
        let envelope = DirectCallMediaKeyEnvelope {
            opaque_ciphertext: "opaque-sample-value".to_owned(),
            ..envelope()
        };

        let rendered = format!("{wrap:?} {result:?} {envelope:?}");
        assert!(!rendered.contains("sensitive-sample-material"));
        assert!(!rendered.contains("opaque-sample-value"));
        assert!(!rendered.contains("!room:example.org"));
        assert!(!rendered.contains("@alice:example.org"));
        assert!(!rendered.contains("@bob:example.org"));
    }

    #[test]
    fn unwrap_metadata_mismatch_fails_closed() {
        let mut info = unwrap_info();
        let envelope = envelope();
        assert!(validate_unwrap_metadata(&info, &envelope).is_ok());

        info.call_id = "other-call".to_owned();
        assert!(matches!(
            validate_unwrap_metadata(&info, &envelope),
            Err(DirectCallMediaKeyEnvelopeError::InvalidMetadata)
        ));
    }

    #[test]
    fn expired_envelope_fails_closed() {
        let mut info = unwrap_info();
        info.received_at_ms = 3_000;

        assert!(matches!(
            validate_unwrap_metadata(&info, &envelope()),
            Err(DirectCallMediaKeyEnvelopeError::Expired)
        ));
    }

    #[test]
    fn malformed_opaque_envelope_fails_closed() {
        assert!(matches!(
            decode_opaque_envelope("not-base64"),
            Err(DirectCallMediaKeyEnvelopeError::MalformedEnvelope)
        ));
    }

    #[cfg(all(feature = "experimental-send-custom-to-device", not(target_family = "wasm")))]
    async fn encrypted_room_clients() -> (MatrixMockServer, Client, Client) {
        let server = MatrixMockServer::new().await;
        server.mock_crypto_endpoints_preset().await;
        let (alice, bob) = server.set_up_alice_and_bob_for_encryption().await;

        let state_sender = alice.user_id().expect("Alice should be logged in").to_owned();
        server
            .mock_sync()
            .ok_and_run(&alice, |builder| {
                let event_factory =
                    EventFactory::new().sender(&state_sender).room(&DEFAULT_TEST_ROOM_ID);
                builder.add_joined_room(
                    JoinedRoomBuilder::new(&DEFAULT_TEST_ROOM_ID)
                        .add_state_event(event_factory.room_encryption()),
                );
            })
            .await;
        server
            .mock_sync()
            .ok_and_run(&bob, |builder| {
                let event_factory =
                    EventFactory::new().sender(&state_sender).room(&DEFAULT_TEST_ROOM_ID);
                builder.add_joined_room(
                    JoinedRoomBuilder::new(&DEFAULT_TEST_ROOM_ID)
                        .add_state_event(event_factory.room_encryption()),
                );
            })
            .await;

        assert!(
            alice
                .get_room(&DEFAULT_TEST_ROOM_ID)
                .expect("Alice should know the test room")
                .latest_encryption_state()
                .await
                .expect("Alice should read encryption state")
                .is_encrypted()
        );
        assert!(
            bob.get_room(&DEFAULT_TEST_ROOM_ID)
                .expect("Bob should know the test room")
                .latest_encryption_state()
                .await
                .expect("Bob should read encryption state")
                .is_encrypted()
        );

        (server, alice, bob)
    }

    #[cfg(all(feature = "experimental-send-custom-to-device", not(target_family = "wasm")))]
    fn wrap_info(
        recipient_user_id: String,
        media_key: String,
        trust_requirement: DirectCallMediaKeyTrustRequirement,
    ) -> DirectCallMediaKeyWrapInfo {
        DirectCallMediaKeyWrapInfo {
            room_id: DEFAULT_TEST_ROOM_ID.to_string(),
            call_id: "call-round-trip".to_owned(),
            recipient_user_id,
            intent: "audio".to_owned(),
            key_id: "key-round-trip".to_owned(),
            expires_at_ms: 2_000,
            media_key,
            trust_requirement,
        }
    }

    #[cfg(all(feature = "experimental-send-custom-to-device", not(target_family = "wasm")))]
    fn round_trip_unwrap_info(
        sender_user_id: String,
        recipient_user_id: String,
    ) -> DirectCallMediaKeyUnwrapInfo {
        DirectCallMediaKeyUnwrapInfo {
            room_id: DEFAULT_TEST_ROOM_ID.to_string(),
            call_id: "call-round-trip".to_owned(),
            expected_sender_user_id: sender_user_id,
            expected_recipient_user_id: recipient_user_id,
            intent: "audio".to_owned(),
            key_id: "key-round-trip".to_owned(),
            received_at_ms: 1_000,
        }
    }

    #[cfg(all(feature = "experimental-send-custom-to-device", not(target_family = "wasm")))]
    fn test_media_key(label: &str) -> String {
        format!("salemx-direct-call-test-{label}")
    }

    #[cfg(all(feature = "experimental-send-custom-to-device", not(target_family = "wasm")))]
    #[async_test]
    async fn test_encrypted_envelope_round_trips_between_intended_devices() {
        let (_server, alice, bob) = encrypted_room_clients().await;
        let alice_user_id = alice.user_id().expect("Alice should be logged in").to_string();
        let bob_user_id = bob.user_id().expect("Bob should be logged in").to_string();
        let bob_device_id = bob.device_id().expect("Bob should have a device").to_string();
        let media_key = test_media_key("roundtrip");

        let envelope = alice
            .encryption()
            .wrap_direct_call_media_key(wrap_info(
                bob_user_id.clone(),
                media_key.clone(),
                DirectCallMediaKeyTrustRequirement::AllDevices,
            ))
            .await
            .expect("Alice should wrap for Bob");

        assert!(!envelope.opaque_ciphertext.contains(&media_key));
        let opaque = decode_opaque_envelope(&envelope.opaque_ciphertext).expect("opaque envelope");
        assert_eq!(opaque.messages.len(), 1);
        assert_eq!(opaque.messages[0].recipient_device_id, bob_device_id);
        let serialized_opaque = String::from_utf8(
            URL_SAFE_NO_PAD.decode(&envelope.opaque_ciphertext).expect("base64 envelope"),
        )
        .expect("opaque envelope should be UTF-8 JSON");
        assert!(!serialized_opaque.contains(&media_key));

        let result = bob
            .encryption()
            .unwrap_direct_call_media_key_envelope(
                round_trip_unwrap_info(alice_user_id.clone(), bob_user_id.clone()),
                envelope.clone(),
            )
            .await
            .expect("Bob should unwrap Alice envelope");

        assert!(result.media_key == media_key, "unwrapped media material should match");
        assert_eq!(result.key_id, "key-round-trip");
        assert_eq!(result.sender_user_id, alice_user_id);
        assert_eq!(
            result.sender_device_id.as_deref(),
            Some(alice.device_id().expect("Alice should have a device").as_str())
        );

        let rendered = format!("{envelope:?} {result:?}");
        assert!(!rendered.contains(&media_key));
        assert!(!rendered.contains(&envelope.opaque_ciphertext));
    }

    #[cfg(all(feature = "experimental-send-custom-to-device", not(target_family = "wasm")))]
    #[async_test]
    async fn test_encrypted_envelope_rejects_metadata_mismatches() {
        let (_server, alice, bob) = encrypted_room_clients().await;
        let alice_user_id = alice.user_id().expect("Alice should be logged in").to_string();
        let bob_user_id = bob.user_id().expect("Bob should be logged in").to_string();
        let envelope = alice
            .encryption()
            .wrap_direct_call_media_key(wrap_info(
                bob_user_id.clone(),
                test_media_key("metadata"),
                DirectCallMediaKeyTrustRequirement::AllDevices,
            ))
            .await
            .expect("Alice should wrap for Bob");

        let mut wrong_call = round_trip_unwrap_info(alice_user_id.clone(), bob_user_id.clone());
        wrong_call.call_id = "other-call".to_owned();
        assert!(matches!(
            bob.encryption()
                .unwrap_direct_call_media_key_envelope(wrong_call, envelope.clone())
                .await,
            Err(DirectCallMediaKeyEnvelopeError::InvalidMetadata)
        ));

        let mut wrong_room = round_trip_unwrap_info(alice_user_id.clone(), bob_user_id.clone());
        wrong_room.room_id = "!other:example.org".to_owned();
        assert!(matches!(
            bob.encryption()
                .unwrap_direct_call_media_key_envelope(wrong_room, envelope.clone())
                .await,
            Err(DirectCallMediaKeyEnvelopeError::InvalidMetadata)
        ));

        let mut wrong_sender = round_trip_unwrap_info(alice_user_id.clone(), bob_user_id.clone());
        wrong_sender.expected_sender_user_id = "@mallory:example.org".to_owned();
        assert!(matches!(
            bob.encryption()
                .unwrap_direct_call_media_key_envelope(wrong_sender, envelope.clone())
                .await,
            Err(DirectCallMediaKeyEnvelopeError::InvalidMetadata)
        ));

        let mut wrong_recipient =
            round_trip_unwrap_info(alice_user_id.clone(), bob_user_id.clone());
        wrong_recipient.expected_recipient_user_id = "@carol:example.org".to_owned();
        assert!(matches!(
            bob.encryption()
                .unwrap_direct_call_media_key_envelope(wrong_recipient, envelope.clone())
                .await,
            Err(DirectCallMediaKeyEnvelopeError::InvalidMetadata)
        ));

        let mut wrong_intent = round_trip_unwrap_info(alice_user_id.clone(), bob_user_id.clone());
        wrong_intent.intent = "video".to_owned();
        assert!(matches!(
            bob.encryption()
                .unwrap_direct_call_media_key_envelope(wrong_intent, envelope.clone())
                .await,
            Err(DirectCallMediaKeyEnvelopeError::InvalidMetadata)
        ));

        let mut wrong_key = round_trip_unwrap_info(alice_user_id, bob_user_id);
        wrong_key.key_id = "other-key".to_owned();
        assert!(matches!(
            bob.encryption().unwrap_direct_call_media_key_envelope(wrong_key, envelope).await,
            Err(DirectCallMediaKeyEnvelopeError::InvalidMetadata)
        ));
    }

    #[cfg(all(feature = "experimental-send-custom-to-device", not(target_family = "wasm")))]
    #[async_test]
    async fn test_encrypted_envelope_rejects_unintended_recipient_device() {
        let (server, alice, bob) = encrypted_room_clients().await;
        let carl = server.set_up_carl_for_encryption(&alice, &bob).await;
        let alice_user_id = alice.user_id().expect("Alice should be logged in").to_string();
        let bob_user_id = bob.user_id().expect("Bob should be logged in").to_string();
        let envelope = alice
            .encryption()
            .wrap_direct_call_media_key(wrap_info(
                bob_user_id.clone(),
                test_media_key("recipient"),
                DirectCallMediaKeyTrustRequirement::AllDevices,
            ))
            .await
            .expect("Alice should wrap for Bob");

        assert!(matches!(
            carl.encryption()
                .unwrap_direct_call_media_key_envelope(
                    round_trip_unwrap_info(alice_user_id, bob_user_id),
                    envelope,
                )
                .await,
            Err(DirectCallMediaKeyEnvelopeError::NotIntendedRecipient)
        ));
    }

    #[cfg(all(feature = "experimental-send-custom-to-device", not(target_family = "wasm")))]
    #[async_test]
    async fn test_encrypted_envelope_only_trusted_devices_fails_closed_for_unverified_peer() {
        let (_server, alice, bob) = encrypted_room_clients().await;
        let bob_user_id = bob.user_id().expect("Bob should be logged in").to_string();

        assert!(matches!(
            alice
                .encryption()
                .wrap_direct_call_media_key(wrap_info(
                    bob_user_id,
                    test_media_key("trust"),
                    DirectCallMediaKeyTrustRequirement::OnlyTrustedDevices,
                ))
                .await,
            Err(DirectCallMediaKeyEnvelopeError::TrustViolation)
        ));
    }

    #[cfg(all(feature = "experimental-send-custom-to-device", not(target_family = "wasm")))]
    #[async_test]
    async fn test_encrypted_envelope_includes_multiple_peer_devices() {
        let (server, alice, bob) = encrypted_room_clients().await;
        let second_bob_device_id = device_id!("BOBSECOND");
        let second_bob =
            server.set_up_new_device_for_encryption(&bob, second_bob_device_id, vec![&alice]).await;
        let alice_user_id = alice.user_id().expect("Alice should be logged in").to_string();
        let bob_user_id = bob.user_id().expect("Bob should be logged in").to_string();
        let media_key = test_media_key("multidevice");

        let envelope = alice
            .encryption()
            .wrap_direct_call_media_key(wrap_info(
                bob_user_id.clone(),
                media_key.clone(),
                DirectCallMediaKeyTrustRequirement::AllDevices,
            ))
            .await
            .expect("Alice should wrap for Bob devices");
        let opaque = decode_opaque_envelope(&envelope.opaque_ciphertext).expect("opaque envelope");
        let recipient_device_ids: Vec<_> =
            opaque.messages.iter().map(|message| message.recipient_device_id.as_str()).collect();
        assert!(recipient_device_ids.contains(&bob.device_id().unwrap().as_str()));
        assert!(recipient_device_ids.contains(&second_bob_device_id.as_str()));

        let result = second_bob
            .encryption()
            .unwrap_direct_call_media_key_envelope(
                round_trip_unwrap_info(alice_user_id, bob_user_id),
                envelope,
            )
            .await
            .expect("Bob's second device should unwrap Alice envelope");
        assert!(result.media_key == media_key, "unwrapped media material should match");
    }
}
