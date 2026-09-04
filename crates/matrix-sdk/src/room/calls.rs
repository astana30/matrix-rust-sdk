// Copyright 2025 The Matrix.org Foundation C.I.C.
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

//!  Facilities to handle incoming calls.

use std::collections::BTreeMap;

use matrix_sdk_base::deserialized_responses::RawAnySyncOrStrippedState;
use ruma::{
    EventId, OwnedUserId, UserId,
    events::{
        AnySyncMessageLikeEvent, AnySyncTimelineEvent, StateEventType,
        rtc::decline::{RtcDeclineEventContent, SyncRtcDeclineEvent},
    },
};
use serde::Deserialize;
use serde_json::{Value as JsonValue, value::RawValue as RawJsonValue};
use thiserror::Error;
use tokio::sync::broadcast;
use tracing::instrument;

use crate::{
    Room,
    client::WeakClient,
    event_handler::EventHandlerDropGuard,
    room::{EventSource, WeakRoom},
};

const MATRIX_RTC_MEMBERSHIP_EVENT_TYPES: [&str; 4] = [
    "org.matrix.msc3401.call.member",
    "m.call.member",
    "org.matrix.msc4143.rtc.member",
    "m.rtc.member",
];

/// A raw MatrixRTC membership state event from the room's current state.
///
/// The raw JSON is intentionally carried unchanged so consumers can apply
/// their own strict validation without relying on presentation timelines.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MatrixRtcMembershipStateEvent {
    /// The exact event type found in the raw event.
    pub event_type: String,
    /// The state key for this current-state slot.
    pub state_key: String,
    /// The event ID, if one was present.
    pub event_id: Option<String>,
    /// The event sender.
    pub sender: String,
    /// The event's origin server timestamp in milliseconds.
    pub origin_server_ts: u64,
    /// The original raw event JSON.
    pub raw_json: String,
}

/// A subscription to full MatrixRTC membership current-state snapshots.
///
/// Updates are received serially. The room is held weakly so keeping this
/// subscription alive does not extend the lifetime of its client.
#[derive(Debug)]
pub struct MatrixRtcMembershipStateSubscription {
    room: WeakRoom,
    room_updates: broadcast::Receiver<crate::sync::RoomUpdate>,
    current_snapshot: Vec<MatrixRtcMembershipStateEvent>,
}

impl MatrixRtcMembershipStateSubscription {
    /// The initial snapshot read after the room-update receiver was installed.
    pub fn initial_snapshot(&self) -> &[MatrixRtcMembershipStateEvent] {
        &self.current_snapshot
    }

    /// Wait for the next changed full replacement snapshot.
    ///
    /// A lagged room-update receiver is recovered by reading the complete
    /// current state again. A dropped room/client ends the subscription with a
    /// fail-closed error.
    pub async fn next(&mut self) -> Result<Vec<MatrixRtcMembershipStateEvent>, CallError> {
        loop {
            match self.room_updates.recv().await {
                Ok(update) if !room_update_contains_matrix_rtc_membership(&update) => continue,
                Ok(_) | Err(broadcast::error::RecvError::Lagged(_)) => {
                    let room = self.room.get().ok_or(CallError::MembershipSubscriptionEnded)?;
                    let snapshot = room.matrix_rtc_membership_state().await?;

                    if snapshot != self.current_snapshot {
                        self.current_snapshot.clone_from(&snapshot);
                        return Ok(snapshot);
                    }
                }
                Err(broadcast::error::RecvError::Closed) => {
                    return Err(CallError::MembershipSubscriptionEnded);
                }
            }
        }
    }
}

#[derive(Deserialize)]
struct MatrixRtcMembershipStateMetadata {
    #[serde(rename = "type")]
    event_type: String,
    state_key: String,
    event_id: Option<String>,
    sender: String,
    origin_server_ts: u64,
    content: JsonValue,
    #[serde(default)]
    unsigned: Option<JsonValue>,
}

#[derive(Deserialize)]
struct MatrixRtcEventType {
    #[serde(rename = "type")]
    event_type: String,
}

/// An error occurring while interacting with a call/rtc event.
#[derive(Debug, Error)]
pub enum CallError {
    /// We couldn't fetch the remote notification event.
    #[error("Couldn't fetch the remote event: {0}")]
    Fetch(Box<crate::Error>),

    /// We tried to decline an event which is not of type m.rtc.notification.
    #[error("You cannot decline this event type.")]
    BadEventType,

    /// We tried to decline a call started by ourselves.
    #[error("You cannot decline your own call.")]
    DeclineOwnCall,

    /// We couldn't properly deserialize the target event.
    #[error(transparent)]
    Deserialize(#[from] serde_json::Error),

    /// The MatrixRTC membership current state couldn't be read.
    #[error("Couldn't read MatrixRTC membership current state.")]
    MembershipStateStore(#[source] Box<crate::Error>),

    /// A MatrixRTC membership state event did not contain the required envelope.
    #[error("Malformed MatrixRTC membership current state.")]
    MalformedMembershipState,

    /// The room or client backing a MatrixRTC membership subscription ended.
    #[error("MatrixRTC membership current-state subscription ended.")]
    MembershipSubscriptionEnded,
}

impl Room {
    /// Read the supported MatrixRTC membership event types from current state.
    ///
    /// Empty and redacted state slots are omitted. The result is sorted by
    /// exact event type and state key.
    pub async fn matrix_rtc_membership_state(
        &self,
    ) -> Result<Vec<MatrixRtcMembershipStateEvent>, CallError> {
        let mut snapshot = BTreeMap::new();

        for event_type in MATRIX_RTC_MEMBERSHIP_EVENT_TYPES {
            let state_events = self
                .get_state_events(StateEventType::from(event_type))
                .await
                .map_err(|error| CallError::MembershipStateStore(Box::new(error)))?;

            for raw_event in state_events {
                let raw_json = match &raw_event {
                    RawAnySyncOrStrippedState::Sync(raw) => raw.json(),
                    RawAnySyncOrStrippedState::Stripped(_) => {
                        return Err(CallError::MalformedMembershipState);
                    }
                };
                let metadata = parse_matrix_rtc_membership_state(raw_json)?;

                if !is_matrix_rtc_membership_event_type(&metadata.event_type) {
                    continue;
                }

                let key = (metadata.event_type.clone(), metadata.state_key.clone());
                if is_empty_or_redacted_membership(&metadata) {
                    snapshot.remove(&key);
                    continue;
                }

                snapshot.insert(
                    key,
                    MatrixRtcMembershipStateEvent {
                        event_type: metadata.event_type,
                        state_key: metadata.state_key,
                        event_id: metadata.event_id,
                        sender: metadata.sender,
                        origin_server_ts: metadata.origin_server_ts,
                        raw_json: raw_json.get().to_owned(),
                    },
                );
            }
        }

        Ok(snapshot.into_values().collect())
    }

    /// Subscribe to full MatrixRTC membership current-state snapshots.
    ///
    /// The room-update receiver is installed before the initial state-store
    /// read, ensuring an update concurrent with that read remains queued.
    pub async fn subscribe_to_matrix_rtc_membership_state(
        &self,
    ) -> Result<MatrixRtcMembershipStateSubscription, CallError> {
        let room_updates = self.subscribe_to_updates();
        let current_snapshot = self.matrix_rtc_membership_state().await?;
        let room = WeakRoom::new(WeakClient::from_client(&self.client), self.room_id().to_owned());

        Ok(MatrixRtcMembershipStateSubscription { room, room_updates, current_snapshot })
    }

    /// Create a new decline call event for the target notification event id .
    ///
    /// The event can then be sent with [`Room::send`] or a
    /// [`crate::send_queue::RoomSendQueue`].
    #[instrument(skip(self), fields(room = %self.room_id()))]
    pub async fn make_decline_call_event(
        &self,
        notification_event_id: &EventId,
    ) -> Result<RtcDeclineEventContent, CallError> {
        make_call_decline_event(self, self.own_user_id(), notification_event_id).await
    }

    /// Subscribe to decline call event for this room.
    ///
    /// The returned receiver will receive the sender UserID for each decline
    /// for the matching notify event.
    /// Example:
    /// - A push is received for an `m.rtc.notification` event.
    /// - The app starts ringing on this device.
    /// - The app subscribes to decline events for that notify event and stops
    ///   ringing if another device declines the call.
    ///
    /// In case of outgoing call, you can subscribe to see if your call was
    /// denied from the other side.
    ///
    /// ```rust
    /// # async fn start_ringing() {}
    /// # async fn stop_ringing() {}
    /// # async fn show_incoming_call_ui() {}
    /// # async fn dismiss_incoming_call_ui() {}
    /// #
    /// # async fn on_push_for_call_notify(room: matrix_sdk::Room, notify_event_id: &ruma::EventId) {
    ///     // 1) We just received a push for an `m.rtc.notification` in `room`.
    ///     show_incoming_call_ui().await;
    ///     start_ringing().await;
    ///
    ///     // 2) Subscribe to declines for this notify event, in case the call is declined from another device.
    ///     let (drop_guard, mut declines) = room.subscribe_to_call_decline_events(notify_event_id);
    ///
    ///     // Keep the subscription alive while we wait for a decline.
    ///     // You might store `drop_guard` alongside your call state.
    ///     tokio::spawn(async move {
    ///         loop {
    ///             match declines.recv().await {
    ///                 Ok(_decliner) => {
    ///                     // 3) Check the mxID -> I declined this call from another device.
    ///                     stop_ringing().await;
    ///                     dismiss_incoming_call_ui().await;
    ///                     // Exiting ends the task; dropping the guard unsubscribes the handler.
    ///                     drop(drop_guard);
    ///                     break;
    ///                 }
    ///                 Err(broadcast_err) => {
    ///                     // Channel closed or lagged; stop waiting.
    ///                     // In practice you might want to handle Lagged specifically.
    ///                     eprintln!("decline subscription ended: {broadcast_err}");
    ///                     drop(drop_guard);
    ///                     break;
    ///                 }
    ///             }
    ///         }
    ///     });
    /// # }
    /// ```
    pub fn subscribe_to_call_decline_events(
        &self,
        notification_event_id: &EventId,
    ) -> (EventHandlerDropGuard, broadcast::Receiver<OwnedUserId>) {
        let (sender, receiver) = broadcast::channel(16);

        let decline_call_event_handler_handle =
            self.client.add_room_event_handler(self.room_id(), {
                let own_notification_event_id = notification_event_id.to_owned();
                move |event: SyncRtcDeclineEvent| async move {
                    // Ignore decline for other unrelated notification events.
                    if let Some(declined_event_id) =
                        event.as_original().map(|ev| ev.content.relates_to.event_id.clone())
                        && declined_event_id == own_notification_event_id
                    {
                        let _ = sender.send(event.sender().to_owned());
                    }
                }
            });
        let drop_guard = self.client().event_handler_drop_guard(decline_call_event_handler_handle);
        (drop_guard, receiver)
    }
}

fn parse_matrix_rtc_membership_state(
    raw_json: &RawJsonValue,
) -> Result<MatrixRtcMembershipStateMetadata, CallError> {
    serde_json::from_str(raw_json.get()).map_err(|_| CallError::MalformedMembershipState)
}

fn is_matrix_rtc_membership_event_type(event_type: &str) -> bool {
    MATRIX_RTC_MEMBERSHIP_EVENT_TYPES.contains(&event_type)
}

fn room_update_contains_matrix_rtc_membership(update: &crate::sync::RoomUpdate) -> bool {
    use matrix_sdk_base::sync::State;

    let raw_has_membership_type = |raw: &RawJsonValue| {
        serde_json::from_str::<MatrixRtcEventType>(raw.get())
            .ok()
            .is_some_and(|event| is_matrix_rtc_membership_event_type(&event.event_type))
    };
    let state_has_membership_type = |state: &State| match state {
        State::Before(events) | State::After(events) => {
            events.iter().any(|event| raw_has_membership_type(event.json()))
        }
    };

    match update {
        crate::sync::RoomUpdate::Joined { updates, .. } => {
            state_has_membership_type(&updates.state)
                || updates
                    .timeline
                    .events
                    .iter()
                    .any(|event| raw_has_membership_type(event.raw().json()))
        }
        crate::sync::RoomUpdate::Left { updates, .. } => {
            state_has_membership_type(&updates.state)
                || updates
                    .timeline
                    .events
                    .iter()
                    .any(|event| raw_has_membership_type(event.raw().json()))
        }
        crate::sync::RoomUpdate::Invited { updates, .. } => {
            updates.invite_state.events.iter().any(|event| raw_has_membership_type(event.json()))
        }
        crate::sync::RoomUpdate::Knocked { updates, .. } => {
            updates.knock_state.events.iter().any(|event| raw_has_membership_type(event.json()))
        }
    }
}

fn is_empty_or_redacted_membership(metadata: &MatrixRtcMembershipStateMetadata) -> bool {
    let is_redacted = metadata
        .unsigned
        .as_ref()
        .and_then(JsonValue::as_object)
        .is_some_and(|unsigned| unsigned.contains_key("redacted_because"));

    if is_redacted {
        return true;
    }

    let Some(content) = metadata.content.as_object() else {
        return metadata.content.is_null();
    };

    if content.is_empty() {
        return true;
    }

    match metadata.event_type.as_str() {
        "org.matrix.msc3401.call.member" | "m.call.member" => {
            content.keys().all(|key| key == "leave_reason")
                || content
                    .get("m.calls")
                    .and_then(JsonValue::as_array)
                    .is_some_and(|memberships| memberships.is_empty())
        }
        "org.matrix.msc4143.rtc.member" | "m.rtc.member" => {
            content.keys().all(|key| key == "leave_reason")
                || content
                    .get("memberships")
                    .and_then(JsonValue::as_array)
                    .is_some_and(|memberships| memberships.is_empty())
        }
        _ => false,
    }
}

async fn make_call_decline_event(
    room: &Room,
    own_user_id: &UserId,
    notification_event_id: &EventId,
) -> Result<RtcDeclineEventContent, CallError> {
    let target = room
        .get_event(notification_event_id)
        .await
        .map_err(|err| CallError::Fetch(Box::new(err)))?;

    let event = target.raw().deserialize().map_err(CallError::Deserialize)?;

    // The event must be RtcNotification-like.
    if let AnySyncTimelineEvent::MessageLike(AnySyncMessageLikeEvent::RtcNotification(notify)) =
        event
    {
        if notify.sender() == own_user_id {
            // Cannot decline own call.
            Err(CallError::DeclineOwnCall)
        } else {
            Ok(RtcDeclineEventContent::new(notification_event_id))
        }
    } else {
        Err(CallError::BadEventType)
    }
}
