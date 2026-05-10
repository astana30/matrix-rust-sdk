// Copyright 2023 Kévin Commaille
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

use std::{collections::BTreeMap, sync::Arc};

use assert_matches::assert_matches;
use assert_matches2::assert_let;
use eyeball_im::VectorDiff;
use matrix_sdk::deserialized_responses::{
    AlgorithmInfo, DecryptedRoomEvent, EncryptionInfo, TimelineEvent, VerificationState,
};
use matrix_sdk_test::{ALICE, BOB, async_test, sync_timeline_event};
use ruma::{
    events::{
        AnySyncTimelineEvent, TimelineEventType,
        macros::EventContent,
        room::{
            member::MembershipState,
            message::{MessageType, RedactedRoomMessageEventContent},
        },
    },
    mxc_uri, room_id,
};
use serde::Serialize;
use serde_json::{Value, json};
use stream_assert::{assert_next_matches, assert_pending};

#[derive(Clone, Debug, Serialize, EventContent)]
#[ruma_event(type = "kz.salemx.direct_call.signal", kind = MessageLike)]
struct DirectCallSignalEventContent {
    version: u8,
    call_id: String,
    #[serde(rename = "type")]
    signal_type: String,
    key_exchange: DirectCallSignalKeyExchangeContent,
}

#[derive(Clone, Debug, Serialize)]
struct DirectCallSignalKeyExchangeContent {
    call_id: String,
    room_id: String,
    sender_user_id: String,
    algorithm: String,
    encrypted_payload: String,
}

use super::TestTimeline;
use crate::timeline::{
    AnyOtherStateEventContentChange, MsgLikeContent, MsgLikeKind, TimelineEventCondition,
    TimelineEventFilter, TimelineItem, TimelineItemContent, TimelineItemKind,
    controller::TimelineSettings, tests::TestTimelineBuilder,
};

#[async_test]
async fn test_default_filter() {
    let timeline = TestTimeline::new();
    let mut stream = timeline.subscribe().await;

    let f = &timeline.factory;

    // Test edits work.
    timeline.handle_live_event(f.text_msg("The first message").sender(&ALICE)).await;

    let item = assert_next_matches!(stream, VectorDiff::PushBack { value } => value);
    let _date_divider = assert_next_matches!(stream, VectorDiff::PushFront { value } => value);
    let first_event_id = item.as_event().unwrap().event_id().unwrap();

    timeline
        .handle_live_event(
            f.text_msg(" * The _edited_ first message")
                .sender(&ALICE)
                .edit(first_event_id, MessageType::text_plain("The _edited_ first message").into()),
        )
        .await;

    // The edit was applied.
    let item = assert_next_matches!(stream, VectorDiff::Set { index: 1, value } => value);
    assert_let!(Some(message) = item.as_event().unwrap().content().as_message());
    assert_let!(MessageType::Text(text) = message.msgtype());
    assert_eq!(text.body, "The _edited_ first message");

    // TODO: After adding raw timeline items, check for one here.

    // Test redactions work.
    timeline.handle_live_event(f.text_msg("The second message").sender(&ALICE)).await;
    let item = assert_next_matches!(stream, VectorDiff::PushBack { value } => value);
    let second_event_id = item.as_event().unwrap().event_id().unwrap();

    timeline.handle_live_event(f.redaction(second_event_id).sender(&BOB)).await;
    let item = assert_next_matches!(stream, VectorDiff::Set { index: 2, value } => value);
    assert!(item.as_event().unwrap().content().is_redacted());

    // TODO: After adding raw timeline items, check for one here.

    // Test reactions work.
    timeline.handle_live_event(f.text_msg("The third message").sender(&ALICE)).await;
    let item = assert_next_matches!(stream, VectorDiff::PushBack { value } => value);
    let third_event_id = item.as_event().unwrap().event_id().unwrap();

    timeline.handle_live_event(f.reaction(third_event_id, "+1").sender(&BOB)).await;
    timeline.handle_live_event(f.redaction(second_event_id).sender(&BOB)).await;
    let item = assert_next_matches!(stream, VectorDiff::Set { index: 3, value } => value);
    assert_eq!(
        item.as_event().unwrap().content().reactions().cloned().unwrap_or_default().len(),
        1
    );

    // TODO: After adding raw timeline items, check for one here.

    assert_eq!(timeline.controller.items().await.len(), 4);
}

#[async_test]
async fn test_filter_always_false() {
    let timeline = TestTimelineBuilder::new()
        .settings(TimelineSettings { event_filter: Arc::new(|_, _| false), ..Default::default() })
        .build();

    let f = &timeline.factory;
    timeline.handle_live_event(f.text_msg("The first message").sender(&ALICE)).await;

    timeline.handle_live_event(f.redacted(&ALICE, RedactedRoomMessageEventContent::new())).await;

    timeline.handle_live_event(f.member(&ALICE).membership(MembershipState::Join)).await;

    timeline.handle_live_event(f.room_name("Alice's room").sender(&ALICE)).await;

    assert_eq!(timeline.controller.items().await.len(), 0);
}

#[async_test]
async fn test_custom_filter() {
    // Filter out all state events.
    let timeline = TestTimelineBuilder::new()
        .settings(TimelineSettings {
            event_filter: Arc::new(|ev, _| matches!(ev, AnySyncTimelineEvent::MessageLike(_))),
            ..Default::default()
        })
        .build();
    let mut stream = timeline.subscribe().await;

    let f = &timeline.factory;
    timeline.handle_live_event(f.text_msg("The first message").sender(&ALICE)).await;
    let _item = assert_next_matches!(stream, VectorDiff::PushBack { value } => value);
    let _date_divider = assert_next_matches!(stream, VectorDiff::PushFront { value } => value);

    timeline.handle_live_event(f.redacted(&ALICE, RedactedRoomMessageEventContent::new())).await;
    let _item = assert_next_matches!(stream, VectorDiff::PushBack { value } => value);

    timeline.handle_live_event(f.member(&ALICE).membership(MembershipState::Join)).await;

    timeline.handle_live_event(f.room_name("Alice's room").sender(&ALICE)).await;

    assert_eq!(timeline.controller.items().await.len(), 3);
}

#[async_test]
async fn test_custom_filter_for_custom_msglike_event() {
    // Filter out all state events.
    let timeline = TestTimelineBuilder::new()
        .settings(TimelineSettings {
            event_filter: Arc::new(|ev, _| matches!(ev, AnySyncTimelineEvent::MessageLike(_))),
            ..Default::default()
        })
        .build();
    let mut stream = timeline.subscribe().await;

    let f = &timeline.factory;
    timeline.handle_live_event(f.custom_message_like_event().sender(&ALICE)).await;
    let item = assert_next_matches!(stream, VectorDiff::PushBack { value } => value);
    let date_divider = assert_next_matches!(stream, VectorDiff::PushFront { value } => value);

    assert_matches!(
        item.as_event().unwrap().content().as_msglike().unwrap().kind.clone(),
        MsgLikeKind::Other(_)
    );
    assert!(date_divider.is_date_divider());

    assert_eq!(timeline.controller.items().await.len(), 2);
}

#[async_test]
async fn test_default_filter_excludes_custom_msglike_event() {
    let timeline = TestTimeline::new();
    let mut stream = timeline.subscribe().await;

    let f = &timeline.factory;
    timeline.handle_live_event(f.custom_message_like_event().sender(&ALICE)).await;

    assert_pending!(stream);
    assert!(timeline.controller.items().await.is_empty());
}

#[async_test]
async fn test_default_filter_can_include_additional_custom_msglike_event() {
    let allowed_event_type = TimelineEventType::from("rs.matrix-sdk.custom.test");
    let timeline = TestTimelineBuilder::new()
        .settings(TimelineSettings {
            event_filter: Arc::new(move |event, room_version| {
                event.event_type() == allowed_event_type
                    || super::super::controller::default_event_filter(event, room_version)
            }),
            ..Default::default()
        })
        .build();
    let mut stream = timeline.subscribe().await;

    let f = &timeline.factory;
    timeline.handle_live_event(f.custom_message_like_event().sender(&ALICE)).await;

    let item = assert_next_matches!(stream, VectorDiff::PushBack { value } => value);
    let date_divider = assert_next_matches!(stream, VectorDiff::PushFront { value } => value);

    assert_matches!(
        item.as_event().unwrap().content().as_msglike().unwrap().kind.clone(),
        MsgLikeKind::Other(_)
    );
    assert!(date_divider.is_date_divider());
    assert_eq!(timeline.controller.items().await.len(), 2);
}

#[async_test]
async fn test_additional_custom_msglike_filter_excludes_unlisted_custom_event() {
    let allowed_event_type = TimelineEventType::from("kz.salemx.direct_call.signal");
    let timeline = TestTimelineBuilder::new()
        .settings(TimelineSettings {
            event_filter: Arc::new(move |event, room_version| {
                event.event_type() == allowed_event_type
                    || super::super::controller::default_event_filter(event, room_version)
            }),
            ..Default::default()
        })
        .build();
    let mut stream = timeline.subscribe().await;

    let f = &timeline.factory;
    timeline.handle_live_event(f.custom_message_like_event().sender(&ALICE)).await;

    assert_pending!(stream);
    assert!(timeline.controller.items().await.is_empty());
}

#[async_test]
async fn test_custom_message_like_content_returns_content_for_decrypted_encrypted_custom_event() {
    let timeline = TestTimelineBuilder::new()
        .room_encrypted(true)
        .settings(TimelineSettings {
            event_filter: Arc::new(|ev, _| matches!(ev, AnySyncTimelineEvent::MessageLike(_))),
            ..Default::default()
        })
        .build();

    let room_id = room_id!("!room:id");
    let raw_event = timeline
        .factory
        .event(DirectCallSignalEventContent {
            version: 1,
            call_id: "call-a".to_owned(),
            signal_type: "invite".to_owned(),
            key_exchange: DirectCallSignalKeyExchangeContent {
                call_id: "call-a".to_owned(),
                room_id: room_id.to_string(),
                sender_user_id: "@alice:example.org".to_owned(),
                algorithm: "m.megolm.v1.aes-sha2".to_owned(),
                encrypted_payload: "ciphertext".to_owned(),
            },
        })
        .event_id(ruma::event_id!("$custom-event:example.org"))
        .sender(&ALICE)
        .room(room_id)
        .into_raw_timeline();
    let encryption_info = Arc::new(EncryptionInfo {
        sender: (*ALICE).into(),
        sender_device: None,
        forwarder: None,
        algorithm_info: AlgorithmInfo::MegolmV1AesSha2 {
            curve25519_key: "curve25519-key".to_owned(),
            sender_claimed_keys: BTreeMap::new(),
            session_id: Some("session-id".to_owned()),
        },
        verification_state: VerificationState::Verified,
    });

    timeline
        .handle_live_event(TimelineEvent::from_decrypted(
            DecryptedRoomEvent {
                event: raw_event,
                encryption_info,
                unsigned_encryption_info: None,
            },
            None,
        ))
        .await;

    let items = timeline.controller.items().await;
    let event = items.iter().find_map(|item| item.as_event()).unwrap();
    assert_matches!(event.encryption_info(), Some(_));
    assert_matches!(event.content().as_msglike().unwrap().kind.clone(), MsgLikeKind::Other(_));

    let content = event.message_like_custom_content().unwrap();
    assert_eq!(content.event_type, "kz.salemx.direct_call.signal");

    let content_value = serde_json::from_str::<Value>(&content.content_json).unwrap();
    assert_eq!(content_value["version"], json!(1));
    assert_eq!(content_value["call_id"], json!("call-a"));
    assert_eq!(content_value["type"], json!("invite"));
    assert_eq!(content_value["key_exchange"]["call_id"], json!("call-a"));
    assert_eq!(content_value["key_exchange"]["encrypted_payload"], json!("ciphertext"));

    for wrapper_field in [
        "auth_events",
        "event_id",
        "origin_server_ts",
        "prev_events",
        "room_id",
        "sender",
        "unsigned",
    ] {
        assert!(content_value.get(wrapper_field).is_none());
    }
}

#[async_test]
async fn test_hide_failed_to_parse() {
    let timeline = TestTimelineBuilder::new()
        .settings(TimelineSettings { add_failed_to_parse: false, ..Default::default() })
        .build();

    // m.room.message events must have a msgtype and body in content, so this
    // event with an empty content object should fail to deserialize.
    timeline
        .handle_live_event(TimelineEvent::from_plaintext(sync_timeline_event!({
            "content": {},
            "event_id": "$eeG0HA0FAZ37wP8kXlNkxx3I",
            "origin_server_ts": 10,
            "sender": "@alice:example.org",
            "type": "m.room.message",
        })))
        .await;

    // Similar to above, the m.room.member state event must also not have an
    // empty content object.
    timeline
        .handle_live_event(TimelineEvent::from_plaintext(sync_timeline_event!({
            "content": {},
            "event_id": "$d5G0HA0FAZ37wP8kXlNkxx3I",
            "origin_server_ts": 2179,
            "sender": "@alice:example.org",
            "type": "m.room.member",
            "state_key": "@alice:example.org",
        })))
        .await;

    assert_eq!(timeline.controller.items().await.len(), 0);
}

#[async_test]
async fn test_event_filter_include_only_room_names() {
    // Only return room name events
    let event_filter = TimelineEventFilter::Include(vec![TimelineEventCondition::EventType(
        TimelineEventType::RoomName,
    )]);

    let timeline = TestTimelineBuilder::new()
        .settings(TimelineSettings {
            event_filter: Arc::new(move |event, _| event_filter.filter(event)),
            ..Default::default()
        })
        .build();
    let f = &timeline.factory;

    // Add a non-encrypted message event
    timeline.handle_live_event(f.text_msg("The first message").sender(&ALICE)).await;
    // Add a couple of room name events
    timeline.handle_live_event(f.room_name("A new room name").sender(&ALICE)).await;
    timeline.handle_live_event(f.room_name("A new room name (again)").sender(&ALICE)).await;
    // And a different state event
    timeline.handle_live_event(f.room_topic("A new room topic").sender(&ALICE)).await;

    // The timeline should contain only the room name events
    let event_items: Vec<Arc<TimelineItem>> = timeline.get_event_items().await;
    let num_text_message_items = event_items.iter().filter(is_text_message_item).count();
    let num_room_name_items = event_items.iter().filter(is_room_name_item).count();
    let num_room_topic_items = event_items.iter().filter(is_room_topic_item).count();
    assert_eq!(event_items.len(), 2);
    assert_eq!(num_text_message_items, 0);
    assert_eq!(num_room_name_items, 2);
    assert_eq!(num_room_topic_items, 0);
}

#[async_test]
async fn test_event_filter_exclude_messages() {
    // Don't return any messages
    let event_filter = TimelineEventFilter::Exclude(vec![TimelineEventCondition::EventType(
        TimelineEventType::RoomMessage,
    )]);

    let timeline = TestTimelineBuilder::new()
        .settings(TimelineSettings {
            event_filter: Arc::new(move |event, _| event_filter.filter(event)),
            ..Default::default()
        })
        .build();
    let f = &timeline.factory;

    // Add a message event
    timeline.handle_live_event(f.text_msg("The first message").sender(&ALICE)).await;
    // Add a couple of room name state events
    timeline.handle_live_event(f.room_name("A new room name").sender(&ALICE)).await;
    timeline.handle_live_event(f.room_name("A new room name (again)").sender(&ALICE)).await;
    // And a different state event
    timeline.handle_live_event(f.room_topic("A new room topic").sender(&ALICE)).await;

    // The timeline should contain everything except for the message event.
    let event_items: Vec<Arc<TimelineItem>> = timeline.get_event_items().await;
    let num_text_message_items = event_items.iter().filter(is_text_message_item).count();
    let num_room_name_items = event_items.iter().filter(is_room_name_item).count();
    let num_room_topic_items = event_items.iter().filter(is_room_topic_item).count();
    assert_eq!(event_items.len(), 3);
    assert_eq!(num_text_message_items, 0);
    assert_eq!(num_room_name_items, 2);
    assert_eq!(num_room_topic_items, 1);
}

#[async_test]
async fn test_event_filter_include_only_membership_changes() {
    // Only return room name events
    let event_filter = TimelineEventFilter::Include(vec![TimelineEventCondition::MembershipChange]);

    let timeline = TestTimelineBuilder::new()
        .settings(TimelineSettings {
            event_filter: Arc::new(move |event, _| event_filter.filter(event)),
            ..Default::default()
        })
        .build();
    let f = &timeline.factory;

    // Add Alice's join event
    timeline.handle_live_event(f.member(&ALICE).membership(MembershipState::Join)).await;
    // Alice changes her avatar
    timeline
        .handle_live_event(
            f.member(&ALICE)
                .avatar_url(mxc_uri!("mxc://example.org/SEsfnsuifSDFSSEF"))
                .previous(MembershipState::Join),
        )
        .await;
    // Alice sends a message and changes the room name and topic
    timeline.handle_live_event(f.text_msg("The first message").sender(&ALICE)).await;
    timeline.handle_live_event(f.room_name("A new room name").sender(&ALICE)).await;
    timeline.handle_live_event(f.room_topic("A new room topic").sender(&ALICE)).await;
    // Alice invites Bob and Bob joins
    timeline.handle_live_event(f.member(&ALICE).invited(&BOB)).await;
    timeline.handle_live_event(f.member(&BOB).previous(MembershipState::Invite)).await;
    // Bob changes his display name
    timeline
        .handle_live_event(
            f.member(&BOB).display_name("Big Bob 99").previous(MembershipState::Join),
        )
        .await;

    // The timeline should contain only the invite and join events
    let event_items: Vec<Arc<TimelineItem>> = timeline.get_event_items().await;
    let num_text_message_items = event_items.iter().filter(is_text_message_item).count();
    let num_room_name_items = event_items.iter().filter(is_room_name_item).count();
    let num_room_topic_items = event_items.iter().filter(is_room_topic_item).count();
    let num_membership_change_items = event_items.iter().filter(is_membership_change_item).count();
    let num_profile_change_items = event_items.iter().filter(is_profile_change_item).count();
    assert_eq!(event_items.len(), 3);
    assert_eq!(num_text_message_items, 0);
    assert_eq!(num_room_name_items, 0);
    assert_eq!(num_room_topic_items, 0);
    assert_eq!(num_membership_change_items, 3);
    assert_eq!(num_profile_change_items, 0);
}

#[async_test]
async fn test_event_filter_include_only_profile_changes() {
    // Only return room name events
    let event_filter = TimelineEventFilter::Include(vec![TimelineEventCondition::ProfileChange]);

    let timeline = TestTimelineBuilder::new()
        .settings(TimelineSettings {
            event_filter: Arc::new(move |event, _| event_filter.filter(event)),
            ..Default::default()
        })
        .build();
    let f = &timeline.factory;

    // Add Alice's join event
    timeline.handle_live_event(f.member(&ALICE).membership(MembershipState::Join)).await;
    // Alice changes her avatar
    timeline
        .handle_live_event(
            f.member(&ALICE)
                .avatar_url(mxc_uri!("mxc://example.org/SEsfnsuifSDFSSEF"))
                .previous(MembershipState::Join),
        )
        .await;
    // Alice sends a message and changes the room name and topic
    timeline.handle_live_event(f.text_msg("The first message").sender(&ALICE)).await;
    timeline.handle_live_event(f.room_name("A new room name").sender(&ALICE)).await;
    timeline.handle_live_event(f.room_topic("A new room topic").sender(&ALICE)).await;
    // Alice invites Bob and Bob joins
    timeline.handle_live_event(f.member(&ALICE).invited(&BOB)).await;
    timeline.handle_live_event(f.member(&BOB).previous(MembershipState::Invite)).await;
    // Bob changes his display name
    timeline
        .handle_live_event(
            f.member(&BOB).display_name("Big Bob 99").previous(MembershipState::Join),
        )
        .await;

    // The timeline should contain only the display name and avatar URL changes
    let event_items: Vec<Arc<TimelineItem>> = timeline.get_event_items().await;
    let num_text_message_items = event_items.iter().filter(is_text_message_item).count();
    let num_room_name_items = event_items.iter().filter(is_room_name_item).count();
    let num_room_topic_items = event_items.iter().filter(is_room_topic_item).count();
    let num_membership_change_items = event_items.iter().filter(is_membership_change_item).count();
    let num_profile_change_items = event_items.iter().filter(is_profile_change_item).count();
    assert_eq!(event_items.len(), 2);
    assert_eq!(num_text_message_items, 0);
    assert_eq!(num_room_name_items, 0);
    assert_eq!(num_room_topic_items, 0);
    assert_eq!(num_membership_change_items, 0);
    assert_eq!(num_profile_change_items, 2);
}

#[async_test]
async fn test_event_filter_include_only_messages_and_membership_changes() {
    // Only return room name events
    let event_filter = TimelineEventFilter::Include(vec![
        TimelineEventCondition::EventType(TimelineEventType::RoomMessage),
        TimelineEventCondition::MembershipChange,
    ]);

    let timeline = TestTimelineBuilder::new()
        .settings(TimelineSettings {
            event_filter: Arc::new(move |event, _| event_filter.filter(event)),
            ..Default::default()
        })
        .build();
    let f = &timeline.factory;

    // Add Alice's join event
    timeline.handle_live_event(f.member(&ALICE).membership(MembershipState::Join)).await;
    // Alice changes her avatar
    timeline
        .handle_live_event(
            f.member(&ALICE)
                .avatar_url(mxc_uri!("mxc://example.org/SEsfnsuifSDFSSEF"))
                .previous(MembershipState::Join),
        )
        .await;
    // Alice sends a message and changes the room name and topic
    timeline.handle_live_event(f.text_msg("The first message").sender(&ALICE)).await;
    timeline.handle_live_event(f.room_name("A new room name").sender(&ALICE)).await;
    timeline.handle_live_event(f.room_topic("A new room topic").sender(&ALICE)).await;
    // Alice invites Bob and Bob joins
    timeline.handle_live_event(f.member(&ALICE).invited(&BOB)).await;
    timeline.handle_live_event(f.member(&BOB).previous(MembershipState::Invite)).await;
    // Bob changes his display name
    timeline
        .handle_live_event(
            f.member(&BOB).display_name("Big Bob 99").previous(MembershipState::Join),
        )
        .await;

    // The timeline should contain only the message, invite and join events
    let event_items: Vec<Arc<TimelineItem>> = timeline.get_event_items().await;
    let num_text_message_items = event_items.iter().filter(is_text_message_item).count();
    let num_room_name_items = event_items.iter().filter(is_room_name_item).count();
    let num_room_topic_items = event_items.iter().filter(is_room_topic_item).count();
    let num_membership_change_items = event_items.iter().filter(is_membership_change_item).count();
    let num_profile_change_items = event_items.iter().filter(is_profile_change_item).count();
    assert_eq!(event_items.len(), 4);
    assert_eq!(num_text_message_items, 1);
    assert_eq!(num_room_name_items, 0);
    assert_eq!(num_room_topic_items, 0);
    assert_eq!(num_membership_change_items, 3);
    assert_eq!(num_profile_change_items, 0);
}

#[async_test]
async fn test_event_filter_exclude_membership_changes() {
    // Only return room name events
    let event_filter = TimelineEventFilter::Exclude(vec![TimelineEventCondition::MembershipChange]);

    let timeline = TestTimelineBuilder::new()
        .settings(TimelineSettings {
            event_filter: Arc::new(move |event, _| event_filter.filter(event)),
            ..Default::default()
        })
        .build();
    let f = &timeline.factory;

    // Add Alice's join event
    timeline.handle_live_event(f.member(&ALICE).membership(MembershipState::Join)).await;
    // Alice changes her avatar
    timeline
        .handle_live_event(
            f.member(&ALICE)
                .avatar_url(mxc_uri!("mxc://example.org/SEsfnsuifSDFSSEF"))
                .previous(MembershipState::Join),
        )
        .await;
    // Alice sends a message and changes the room name and topic
    timeline.handle_live_event(f.text_msg("The first message").sender(&ALICE)).await;
    timeline.handle_live_event(f.room_name("A new room name").sender(&ALICE)).await;
    timeline.handle_live_event(f.room_topic("A new room topic").sender(&ALICE)).await;
    // Alice invites Bob and Bob joins
    timeline.handle_live_event(f.member(&ALICE).invited(&BOB)).await;
    timeline.handle_live_event(f.member(&BOB).previous(MembershipState::Invite)).await;
    // Bob changes his display name
    timeline
        .handle_live_event(
            f.member(&BOB).display_name("Big Bob 99").previous(MembershipState::Join),
        )
        .await;

    // The timeline should contain everything except for the invite and join events
    let event_items: Vec<Arc<TimelineItem>> = timeline.get_event_items().await;
    let num_text_message_items = event_items.iter().filter(is_text_message_item).count();
    let num_room_name_items = event_items.iter().filter(is_room_name_item).count();
    let num_room_topic_items = event_items.iter().filter(is_room_topic_item).count();
    let num_membership_change_items = event_items.iter().filter(is_membership_change_item).count();
    let num_profile_change_items = event_items.iter().filter(is_profile_change_item).count();
    assert_eq!(event_items.len(), 5);
    assert_eq!(num_text_message_items, 1);
    assert_eq!(num_room_name_items, 1);
    assert_eq!(num_room_topic_items, 1);
    assert_eq!(num_membership_change_items, 0);
    assert_eq!(num_profile_change_items, 2);
}

#[async_test]
async fn test_event_filter_exclude_profile_changes() {
    // Only return room name events
    let event_filter = TimelineEventFilter::Exclude(vec![TimelineEventCondition::ProfileChange]);

    let timeline = TestTimelineBuilder::new()
        .settings(TimelineSettings {
            event_filter: Arc::new(move |event, _| event_filter.filter(event)),
            ..Default::default()
        })
        .build();
    let f = &timeline.factory;

    // Add Alice's join event
    timeline.handle_live_event(f.member(&ALICE).membership(MembershipState::Join)).await;
    // Alice changes her avatar
    timeline
        .handle_live_event(
            f.member(&ALICE)
                .avatar_url(mxc_uri!("mxc://example.org/SEsfnsuifSDFSSEF"))
                .previous(MembershipState::Join),
        )
        .await;
    // Alice sends a message and changes the room name and topic
    timeline.handle_live_event(f.text_msg("The first message").sender(&ALICE)).await;
    timeline.handle_live_event(f.room_name("A new room name").sender(&ALICE)).await;
    timeline.handle_live_event(f.room_topic("A new room topic").sender(&ALICE)).await;
    // Alice invites Bob and Bob joins
    timeline.handle_live_event(f.member(&ALICE).invited(&BOB)).await;
    timeline.handle_live_event(f.member(&BOB).previous(MembershipState::Invite)).await;
    // Bob changes his display name
    timeline
        .handle_live_event(
            f.member(&BOB).display_name("Big Bob 99").previous(MembershipState::Join),
        )
        .await;

    // The timeline should contain everything except for the display name and avatar
    // URL changes
    let event_items: Vec<Arc<TimelineItem>> = timeline.get_event_items().await;
    let num_text_message_items = event_items.iter().filter(is_text_message_item).count();
    let num_room_name_items = event_items.iter().filter(is_room_name_item).count();
    let num_room_topic_items = event_items.iter().filter(is_room_topic_item).count();
    let num_membership_change_items = event_items.iter().filter(is_membership_change_item).count();
    let num_profile_change_items = event_items.iter().filter(is_profile_change_item).count();
    assert_eq!(event_items.len(), 6);
    assert_eq!(num_text_message_items, 1);
    assert_eq!(num_room_name_items, 1);
    assert_eq!(num_room_topic_items, 1);
    assert_eq!(num_membership_change_items, 3);
    assert_eq!(num_profile_change_items, 0);
}

#[async_test]
async fn test_event_filter_exclude_messages_and_membership_changes() {
    // Only return room name events
    let event_filter = TimelineEventFilter::Exclude(vec![
        TimelineEventCondition::EventType(TimelineEventType::RoomMessage),
        TimelineEventCondition::MembershipChange,
    ]);

    let timeline = TestTimelineBuilder::new()
        .settings(TimelineSettings {
            event_filter: Arc::new(move |event, _| event_filter.filter(event)),
            ..Default::default()
        })
        .build();
    let f = &timeline.factory;

    // Add Alice's join event
    timeline.handle_live_event(f.member(&ALICE).membership(MembershipState::Join)).await;
    // Alice changes her avatar
    timeline
        .handle_live_event(
            f.member(&ALICE)
                .avatar_url(mxc_uri!("mxc://example.org/SEsfnsuifSDFSSEF"))
                .previous(MembershipState::Join),
        )
        .await;
    // Alice sends a message and changes the room name and topic
    timeline.handle_live_event(f.text_msg("The first message").sender(&ALICE)).await;
    timeline.handle_live_event(f.room_name("A new room name").sender(&ALICE)).await;
    timeline.handle_live_event(f.room_topic("A new room topic").sender(&ALICE)).await;
    // Alice invites Bob and Bob joins
    timeline.handle_live_event(f.member(&ALICE).invited(&BOB)).await;
    timeline.handle_live_event(f.member(&BOB).previous(MembershipState::Invite)).await;
    // Bob changes his display name
    timeline
        .handle_live_event(
            f.member(&BOB).display_name("Big Bob 99").previous(MembershipState::Join),
        )
        .await;

    // The timeline should contain everything except for the message, invite and
    // join events
    let event_items: Vec<Arc<TimelineItem>> = timeline.get_event_items().await;
    let num_text_message_items = event_items.iter().filter(is_text_message_item).count();
    let num_room_name_items = event_items.iter().filter(is_room_name_item).count();
    let num_room_topic_items = event_items.iter().filter(is_room_topic_item).count();
    let num_membership_change_items = event_items.iter().filter(is_membership_change_item).count();
    let num_profile_change_items = event_items.iter().filter(is_profile_change_item).count();
    assert_eq!(event_items.len(), 4);
    assert_eq!(num_text_message_items, 0);
    assert_eq!(num_room_name_items, 1);
    assert_eq!(num_room_topic_items, 1);
    assert_eq!(num_membership_change_items, 0);
    assert_eq!(num_profile_change_items, 2);
}

impl TestTimeline {
    async fn get_event_items(&self) -> Vec<Arc<TimelineItem>> {
        self.controller
            .items()
            .await
            .into_iter()
            .filter(|i| matches!(i.kind, TimelineItemKind::Event(_)))
            .collect()
    }
}

fn is_text_message_item(item: &&Arc<TimelineItem>) -> bool {
    match item.kind() {
        TimelineItemKind::Event(event) => match &event.content {
            TimelineItemContent::MsgLike(MsgLikeContent {
                kind: MsgLikeKind::Message(message),
                ..
            }) => {
                matches!(message.msgtype, MessageType::Text(_))
            }
            _ => false,
        },
        _ => false,
    }
}

fn is_room_name_item(item: &&Arc<TimelineItem>) -> bool {
    match item.kind() {
        TimelineItemKind::Event(event) => match &event.content {
            TimelineItemContent::OtherState(state) => {
                matches!(state.content, AnyOtherStateEventContentChange::RoomName(_))
            }
            _ => false,
        },
        _ => false,
    }
}

fn is_room_topic_item(item: &&Arc<TimelineItem>) -> bool {
    match item.kind() {
        TimelineItemKind::Event(event) => match &event.content {
            TimelineItemContent::OtherState(state) => {
                matches!(state.content, AnyOtherStateEventContentChange::RoomTopic(_))
            }
            _ => false,
        },
        _ => false,
    }
}

fn is_membership_change_item(item: &&Arc<TimelineItem>) -> bool {
    match item.kind() {
        TimelineItemKind::Event(event) => {
            matches!(&event.content, TimelineItemContent::MembershipChange(_))
        }
        _ => false,
    }
}

fn is_profile_change_item(item: &&Arc<TimelineItem>) -> bool {
    match item.kind() {
        TimelineItemKind::Event(event) => {
            matches!(&event.content, TimelineItemContent::ProfileChange(_))
        }
        _ => false,
    }
}
