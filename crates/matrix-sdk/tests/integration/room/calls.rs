use std::{
    sync::{
        Arc, Mutex,
        atomic::{AtomicUsize, Ordering},
    },
    time::Duration,
};

use assert_matches2::assert_matches;
use matrix_sdk::{
    room::calls::{CallError, MatrixRtcMembershipStateEvent},
    test_utils::mocks::MatrixMockServer,
};
use matrix_sdk_test::{
    JoinedRoomBuilder, async_test, event_factory::EventFactory, sync_state_event,
};
use ruma::{
    OwnedUserId,
    events::{AnySyncStateEvent, rtc::notification::NotificationType},
    owned_event_id, room_id,
    serde::Raw,
    user_id,
};
use serde_json::{Value as JsonValue, json};
use tokio::{spawn, time::timeout};

const MATRIX_RTC_EVENT_TYPES: [&str; 4] = [
    "org.matrix.msc3401.call.member",
    "m.call.member",
    "org.matrix.msc4143.rtc.member",
    "m.rtc.member",
];

fn matrix_rtc_state_event(
    event_type: &str,
    state_key: &str,
    event_id: &str,
    origin_server_ts: u64,
    content: JsonValue,
) -> Raw<AnySyncStateEvent> {
    sync_state_event!({
        "content": content,
        "type": event_type,
        "state_key": state_key,
        "sender": "@sender:example.org",
        "event_id": event_id,
        "origin_server_ts": origin_server_ts,
    })
}

fn nonempty_membership_content(event_type: &str, value: &str) -> JsonValue {
    if matches!(event_type, "org.matrix.msc3401.call.member" | "m.call.member") {
        json!({ "m.calls": [{ "opaque": value }] })
    } else {
        json!({ "memberships": [{ "opaque": value }] })
    }
}

fn assert_single_event(
    snapshot: &[MatrixRtcMembershipStateEvent],
    event_type: &str,
    state_key: &str,
    event_id: &str,
) {
    assert_eq!(snapshot.len(), 1);
    assert_eq!(snapshot[0].event_type, event_type);
    assert_eq!(snapshot[0].state_key, state_key);
    assert_eq!(snapshot[0].event_id.as_deref(), Some(event_id));
    assert_eq!(snapshot[0].sender, "@sender:example.org");
    assert!(snapshot[0].raw_json.contains(event_id));
}

#[async_test]
async fn test_matrix_rtc_initial_current_state_without_timeline() {
    let server = MatrixMockServer::new().await;
    let client = server.client_builder().build().await;
    let room_id = room_id!("!matrixrtc-current-state:example.org");
    let event = matrix_rtc_state_event(
        "m.rtc.member",
        "member-a",
        "$initial:example.org",
        1,
        nonempty_membership_content("m.rtc.member", "initial"),
    );
    let room =
        server.sync_room(&client, JoinedRoomBuilder::new(room_id).add_state_event(event)).await;

    let subscription = room.subscribe_to_matrix_rtc_membership_state().await.unwrap();

    assert_single_event(
        subscription.initial_snapshot(),
        "m.rtc.member",
        "member-a",
        "$initial:example.org",
    );
}

#[async_test]
async fn test_matrix_rtc_snapshot_includes_all_four_exact_event_types() {
    let server = MatrixMockServer::new().await;
    let client = server.client_builder().build().await;
    let room_id = room_id!("!matrixrtc-four-types:example.org");
    let events = MATRIX_RTC_EVENT_TYPES.iter().enumerate().map(|(index, event_type)| {
        matrix_rtc_state_event(
            event_type,
            &format!("member-{index}"),
            &format!("$event-{index}:example.org"),
            index as u64,
            nonempty_membership_content(event_type, "present"),
        )
    });
    let room =
        server.sync_room(&client, JoinedRoomBuilder::new(room_id).add_state_bulk(events)).await;

    let snapshot = room.matrix_rtc_membership_state().await.unwrap();
    let event_types = snapshot.iter().map(|event| event.event_type.as_str()).collect::<Vec<_>>();

    assert_eq!(
        event_types,
        vec![
            "m.call.member",
            "m.rtc.member",
            "org.matrix.msc3401.call.member",
            "org.matrix.msc4143.rtc.member",
        ]
    );
}

#[async_test]
async fn test_matrix_rtc_snapshot_excludes_unrelated_state() {
    let server = MatrixMockServer::new().await;
    let client = server.client_builder().build().await;
    let room_id = room_id!("!matrixrtc-filter:example.org");
    let membership = matrix_rtc_state_event(
        "m.call.member",
        "member-a",
        "$membership:example.org",
        1,
        nonempty_membership_content("m.call.member", "present"),
    );
    let unrelated = sync_state_event!({
        "content": { "topic": "not part of the MatrixRTC snapshot" },
        "type": "m.room.topic",
        "state_key": "",
        "sender": "@sender:example.org",
        "event_id": "$topic:example.org",
        "origin_server_ts": 2,
    });
    let room = server
        .sync_room(&client, JoinedRoomBuilder::new(room_id).add_state_bulk([membership, unrelated]))
        .await;

    let snapshot = room.matrix_rtc_membership_state().await.unwrap();

    assert_single_event(&snapshot, "m.call.member", "member-a", "$membership:example.org");
}

#[async_test]
async fn test_matrix_rtc_same_state_slot_is_replaced() {
    let server = MatrixMockServer::new().await;
    let client = server.client_builder().build().await;
    let room_id = room_id!("!matrixrtc-replacement:example.org");
    let room = server
        .sync_room(
            &client,
            JoinedRoomBuilder::new(room_id).add_state_event(matrix_rtc_state_event(
                "m.rtc.member",
                "member-a",
                "$old:example.org",
                1,
                nonempty_membership_content("m.rtc.member", "old"),
            )),
        )
        .await;
    server
        .sync_room(
            &client,
            JoinedRoomBuilder::new(room_id).add_state_event(matrix_rtc_state_event(
                "m.rtc.member",
                "member-a",
                "$new:example.org",
                2,
                nonempty_membership_content("m.rtc.member", "new"),
            )),
        )
        .await;

    let snapshot = room.matrix_rtc_membership_state().await.unwrap();

    assert_single_event(&snapshot, "m.rtc.member", "member-a", "$new:example.org");
    assert!(!snapshot[0].raw_json.contains("$old:example.org"));
}

#[async_test]
async fn test_matrix_rtc_empty_and_redacted_state_remove_slots() {
    let server = MatrixMockServer::new().await;
    let client = server.client_builder().build().await;
    let room_id = room_id!("!matrixrtc-removal:example.org");
    let room = server
        .sync_room(
            &client,
            JoinedRoomBuilder::new(room_id).add_state_bulk([
                matrix_rtc_state_event(
                    "m.call.member",
                    "empty-member",
                    "$active-call:example.org",
                    1,
                    nonempty_membership_content("m.call.member", "active"),
                ),
                matrix_rtc_state_event(
                    "m.rtc.member",
                    "redacted-member",
                    "$active-rtc:example.org",
                    1,
                    nonempty_membership_content("m.rtc.member", "active"),
                ),
            ]),
        )
        .await;
    let empty = matrix_rtc_state_event(
        "m.call.member",
        "empty-member",
        "$empty:example.org",
        2,
        json!({ "m.calls": [] }),
    );
    let redacted = sync_state_event!({
        "content": {},
        "type": "m.rtc.member",
        "state_key": "redacted-member",
        "sender": "@sender:example.org",
        "event_id": "$redacted:example.org",
        "origin_server_ts": 2,
        "unsigned": { "redacted_because": {} },
    });
    server
        .sync_room(&client, JoinedRoomBuilder::new(room_id).add_state_bulk([empty, redacted]))
        .await;

    assert!(room.matrix_rtc_membership_state().await.unwrap().is_empty());
}

#[async_test]
async fn test_matrix_rtc_update_during_initial_read_is_not_lost() {
    let server = MatrixMockServer::new().await;
    let client = server.client_builder().build().await;
    let room_id = room_id!("!matrixrtc-atomic-subscribe:example.org");
    let room = server
        .sync_room(
            &client,
            JoinedRoomBuilder::new(room_id).add_state_event(matrix_rtc_state_event(
                "m.call.member",
                "member-a",
                "$before:example.org",
                1,
                nonempty_membership_content("m.call.member", "before"),
            )),
        )
        .await;
    let subscribe = room.subscribe_to_matrix_rtc_membership_state();
    let update = server.sync_room(
        &client,
        JoinedRoomBuilder::new(room_id).add_state_event(matrix_rtc_state_event(
            "m.call.member",
            "member-a",
            "$during:example.org",
            2,
            nonempty_membership_content("m.call.member", "during"),
        )),
    );

    let (subscription, _) = tokio::join!(subscribe, update);
    let mut subscription = subscription.unwrap();
    let snapshot =
        if subscription.initial_snapshot()[0].event_id.as_deref() == Some("$during:example.org") {
            subscription.initial_snapshot().to_vec()
        } else {
            timeout(Duration::from_secs(1), subscription.next()).await.unwrap().unwrap()
        };

    assert_single_event(&snapshot, "m.call.member", "member-a", "$during:example.org");
}

#[async_test]
async fn test_matrix_rtc_live_update_is_a_full_replacement_snapshot() {
    let server = MatrixMockServer::new().await;
    let client = server.client_builder().build().await;
    let room_id = room_id!("!matrixrtc-live:example.org");
    let room = server
        .sync_room(
            &client,
            JoinedRoomBuilder::new(room_id).add_state_bulk([
                matrix_rtc_state_event(
                    "m.call.member",
                    "member-a",
                    "$a-old:example.org",
                    1,
                    nonempty_membership_content("m.call.member", "a-old"),
                ),
                matrix_rtc_state_event(
                    "m.rtc.member",
                    "member-b",
                    "$b:example.org",
                    1,
                    nonempty_membership_content("m.rtc.member", "b"),
                ),
            ]),
        )
        .await;
    let mut subscription = room.subscribe_to_matrix_rtc_membership_state().await.unwrap();
    server
        .sync_room(
            &client,
            JoinedRoomBuilder::new(room_id).add_state_event(matrix_rtc_state_event(
                "m.call.member",
                "member-a",
                "$a-new:example.org",
                2,
                nonempty_membership_content("m.call.member", "a-new"),
            )),
        )
        .await;

    let snapshot = timeout(Duration::from_secs(1), subscription.next()).await.unwrap().unwrap();

    assert_eq!(snapshot.len(), 2);
    assert_eq!(snapshot[0].event_id.as_deref(), Some("$a-new:example.org"));
    assert_eq!(snapshot[1].event_id.as_deref(), Some("$b:example.org"));

    server
        .sync_room(
            &client,
            JoinedRoomBuilder::new(room_id).add_state_event(matrix_rtc_state_event(
                "m.call.member",
                "member-a",
                "$a-new:example.org",
                2,
                nonempty_membership_content("m.call.member", "a-new"),
            )),
        )
        .await;
    assert!(timeout(Duration::from_millis(50), subscription.next()).await.is_err());
}

#[async_test]
async fn test_matrix_rtc_lag_recovers_with_a_full_resnapshot() {
    let server = MatrixMockServer::new().await;
    let client = server.client_builder().build().await;
    let room_id = room_id!("!matrixrtc-lag:example.org");
    let room = server.sync_joined_room(&client, room_id).await;
    let mut subscription = room.subscribe_to_matrix_rtc_membership_state().await.unwrap();

    for index in 0..9 {
        server
            .sync_room(
                &client,
                JoinedRoomBuilder::new(room_id).add_state_event(matrix_rtc_state_event(
                    "m.rtc.member",
                    "member-a",
                    &format!("$lag-{index}:example.org"),
                    index,
                    nonempty_membership_content("m.rtc.member", &format!("lag-{index}")),
                )),
            )
            .await;
    }

    let snapshot = timeout(Duration::from_secs(1), subscription.next()).await.unwrap().unwrap();

    assert_single_event(&snapshot, "m.rtc.member", "member-a", "$lag-8:example.org");
}

#[async_test]
async fn test_matrix_rtc_subscription_cancellation_stops_callbacks() {
    let server = MatrixMockServer::new().await;
    let client = server.client_builder().build().await;
    let room_id = room_id!("!matrixrtc-cancel:example.org");
    let room = server.sync_joined_room(&client, room_id).await;
    let mut subscription = room.subscribe_to_matrix_rtc_membership_state().await.unwrap();
    let callback_count = Arc::new(AtomicUsize::new(0));
    let task = spawn({
        let callback_count = callback_count.clone();
        async move {
            while subscription.next().await.is_ok() {
                callback_count.fetch_add(1, Ordering::SeqCst);
            }
        }
    });

    task.abort();
    task.abort();
    assert!(task.await.unwrap_err().is_cancelled());
    server
        .sync_room(
            &client,
            JoinedRoomBuilder::new(room_id).add_state_event(matrix_rtc_state_event(
                "m.call.member",
                "member-a",
                "$after-cancel:example.org",
                1,
                nonempty_membership_content("m.call.member", "after-cancel"),
            )),
        )
        .await;

    assert_eq!(callback_count.load(Ordering::SeqCst), 0);
}

#[async_test]
async fn test_matrix_rtc_dropped_room_ends_subscription_fail_closed() {
    let server = MatrixMockServer::new().await;
    let client = server.client_builder().build().await;
    let room_id = room_id!("!matrixrtc-stream-end:example.org");
    let room = server.sync_joined_room(&client, room_id).await;
    let mut subscription = room.subscribe_to_matrix_rtc_membership_state().await.unwrap();

    drop(room);
    drop(client);

    assert_matches!(
        timeout(Duration::from_secs(1), subscription.next()).await.unwrap(),
        Err(CallError::MembershipSubscriptionEnded)
    );
}

#[async_test]
async fn test_matrix_rtc_malformed_initial_state_does_not_report_readiness() {
    let server = MatrixMockServer::new().await;
    let client = server.client_builder().build().await;
    let room_id = room_id!("!matrixrtc-initial-error:example.org");
    let malformed = sync_state_event!({
        "content": { "memberships": [{ "opaque": "invalid-envelope" }] },
        "type": "m.rtc.member",
        "state_key": "member-a",
        "event_id": "$malformed:example.org",
        "origin_server_ts": 1,
    });
    let room =
        server.sync_room(&client, JoinedRoomBuilder::new(room_id).add_state_event(malformed)).await;

    assert_matches!(
        room.subscribe_to_matrix_rtc_membership_state().await,
        Err(CallError::MalformedMembershipState)
    );
}

#[async_test]
async fn test_subscribe_to_decline_call_events() {
    let server = MatrixMockServer::new().await;
    let client = server.client_builder().build().await;

    let decliners_sequences: Arc<Mutex<Vec<OwnedUserId>>> = Arc::new(Mutex::new(Vec::new()));
    let asserted_decliners = vec![user_id!("@bob:matrix.org"), user_id!("@carl:example.com")];

    let room_id = room_id!("!test:example.org");

    let notification_event_id = owned_event_id!("$00000:localhost");

    let f = EventFactory::new();
    server
        .sync_room(
            &client,
            JoinedRoomBuilder::new(room_id).add_timeline_event(
                f.rtc_notification(NotificationType::Ring)
                    .sender(user_id!("@alice:matrix.org"))
                    .event_id(&notification_event_id),
            ),
        )
        .await;

    let room = server.sync_joined_room(&client, room_id).await;

    let to_subscribe_to = notification_event_id.clone();
    let join_handle = spawn({
        let decliners_sequences = Arc::clone(&decliners_sequences);
        async move {
            let (_drop_guard, mut subscriber) =
                room.subscribe_to_call_decline_events(&to_subscribe_to);

            while let Ok(user_id) = subscriber.recv().await {
                let mut decliners_sequences = decliners_sequences.lock().unwrap();
                decliners_sequences.push(user_id);

                // When we have received 2 typing notifications, we can stop listening.
                if decliners_sequences.len() == 2 {
                    break;
                }
            }
        }
    });

    let other_notification_event_id = owned_event_id!("$11111:localhost");

    server
        .sync_room(
            &client,
            JoinedRoomBuilder::new(room_id)
                .add_timeline_event(
                    // declines another call
                    f.call_decline(&other_notification_event_id)
                        .sender(user_id!("@valere:matrix.org")),
                )
                .add_timeline_event(
                    // declines another call
                    f.call_decline(&notification_event_id).sender(user_id!("@bob:matrix.org")),
                )
                .add_timeline_event(
                    // declines another call
                    f.call_decline(&notification_event_id).sender(user_id!("@carl:example.com")),
                ),
        )
        .await;

    join_handle.await.unwrap();
    assert_eq!(decliners_sequences.lock().unwrap().to_vec(), asserted_decliners);
}

#[async_test]
async fn test_decline_call() {
    let server = MatrixMockServer::new().await;
    let client = server.client_builder().build().await;

    println!("client id is: {}", client.user_id().unwrap());
    let room_id = room_id!("!test:example.org");

    let notification_event_id = owned_event_id!("$00000:localhost");
    let a_message_event_id = owned_event_id!("$00001:localhost");
    let unknown_event_id = owned_event_id!("$00002:localhost");
    let own_notification_event_id = owned_event_id!("$00003:localhost");

    // Subscribe to the event cache (to avoid having to remotely fetch the related
    // event)
    let event_cache = client.event_cache();
    event_cache.subscribe().unwrap();

    let f = EventFactory::new().sender(user_id!("@alice:matrix.org"));
    server
        .sync_room(
            &client,
            JoinedRoomBuilder::new(room_id)
                .add_state_event(f.room_encryption())
                .add_timeline_event(
                    f.rtc_notification(NotificationType::Ring).event_id(&notification_event_id),
                )
                .add_timeline_event(
                    f.rtc_notification(NotificationType::Ring)
                        .sender(user_id!("@example:localhost"))
                        .event_id(&own_notification_event_id),
                )
                .add_timeline_event(f.text_msg("Hello, HRU? ").event_id(&a_message_event_id)),
        )
        .await;

    let room = server.sync_joined_room(&client, room_id).await;

    // Declining an unknown call should fail
    let result = room.make_decline_call_event(&unknown_event_id).await;
    assert!(result.is_err());
    assert_matches!(result.unwrap_err(), CallError::Fetch(_));

    // Declining a non call notification event should fail
    let result = room.make_decline_call_event(&a_message_event_id).await;
    assert!(result.is_err());
    assert_matches!(result.unwrap_err(), CallError::BadEventType);

    // Declining your own call notification event should fail
    let result = room.make_decline_call_event(&own_notification_event_id).await;
    assert!(result.is_err());
    assert_matches!(result.unwrap_err(), CallError::DeclineOwnCall);

    let event =
        room.make_decline_call_event(&notification_event_id).await.expect("Should not fail");

    // try to queue
    room.send_queue().send(event.into()).await.expect("Should not fail");
}
