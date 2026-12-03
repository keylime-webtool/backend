use serde::{Deserialize, Serialize};
use tokio::sync::broadcast;

/// Real-time event channels a WebSocket client can subscribe to
/// (SDD 3.4.4, FR-100). Only `Notifications` has a producer today;
/// wiring the remaining producers is tracked separately (FR-002,
/// NFR-021).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EventChannel {
    Kpis,
    Agents,
    Alerts,
    Policies,
    Notifications,
}

impl EventChannel {
    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "kpis" => Some(Self::Kpis),
            "agents" => Some(Self::Agents),
            "alerts" => Some(Self::Alerts),
            "policies" => Some(Self::Policies),
            "notifications" => Some(Self::Notifications),
            _ => None,
        }
    }

    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Kpis => "kpis",
            Self::Agents => "agents",
            Self::Alerts => "alerts",
            Self::Policies => "policies",
            Self::Notifications => "notifications",
        }
    }
}

/// One event published on the bus. `message` is the complete
/// server-to-client frame, e.g. `{"type": "notification.created",
/// "data": {...}}` on the notifications channel (FR-100).
#[derive(Debug, Clone)]
pub struct BusEvent {
    pub channel: EventChannel,
    pub message: serde_json::Value,
}

/// Process-wide broadcast bus connecting event producers (ingestion,
/// background tasks) to WebSocket subscribers (SDD 3.4.4).
///
/// Producers never block: events are dropped when no subscriber keeps
/// up, which is acceptable for UI refresh traffic.
#[derive(Clone)]
pub struct EventBus {
    tx: broadcast::Sender<BusEvent>,
}

const BUS_CAPACITY: usize = 256;

impl Default for EventBus {
    fn default() -> Self {
        Self::new()
    }
}

impl EventBus {
    pub fn new() -> Self {
        let (tx, _) = broadcast::channel(BUS_CAPACITY);
        Self { tx }
    }

    /// Publish an event to every current subscriber.
    pub fn publish(&self, event: BusEvent) {
        // A send error means there are no receivers — nothing to do.
        let _ = self.tx.send(event);
    }

    /// Subscribe to future events; stale events are not replayed.
    pub fn subscribe(&self) -> broadcast::Receiver<BusEvent> {
        self.tx.subscribe()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn event_channel_parses_all_names() {
        for (raw, expected) in [
            ("kpis", EventChannel::Kpis),
            ("agents", EventChannel::Agents),
            ("alerts", EventChannel::Alerts),
            ("policies", EventChannel::Policies),
            ("notifications", EventChannel::Notifications),
        ] {
            assert_eq!(EventChannel::parse(raw), Some(expected));
            assert_eq!(expected.as_str(), raw);
        }
    }

    #[test]
    fn event_channel_rejects_unknown_names() {
        assert!(EventChannel::parse("bogus").is_none());
        assert!(EventChannel::parse("").is_none());
    }

    #[test]
    fn event_channel_serde_roundtrip() {
        let json = serde_json::to_string(&EventChannel::Notifications).unwrap();
        assert_eq!(json, "\"notifications\"");
        let parsed: EventChannel = serde_json::from_str(&json).unwrap();
        assert_eq!(parsed, EventChannel::Notifications);
    }

    #[tokio::test]
    async fn bus_delivers_events_to_subscribers() {
        let bus = EventBus::new();
        let mut rx = bus.subscribe();

        bus.publish(BusEvent {
            channel: EventChannel::Notifications,
            message: serde_json::json!({"type": "notification.created"}),
        });

        let event = rx.recv().await.unwrap();
        assert_eq!(event.channel, EventChannel::Notifications);
        assert_eq!(event.message["type"], "notification.created");
    }

    #[tokio::test]
    async fn publish_without_subscribers_is_noop() {
        let bus = EventBus::new();
        bus.publish(BusEvent {
            channel: EventChannel::Alerts,
            message: serde_json::json!({}),
        });
    }

    #[tokio::test]
    async fn subscriber_joined_after_publish_sees_nothing() {
        let bus = EventBus::new();
        bus.publish(BusEvent {
            channel: EventChannel::Alerts,
            message: serde_json::json!({}),
        });

        let mut rx = bus.subscribe();
        assert!(rx.try_recv().is_err());
    }
}
