//! A long-lived ONVIF PullPoint subscription that renews itself and re-subscribes when the
//! device drops it.
//!
//! A bare `CreatePullPointSubscription` + `PullMessages` loop stops receiving events once the
//! subscription's termination time passes. Many devices (Hikvision units in particular) use a
//! termination time of about a minute, and not all of them extend it on `PullMessages`, so a
//! loop that never calls `Renew` goes quiet without any error. [`PullPointSupervisor`] keeps the
//! subscription alive:
//!
//! * it requests an explicit `InitialTerminationTime`,
//! * it tracks the time left using the device's own `CurrentTime`/`TerminationTime` pairs, so a
//!   camera clock that is off by minutes does not matter,
//! * it calls `Renew` before the subscription expires,
//! * on any renew/pull failure it unsubscribes (best effort) and creates a new subscription,
//!   with exponential backoff, and
//! * it reports every state change on a channel, so a gap in event coverage is visible to the
//!   caller instead of silent.
//!
//! [`PullPointSupervisor::run`] is a plain future that returns only when the receiver is dropped,
//! so it can run directly in `tokio::spawn` or as a child of an external supervision tree.

use schema::{b_2 as wsnt, event, transport};
use std::time::Duration;
use tokio::sync::mpsc;
use tokio::time::Instant;
use xsd_types::types as xs;

/// Settings for a [`PullPointSupervisor`].
#[derive(Debug, Clone)]
pub struct PullPointConfig {
    /// Topic filter with the `ConcreteSet` dialect, e.g. `tns1:RuleEngine//.` or
    /// `tns1:VideoSource//.`. `None` subscribes to all topics.
    pub topic_filter: Option<String>,
    /// Requested subscription lifetime, sent as `InitialTerminationTime` and on every `Renew`.
    pub termination: Duration,
    /// Renew once the time left on the subscription is at most this long.
    pub renew_margin: Duration,
    /// `PullMessages` timeout (the longest one pull may block on the device).
    pub pull_timeout: Duration,
    /// `PullMessages` message limit.
    pub message_limit: i32,
    /// First wait before re-subscribing after a failure.
    pub backoff_initial: Duration,
    /// Longest wait between re-subscribe attempts.
    pub backoff_max: Duration,
}

impl Default for PullPointConfig {
    fn default() -> Self {
        Self {
            topic_filter: None,
            termination: Duration::from_secs(60),
            renew_margin: Duration::from_secs(15),
            pull_timeout: Duration::from_secs(10),
            message_limit: 64,
            backoff_initial: Duration::from_secs(1),
            backoff_max: Duration::from_secs(60),
        }
    }
}

impl PullPointConfig {
    fn validate(&self) -> Result<(), String> {
        if self.termination.is_zero() {
            return Err("termination must be greater than zero".into());
        }
        if self.renew_margin >= self.termination {
            return Err("renew_margin must be shorter than termination".into());
        }
        if self.pull_timeout.is_zero() {
            return Err("pull_timeout must be greater than zero".into());
        }
        if self.message_limit <= 0 {
            return Err("message_limit must be positive".into());
        }
        if self.backoff_initial.is_zero() || self.backoff_initial > self.backoff_max {
            return Err("backoff_initial must be non-zero and at most backoff_max".into());
        }
        Ok(())
    }
}

/// What the supervisor reports on its channel.
#[derive(Debug)]
pub enum SupervisorEvent {
    /// A new subscription was created. `expires_in` is the lifetime the device granted.
    Subscribed {
        address: String,
        expires_in: Duration,
    },
    /// The subscription was renewed.
    Renewed { expires_in: Duration },
    /// One or more notifications arrived.
    Messages(Vec<wsnt::NotificationMessage>),
    /// The subscription failed or could not be created. Events may have been missed between
    /// this and the next [`SupervisorEvent::Subscribed`].
    SubscriptionLost { error: String, retry_in: Duration },
}

/// Keeps one PullPoint subscription alive. See the [module docs](self).
pub struct PullPointSupervisor<E, F> {
    event_service: E,
    subscription_transport: F,
    config: PullPointConfig,
}

enum Exit {
    ReceiverDropped,
    Lost(String),
}

impl<E, S, F> PullPointSupervisor<E, F>
where
    E: transport::Transport + Send + Sync,
    S: transport::Transport + Send + Sync,
    F: Fn(&str) -> Result<S, String> + Send + Sync,
{
    /// `event_service` talks to the device's event service URI.
    /// `subscription_transport` builds a transport (usually a [`crate::soap::client::Client`]
    /// with the same credentials) for the SubscriptionManager address the device returns.
    pub fn new(
        event_service: E,
        subscription_transport: F,
        config: PullPointConfig,
    ) -> Result<Self, String> {
        config.validate()?;
        Ok(Self {
            event_service,
            subscription_transport,
            config,
        })
    }

    /// Runs until `tx`'s receiver is dropped. On return the current subscription has been
    /// unsubscribed (best effort).
    pub async fn run(&self, tx: mpsc::Sender<SupervisorEvent>) {
        let mut backoff = self.config.backoff_initial;
        loop {
            let error = match self.subscribe().await {
                Ok((address, subscription, expires_in)) => {
                    if tx
                        .send(SupervisorEvent::Subscribed {
                            address,
                            expires_in,
                        })
                        .await
                        .is_err()
                    {
                        self.unsubscribe(&subscription).await;
                        return;
                    }
                    backoff = self.config.backoff_initial;
                    match self.serve(&subscription, expires_in, &tx).await {
                        Exit::ReceiverDropped => {
                            self.unsubscribe(&subscription).await;
                            return;
                        }
                        Exit::Lost(error) => {
                            self.unsubscribe(&subscription).await;
                            error
                        }
                    }
                }
                Err(error) => error,
            };

            if tx
                .send(SupervisorEvent::SubscriptionLost {
                    error,
                    retry_in: backoff,
                })
                .await
                .is_err()
            {
                return;
            }
            tokio::select! {
                _ = tokio::time::sleep(backoff) => {}
                _ = tx.closed() => return,
            }
            backoff = (backoff * 2).min(self.config.backoff_max);
        }
    }

    async fn subscribe(&self) -> Result<(String, S, Duration), String> {
        let request = event::CreatePullPointSubscription {
            filter: self
                .config
                .topic_filter
                .as_ref()
                .map(|expression| wsnt::FilterType {
                    topic_expression: Some(wsnt::TopicExpressionType {
                        dialect: "http://www.onvif.org/ver10/tev/topicExpression/ConcreteSet"
                            .to_string(),
                        inner_text: expression.clone(),
                    }),
                }),
            initial_termination_time: Some(relative_time(self.config.termination)),
            subscription_policy: None,
        };
        let response = event::create_pull_point_subscription(&self.event_service, &request)
            .await
            .map_err(|e| format!("CreatePullPointSubscription failed: {e}"))?;
        let address = response.subscription_reference.address;
        let subscription = (self.subscription_transport)(&address)
            .map_err(|e| format!("bad subscription address {address:?}: {e}"))?;
        let expires_in = remaining(
            &response.current_time,
            &response.termination_time,
            self.config.termination,
        );
        Ok((address, subscription, expires_in))
    }

    async fn serve(
        &self,
        subscription: &S,
        expires_in: Duration,
        tx: &mpsc::Sender<SupervisorEvent>,
    ) -> Exit {
        let mut expires_at = Instant::now() + expires_in;
        loop {
            let left = expires_at.saturating_duration_since(Instant::now());
            if left <= self.config.renew_margin {
                let request = wsnt::Renew {
                    termination_time: relative_time(self.config.termination),
                };
                let renewed = tokio::select! {
                    r = event::renew(subscription, &request) => r,
                    _ = tx.closed() => return Exit::ReceiverDropped,
                };
                match renewed {
                    Ok(response) => {
                        let granted = remaining(
                            &response.current_time,
                            &response.termination_time,
                            self.config.termination,
                        );
                        if granted <= self.config.renew_margin {
                            return Exit::Lost(format!(
                                "Renew granted only {granted:?}, not more than the renew margin"
                            ));
                        }
                        expires_at = Instant::now() + granted;
                        if tx
                            .send(SupervisorEvent::Renewed {
                                expires_in: granted,
                            })
                            .await
                            .is_err()
                        {
                            return Exit::ReceiverDropped;
                        }
                    }
                    Err(e) => return Exit::Lost(format!("Renew failed: {e}")),
                }
                continue;
            }

            // Never block in a pull past the point where a renew is due.
            let pull_for = self
                .config
                .pull_timeout
                .min(left - self.config.renew_margin);
            let request = event::PullMessages {
                timeout: seconds(pull_for.max(Duration::from_secs(1))),
                message_limit: self.config.message_limit,
            };
            let pulled = tokio::select! {
                r = event::pull_messages(subscription, &request) => r,
                _ = tx.closed() => return Exit::ReceiverDropped,
            };
            match pulled {
                Ok(response) => {
                    // Devices that extend the subscription on every pull report it here.
                    let extended = remaining(
                        &response.current_time,
                        &response.termination_time,
                        Duration::ZERO,
                    );
                    let candidate = Instant::now() + extended;
                    if candidate > expires_at {
                        expires_at = candidate;
                    }
                    if !response.notification_message.is_empty()
                        && tx
                            .send(SupervisorEvent::Messages(response.notification_message))
                            .await
                            .is_err()
                    {
                        return Exit::ReceiverDropped;
                    }
                }
                Err(e) => return Exit::Lost(format!("PullMessages failed: {e}")),
            }
        }
    }

    async fn unsubscribe(&self, subscription: &S) {
        let request = wsnt::Unsubscribe::default();
        // Best effort, bounded so that a dead device cannot stall shutdown or re-subscribe.
        let _ = tokio::time::timeout(
            Duration::from_secs(5),
            event::unsubscribe(subscription, &request),
        )
        .await;
    }
}

/// Time left on a subscription according to the device's own clock. Falls back to `fallback`
/// when the device reports a termination time that is not after its current time.
fn remaining(current: &xs::DateTime, termination: &xs::DateTime, fallback: Duration) -> Duration {
    (termination.value - current.value)
        .to_std()
        .ok()
        .filter(|d| !d.is_zero())
        .unwrap_or(fallback)
}

fn seconds(duration: Duration) -> xs::Duration {
    xs::Duration {
        seconds: duration.as_secs() as f64,
        ..Default::default()
    }
}

fn relative_time(duration: Duration) -> wsnt::AbsoluteOrRelativeTimeType {
    wsnt::AbsoluteOrRelativeTimeType::Duration(seconds(duration))
}

#[cfg(test)]
mod tests {
    use super::*;
    use async_trait::async_trait;
    use std::sync::{Arc, Mutex};

    /// A fake camera event service. Its clock is years off from the host clock on purpose: the
    /// supervisor must only use the device's own time pairs.
    struct Device {
        started: Instant,
        base: chrono::DateTime<chrono::FixedOffset>,
        lifetime: chrono::Duration,
        extend_on_pull: bool,
        expires: Option<chrono::DateTime<chrono::FixedOffset>>,
        next_id: u32,
        /// Pull number (1-based, counted across subscriptions) that fails as if the camera
        /// rebooted and forgot the subscription.
        fail_pull: Option<u32>,
        fail_creates: u32,
        creates: u32,
        renews: u32,
        pulls: u32,
        unsubscribes: u32,
        requests: Vec<String>,
    }

    impl Device {
        fn new(lifetime_secs: i64, extend_on_pull: bool) -> Arc<Mutex<Self>> {
            Arc::new(Mutex::new(Self {
                started: Instant::now(),
                base: chrono::DateTime::parse_from_rfc3339("2019-03-01T00:00:00Z").unwrap(),
                lifetime: chrono::Duration::seconds(lifetime_secs),
                extend_on_pull,
                expires: None,
                next_id: 0,
                fail_pull: None,
                fail_creates: 0,
                creates: 0,
                renews: 0,
                pulls: 0,
                unsubscribes: 0,
                requests: Vec::new(),
            }))
        }

        fn now(&self) -> chrono::DateTime<chrono::FixedOffset> {
            self.base + chrono::Duration::from_std(Instant::now() - self.started).unwrap()
        }
    }

    fn fmt(t: chrono::DateTime<chrono::FixedOffset>) -> String {
        t.to_rfc3339_opts(chrono::SecondsFormat::Secs, true)
    }

    #[derive(Clone)]
    struct FakeTransport(Arc<Mutex<Device>>);

    #[async_trait]
    impl transport::Transport for FakeTransport {
        async fn request(&self, message: &str) -> Result<String, transport::Error> {
            let is_pull = message.contains("PullMessages");
            if is_pull {
                // A real pull blocks for up to its timeout when no events arrive.
                tokio::time::sleep(Duration::from_secs(10)).await;
            }
            let mut d = self.0.lock().unwrap();
            d.requests.push(message.to_string());
            let now = d.now();
            if message.contains("Unsubscribe") {
                d.unsubscribes += 1;
                d.expires = None;
                return Ok(r#"<wsnt:UnsubscribeResponse xmlns:wsnt="http://docs.oasis-open.org/wsn/b-2"/>"#.into());
            }
            if message.contains("CreatePullPointSubscription") {
                d.creates += 1;
                if d.fail_creates > 0 {
                    d.fail_creates -= 1;
                    return Err(transport::Error::Connection("camera unreachable".into()));
                }
                d.next_id += 1;
                let expires = now + d.lifetime;
                d.expires = Some(expires);
                return Ok(format!(
                    r#"<tev:CreatePullPointSubscriptionResponse
                        xmlns:tev="http://www.onvif.org/ver10/events/wsdl"
                        xmlns:wsnt="http://docs.oasis-open.org/wsn/b-2"
                        xmlns:wsa5="http://www.w3.org/2005/08/addressing">
                        <tev:SubscriptionReference>
                            <wsa5:Address>http://cam/onvif/Subscription?Idx={}</wsa5:Address>
                        </tev:SubscriptionReference>
                        <wsnt:CurrentTime>{}</wsnt:CurrentTime>
                        <wsnt:TerminationTime>{}</wsnt:TerminationTime>
                    </tev:CreatePullPointSubscriptionResponse>"#,
                    d.next_id,
                    fmt(now),
                    fmt(expires)
                ));
            }
            let alive = matches!(d.expires, Some(e) if e > now);
            if message.contains("Renew") {
                d.renews += 1;
                if !alive {
                    return Err(transport::Error::Protocol("ResourceUnknownFault".into()));
                }
                let expires = now + d.lifetime;
                d.expires = Some(expires);
                return Ok(format!(
                    r#"<wsnt:RenewResponse xmlns:wsnt="http://docs.oasis-open.org/wsn/b-2">
                        <wsnt:TerminationTime>{}</wsnt:TerminationTime>
                        <wsnt:CurrentTime>{}</wsnt:CurrentTime>
                    </wsnt:RenewResponse>"#,
                    fmt(expires),
                    fmt(now)
                ));
            }
            if is_pull {
                d.pulls += 1;
                if Some(d.pulls) == d.fail_pull {
                    d.expires = None;
                    return Err(transport::Error::Protocol("ResourceUnknownFault".into()));
                }
                if !alive {
                    return Err(transport::Error::Protocol(
                        "subscription expired (ResourceUnknownFault)".into(),
                    ));
                }
                if d.extend_on_pull {
                    let expires = now + d.lifetime;
                    d.expires = Some(expires);
                }
                let expires = d.expires.unwrap();
                let message = if d.pulls.is_multiple_of(3) {
                    r#"<wsnt:NotificationMessage>
                        <wsnt:Topic Dialect="http://www.onvif.org/ver10/tev/topicExpression/ConcreteSet">tns1:VideoSource/GlobalSceneChange/ImagingService</wsnt:Topic>
                        <wsnt:Message>
                            <tt:Message UtcTime="2019-03-01T00:00:00Z" PropertyOperation="Changed">
                                <tt:Source><tt:SimpleItem Name="Source" Value="VideoSource_1"/></tt:Source>
                                <tt:Data><tt:SimpleItem Name="State" Value="true"/></tt:Data>
                            </tt:Message>
                        </wsnt:Message>
                    </wsnt:NotificationMessage>"#
                } else {
                    ""
                };
                return Ok(format!(
                    r#"<tev:PullMessagesResponse
                        xmlns:tt="http://www.onvif.org/ver10/schema"
                        xmlns:wsnt="http://docs.oasis-open.org/wsn/b-2"
                        xmlns:tev="http://www.onvif.org/ver10/events/wsdl"
                        xmlns:tns1="http://www.onvif.org/ver10/topics">
                        <tev:CurrentTime>{}</tev:CurrentTime>
                        <tev:TerminationTime>{}</tev:TerminationTime>
                        {}
                    </tev:PullMessagesResponse>"#,
                    fmt(now),
                    fmt(expires),
                    message
                ));
            }
            Err(transport::Error::Other(format!(
                "unexpected request: {message}"
            )))
        }
    }

    #[derive(Default, Debug)]
    struct Seen {
        subscribed: u32,
        renewed: u32,
        messages: u32,
        lost: Vec<(String, Duration)>,
    }

    /// Runs the supervisor against `device` for `virtual_time`, then drops the receiver and
    /// waits for the supervisor to finish.
    async fn drive(
        device: Arc<Mutex<Device>>,
        config: PullPointConfig,
        virtual_time: Duration,
    ) -> Seen {
        let event = FakeTransport(device.clone());
        let sub_device = device.clone();
        let supervisor = PullPointSupervisor::new(
            event,
            move |address: &str| {
                assert!(address.starts_with("http://cam/onvif/Subscription"));
                Ok(FakeTransport(sub_device.clone()))
            },
            config,
        )
        .unwrap();
        let (tx, mut rx) = mpsc::channel(16);
        let handle = tokio::spawn(async move { supervisor.run(tx).await });

        let mut seen = Seen::default();
        let deadline = Instant::now() + virtual_time;
        loop {
            tokio::select! {
                ev = rx.recv() => match ev.expect("supervisor stopped early") {
                    SupervisorEvent::Subscribed { .. } => seen.subscribed += 1,
                    SupervisorEvent::Renewed { .. } => seen.renewed += 1,
                    SupervisorEvent::Messages(m) => seen.messages += m.len() as u32,
                    SupervisorEvent::SubscriptionLost { error, retry_in } => seen.lost.push((error, retry_in)),
                },
                _ = tokio::time::sleep_until(deadline) => break,
            }
        }
        drop(rx);
        tokio::time::timeout(Duration::from_secs(30), handle)
            .await
            .expect("supervisor did not stop after the receiver was dropped")
            .unwrap();
        seen
    }

    #[tokio::test(start_paused = true)]
    async fn renews_a_non_extending_subscription_for_hours() {
        // A 60 s subscription that PullMessages does not extend: without Renew it would die
        // after the first minute.
        let device = Device::new(60, false);
        let seen = drive(
            device.clone(),
            PullPointConfig::default(),
            Duration::from_secs(3 * 3600),
        )
        .await;

        let d = device.lock().unwrap();
        assert!(seen.lost.is_empty(), "unexpected loss: {:?}", seen.lost);
        assert_eq!(d.creates, 1);
        assert_eq!(seen.subscribed, 1);
        assert!(d.renews >= 3 * 60 - 5, "only {} renews in 3 h", d.renews);
        assert_eq!(seen.renewed, d.renews);
        assert!(seen.messages > 0);
        assert_eq!(d.unsubscribes, 1, "should unsubscribe on shutdown");
    }

    #[tokio::test(start_paused = true)]
    async fn does_not_renew_when_pull_extends_the_subscription() {
        let device = Device::new(60, true);
        let seen = drive(
            device.clone(),
            PullPointConfig::default(),
            Duration::from_secs(3600),
        )
        .await;
        let d = device.lock().unwrap();
        assert!(seen.lost.is_empty(), "unexpected loss: {:?}", seen.lost);
        assert_eq!(d.creates, 1);
        assert_eq!(d.renews, 0);
    }

    #[tokio::test(start_paused = true)]
    async fn resubscribes_after_the_camera_forgets_the_subscription() {
        let device = Device::new(60, false);
        device.lock().unwrap().fail_pull = Some(20);
        let seen = drive(
            device.clone(),
            PullPointConfig::default(),
            Duration::from_secs(1800),
        )
        .await;
        let d = device.lock().unwrap();
        assert_eq!(seen.lost.len(), 1, "{:?}", seen.lost);
        assert!(seen.lost[0].0.contains("PullMessages failed"));
        assert_eq!(d.creates, 2);
        assert_eq!(seen.subscribed, 2);
        // Unsubscribe of the dead subscription, then of the live one at shutdown.
        assert_eq!(d.unsubscribes, 2);
    }

    #[tokio::test(start_paused = true)]
    async fn backs_off_exponentially_while_the_camera_is_unreachable() {
        let device = Device::new(60, false);
        device.lock().unwrap().fail_creates = 5;
        let seen = drive(
            device.clone(),
            PullPointConfig::default(),
            Duration::from_secs(600),
        )
        .await;
        let retries: Vec<u64> = seen.lost.iter().map(|(_, r)| r.as_secs()).collect();
        assert_eq!(retries, vec![1, 2, 4, 8, 16]);
        assert_eq!(seen.subscribed, 1);
        assert_eq!(device.lock().unwrap().creates, 6);
    }

    #[tokio::test(start_paused = true)]
    async fn sends_explicit_termination_times_and_topic_filter() {
        let device = Device::new(60, false);
        let config = PullPointConfig {
            topic_filter: Some("tns1:VideoSource//.".into()),
            ..Default::default()
        };
        drive(device.clone(), config, Duration::from_secs(120)).await;
        let d = device.lock().unwrap();
        let create = d
            .requests
            .iter()
            .find(|r| r.contains("CreatePullPointSubscription"))
            .unwrap();
        assert!(
            create.contains("InitialTerminationTime>PT60S<"),
            "{}",
            create
        );
        assert!(create.contains("tns1:VideoSource//.</"), "{}", create);
        let renew = d.requests.iter().find(|r| r.contains("Renew")).unwrap();
        assert!(renew.contains("TerminationTime>PT60S<"), "{}", renew);
        let pull = d
            .requests
            .iter()
            .find(|r| r.contains("PullMessages"))
            .unwrap();
        assert!(pull.contains("Timeout>PT10S<"), "{}", pull);
    }

    #[test]
    fn rejects_inconsistent_config() {
        let bad = PullPointConfig {
            renew_margin: Duration::from_secs(60),
            ..Default::default()
        };
        assert!(bad.validate().is_err());
        assert!(PullPointConfig::default().validate().is_ok());
    }
}
