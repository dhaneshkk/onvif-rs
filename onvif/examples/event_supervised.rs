// Keeps an ONVIF PullPoint subscription alive indefinitely: renews it before it expires and
// re-subscribes if the camera drops it (reboot, network loss, termination time passed).
//
// Usage:
//   ONVIF_HOST=192.168.1.50 ONVIF_USER=admin ONVIF_PASS=secret \
//     cargo run --example event_supervised -- 'tns1:VideoSource//.'
//
// The topic filter is optional. `tns1:VideoSource//.` covers tamper / scene-change / defocus
// events on most cameras; `tns1:RuleEngine//.` covers motion and line/field detection.

use onvif::event_subscription::{PullPointConfig, PullPointSupervisor, SupervisorEvent};
use onvif::soap::client::{AuthType, ClientBuilder, Credentials};
use tokio::sync::mpsc;
use url::Url;

#[tokio::main]
async fn main() {
    tracing_subscriber::fmt::init();

    let host = std::env::var("ONVIF_HOST").expect("set ONVIF_HOST");
    let credentials = Credentials {
        username: std::env::var("ONVIF_USER").expect("set ONVIF_USER"),
        password: std::env::var("ONVIF_PASS").expect("set ONVIF_PASS"),
    };
    let topic_filter = std::env::args().nth(1);

    let event_url = Url::parse(&format!("http://{}/onvif/event_service", host)).unwrap();
    let event_client = ClientBuilder::new(&event_url)
        .credentials(Some(credentials.clone()))
        .build();

    let supervisor = PullPointSupervisor::new(
        event_client,
        move |address: &str| {
            let url = Url::parse(address).map_err(|e| e.to_string())?;
            Ok(ClientBuilder::new(&url)
                .credentials(Some(credentials.clone()))
                .auth_type(AuthType::Digest)
                .build())
        },
        PullPointConfig {
            topic_filter,
            ..Default::default()
        },
    )
    .expect("valid config");

    let (tx, mut rx) = mpsc::channel(64);
    let task = tokio::spawn(async move { supervisor.run(tx).await });

    let mut ctrl_c = Box::pin(tokio::signal::ctrl_c());
    loop {
        tokio::select! {
            event = rx.recv() => match event {
                Some(SupervisorEvent::Subscribed { address, expires_in }) => {
                    println!("subscribed at {} (expires in {:?})", address, expires_in)
                }
                Some(SupervisorEvent::Renewed { expires_in }) => {
                    println!("renewed (expires in {:?})", expires_in)
                }
                Some(SupervisorEvent::Messages(messages)) => {
                    for m in messages {
                        println!("{} {:?}", m.topic.inner_text.trim(), m.message.msg.data);
                    }
                }
                Some(SupervisorEvent::SubscriptionLost { error, retry_in }) => {
                    // Events may have been missed: in a real deployment, raise an alert here.
                    println!("subscription lost: {} (retrying in {:?})", error, retry_in)
                }
                None => break,
            },
            _ = &mut ctrl_c => break,
        }
    }

    // Dropping the receiver stops the supervisor, which unsubscribes on the camera.
    drop(rx);
    let _ = task.await;
}
