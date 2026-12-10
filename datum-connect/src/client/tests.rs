// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: Apache-2.0

//! The client's lifecycle, driven by a scripted tunnel under paused time.
//! The conformance suite checks the same behavior against a provider.

use std::collections::VecDeque;
use std::sync::Mutex;
use std::sync::atomic::AtomicU32;

use super::*;
use crate::credential::{Callback, Static};
use crate::network::Transport;

fn net() -> Network {
    Network {
        prefix: "2001:db8:1::/96".parse().unwrap(),
        address: "2001:db8:1::1".parse().unwrap(),
        routes: vec!["2001:db8:ff::/48".parse().unwrap()],
        mtu: 1280,
    }
}

const H3: Path = Path {
    transport: Transport::H3,
    fallback: false,
};
const H2_FALLBACK: Path = Path {
    transport: Transport::H2,
    fallback: true,
};

enum Step {
    /// End the attempt at once with this error.
    Fail(Error),
    /// Report up on the path, stay up this long, then end with the error.
    Up(Path, Duration, Error),
    /// Report up and stay up until cancelled.
    UpForever(Path),
}

#[derive(Default)]
struct Fake {
    steps: Mutex<VecDeque<Step>>,
    tokens: Mutex<Vec<BearerToken>>,
    starts: Mutex<Vec<Instant>>,
}

impl Fake {
    fn starts(&self) -> Vec<Duration> {
        let s = self.starts.lock().unwrap();
        s.windows(2).map(|w| w[1] - w[0]).collect()
    }

    fn attempts(&self) -> usize {
        self.starts.lock().unwrap().len()
    }
}

impl Tunnel for Arc<Fake> {
    fn run<'a>(
        &'a self,
        credential: &'a Credential,
        _device: Arc<DeviceLink>,
        reporter: Arc<Reporter>,
    ) -> BoxFuture<'a, Error> {
        Box::pin(async move {
            let token = credential.token().clone();
            self.tokens.lock().unwrap().push(token);
            self.starts.lock().unwrap().push(Instant::now());
            let step = self.steps.lock().unwrap().pop_front();
            match step {
                Some(Step::Fail(e)) => e,
                Some(Step::Up(path, d, e)) => {
                    reporter.up(net(), path);
                    tokio::time::sleep(d).await;
                    e
                }
                Some(Step::UpForever(path)) => {
                    reporter.up(net(), path);
                    std::future::pending().await
                }
                None => std::future::pending().await,
            }
        })
    }
}

fn transient() -> Error {
    Error::transient("tunnel dropped")
}

fn refused() -> Error {
    Error::new(ErrorKind::CredentialRefused, "401")
}

fn client_with(steps: Vec<Step>, source: Arc<dyn CredentialSource>) -> (Client, Arc<Fake>) {
    let fake = Arc::new(Fake::default());
    *fake.steps.lock().unwrap() = steps.into();
    let c = Client::with_tunnel(Box::new(fake.clone()), source, Backoff::default());
    (c, fake)
}

fn client(steps: Vec<Step>) -> (Client, Arc<Fake>) {
    client_with(steps, Arc::new(Static::new("tok").unwrap()))
}

fn device() -> Device {
    let (d, tx, _rx) = Device::packets(4);
    std::mem::forget(tx); // keep the device open for the whole test
    d
}

fn spawn_run(c: &Client) -> tokio::task::JoinHandle<Result<(), Error>> {
    tokio::spawn(c.run(device()))
}

/// Longer than any wait a test here sits through. Time is paused, so a test
/// that would wait forever fails as soon as nothing else is left to run.
const EVENT_WAIT: Duration = Duration::from_secs(600);

async fn next_event(ev: &mut Events) -> Event {
    tokio::time::timeout(EVENT_WAIT, ev.recv())
        .await
        .expect("no event in time")
        .expect("client dropped")
}

async fn until_state(ev: &mut Events, want: State) -> Event {
    loop {
        let e = next_event(ev).await;
        if e.state == want {
            return e;
        }
    }
}

/// Lets every task run until all are blocked on timers or I/O.
async fn settle() {
    for _ in 0..50 {
        tokio::task::yield_now().await;
    }
}

#[test]
fn core_01_bad_backoff_is_invalid_config() {
    let cfg = Config {
        masque: crate::masque::Config::new("masque.example.net", "ns/vpc"),
        credential: Arc::new(Static::new("tok").unwrap()),
        backoff: Backoff {
            initial: Duration::ZERO,
            max: Duration::from_secs(1),
        },
    };
    assert_eq!(
        Client::new(cfg).unwrap_err().kind(),
        &ErrorKind::InvalidConfig
    );
    let cfg = Config {
        masque: crate::masque::Config::new("", "ns/vpc"),
        credential: Arc::new(Static::new("tok").unwrap()),
        backoff: Backoff::default(),
    };
    assert_eq!(
        Client::new(cfg).unwrap_err().kind(),
        &ErrorKind::InvalidConfig
    );
}

#[tokio::test(start_paused = true)]
async fn core_02_state_and_network_follow_transitions() {
    let (c, _) = client(vec![Step::Up(H3, Duration::from_secs(5), transient())]);
    assert_eq!(c.state(), State::Down);
    let mut ev = c.events();
    let run = spawn_run(&c);
    let connecting = next_event(&mut ev).await;
    assert_eq!(connecting.state, State::Connecting);
    assert!(connecting.network.is_none());
    let up = next_event(&mut ev).await;
    assert_eq!(up.state, State::Up);
    assert_eq!(up.network, Some(net()));
    assert_eq!(c.network(), Some(net()));
    let down = next_event(&mut ev).await;
    assert_eq!(down.state, State::Down);
    assert!(down.error.is_some());
    assert!(c.network().is_none());
    c.stop();
    run.await.unwrap().unwrap();
    assert_eq!(c.state(), State::Down);
}

#[tokio::test(start_paused = true)]
async fn core_03_transient_failures_back_off() {
    let steps = (0..7).map(|_| Step::Fail(transient())).collect();
    let (c, fake) = client(steps);
    let run = spawn_run(&c);
    while fake.attempts() < 8 {
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    c.stop();
    run.await.unwrap().unwrap();
    let secs: Vec<u64> = fake.starts().iter().map(|d| d.as_secs()).collect();
    assert_eq!(secs, vec![1, 2, 4, 8, 16, 30, 30]);
}

#[tokio::test(start_paused = true)]
async fn core_04_backoff_grows_while_tunnels_drop_soon() {
    let steps = (0..4)
        .map(|_| Step::Up(H3, Duration::from_secs(5), transient()))
        .collect();
    let (c, fake) = client(steps);
    let run = spawn_run(&c);
    while fake.attempts() < 5 {
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    c.stop();
    run.await.unwrap().unwrap();
    let secs: Vec<u64> = fake.starts().iter().map(|d| d.as_secs()).collect();
    assert_eq!(secs, vec![5 + 1, 5 + 2, 5 + 4, 5 + 8]);
}

#[tokio::test(start_paused = true)]
async fn core_05_backoff_resets_after_stable_tunnel() {
    let (c, fake) = client(vec![
        Step::Fail(transient()),
        Step::Fail(transient()),
        Step::Up(H3, Duration::from_secs(61), transient()),
    ]);
    let run = spawn_run(&c);
    while fake.attempts() < 4 {
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    c.stop();
    run.await.unwrap().unwrap();
    let secs: Vec<u64> = fake.starts().iter().map(|d| d.as_secs()).collect();
    assert_eq!(secs, vec![1, 2, 61 + 1]);
}

#[tokio::test(start_paused = true)]
async fn core_06_stable_window_counts_from_first_up() {
    // A tunnel that reports up, then up again on a new path, measures its
    // stability from the first up.
    struct Moving;
    impl Tunnel for Moving {
        fn run<'a>(
            &'a self,
            _c: &'a Credential,
            _d: Arc<DeviceLink>,
            r: Arc<Reporter>,
        ) -> BoxFuture<'a, Error> {
            Box::pin(async move {
                r.up(net(), H2_FALLBACK);
                tokio::time::sleep(Duration::from_secs(40)).await;
                r.up(net(), H3);
                tokio::time::sleep(Duration::from_secs(25)).await;
                transient()
            })
        }
    }
    let c = Client::with_tunnel(
        Box::new(Moving),
        Arc::new(Static::new("tok").unwrap()),
        Backoff::default(),
    );
    let mut ev = c.events();
    let run = spawn_run(&c);
    // Two attempts: the second starts 1 s after the first ends, because
    // 65 s from the first up is past the window and the wait reset.
    until_state(&mut ev, State::Down).await;
    let t = Instant::now();
    until_state(&mut ev, State::Connecting).await;
    assert_eq!(t.elapsed().as_secs(), 1);
    c.stop();
    run.await.unwrap().unwrap();
}

#[tokio::test(start_paused = true)]
async fn core_07_refused_credential_refetched_and_tried_at_once() {
    let n = Arc::new(AtomicU32::new(0));
    let n2 = n.clone();
    let source = Arc::new(Callback::new(move || {
        let i = n2.fetch_add(1, Ordering::SeqCst);
        async move { BearerToken::new(format!("tok-{i}")) }
    }));
    let (c, fake) = client_with(vec![Step::Fail(refused()), Step::UpForever(H3)], source);
    let mut ev = c.events();
    let run = spawn_run(&c);
    until_state(&mut ev, State::Up).await;
    assert_eq!(fake.starts(), vec![Duration::ZERO]);
    let tokens = fake.tokens.lock().unwrap().clone();
    assert_eq!(tokens[1], BearerToken::new("tok-1").unwrap());
    assert_eq!(n.load(Ordering::SeqCst), 2);
    c.stop();
    run.await.unwrap().unwrap();
}

#[tokio::test(start_paused = true)]
async fn core_09_same_credential_after_refusal_revokes() {
    let (c, fake) = client(vec![Step::Fail(refused())]);
    let r = c.run(device()).await;
    assert_eq!(r.unwrap_err().kind(), &ErrorKind::Revoked);
    assert_eq!(c.state(), State::Revoked);
    assert_eq!(fake.attempts(), 1);
}

#[tokio::test(start_paused = true)]
async fn core_10_fresh_credential_refused_revokes() {
    let n = Arc::new(AtomicU32::new(0));
    let source = Arc::new(Callback::new(move || {
        let i = n.fetch_add(1, Ordering::SeqCst);
        async move { BearerToken::new(format!("tok-{i}")) }
    }));
    let (c, fake) = client_with(vec![Step::Fail(refused()), Step::Fail(refused())], source);
    let r = c.run(device()).await;
    assert_eq!(r.unwrap_err().kind(), &ErrorKind::Revoked);
    assert_eq!(fake.attempts(), 2);
}

#[tokio::test(start_paused = true)]
async fn refused_after_up_reconnects_with_backoff() {
    let (c, fake) = client(vec![
        Step::Up(H3, Duration::from_secs(5), refused()),
        Step::UpForever(H3),
    ]);
    let mut ev = c.events();
    let run = spawn_run(&c);
    until_state(&mut ev, State::Up).await;
    until_state(&mut ev, State::Up).await;
    assert_eq!(fake.starts(), vec![Duration::from_secs(6)]);
    c.stop();
    run.await.unwrap().unwrap();
}

#[tokio::test(start_paused = true)]
async fn core_12_replaced_and_13_terminal_state_stays() {
    let (c, _) = client(vec![Step::Fail(Error::new(
        ErrorKind::Replaced,
        "replaced",
    ))]);
    let r = c.run(device()).await;
    assert_eq!(r.unwrap_err().kind(), &ErrorKind::Replaced);
    assert_eq!(c.state(), State::Replaced);
    c.stop();
    assert_eq!(c.state(), State::Replaced);

    let incompatible = Error::new(
        ErrorKind::IncompatibleContract {
            supported: vec!["0.2".into()],
        },
        "x",
    );
    let (c, fake) = client(vec![Step::Fail(incompatible)]);
    let mut ev = c.events();
    let r = c.run(device()).await;
    assert!(matches!(
        r.unwrap_err().kind(),
        ErrorKind::IncompatibleContract { .. }
    ));
    assert_eq!(
        until_state(&mut ev, State::Incompatible).await.state,
        State::Incompatible
    );
    assert_eq!(c.state(), State::Incompatible);
    assert_eq!(fake.attempts(), 1);
}

#[tokio::test(start_paused = true)]
async fn core_14_15_source_failure_retried_with_backoff() {
    let n = Arc::new(AtomicU32::new(0));
    let n2 = n.clone();
    let source = Arc::new(Callback::new(move || {
        let i = n2.fetch_add(1, Ordering::SeqCst);
        async move {
            match i {
                0 => Err(Error::transient("keychain locked")),
                1 => BearerToken::new(""), // no credential
                2 => BearerToken::new("tok"),
                // The refetch after a refusal returns nothing.
                3 => BearerToken::new(" "),
                _ => BearerToken::new("tok-2"),
            }
        }
    }));
    let (c, fake) = client_with(vec![Step::Fail(refused()), Step::UpForever(H3)], source);
    let mut ev = c.events();
    let run = spawn_run(&c);
    let t = Instant::now();
    let down = until_state(&mut ev, State::Down).await;
    assert_eq!(down.error.unwrap().kind(), &ErrorKind::Transient);
    until_state(&mut ev, State::Up).await;
    // Waits: 1 s, 2 s for the two source failures, then 4 s after the
    // refetch failed.
    assert_eq!(t.elapsed().as_secs(), 1 + 2 + 4);
    assert_eq!(fake.attempts(), 2);
    c.stop();
    run.await.unwrap().unwrap();
}

#[tokio::test(start_paused = true)]
async fn core_16_stop_during_backoff() {
    let (c, _) = client(vec![Step::Fail(transient())]);
    let mut ev = c.events();
    let run = spawn_run(&c);
    until_state(&mut ev, State::Down).await;
    let t = Instant::now();
    c.stop();
    run.await.unwrap().unwrap();
    assert!(t.elapsed() < Duration::from_millis(10));
    assert_eq!(c.state(), State::Down);
}

#[tokio::test(start_paused = true)]
async fn core_17_stop_during_credential_fetch() {
    let source = Arc::new(Callback::new(std::future::pending));
    let (c, _) = client_with(vec![], source);
    let mut ev = c.events();
    let run = spawn_run(&c);
    until_state(&mut ev, State::Connecting).await;
    settle().await;
    c.stop();
    run.await.unwrap().unwrap();
    assert_eq!(c.state(), State::Down);
}

#[tokio::test(start_paused = true)]
async fn core_18_stop_while_up_and_drop_stops() {
    let (c, _) = client(vec![Step::UpForever(H3)]);
    let mut ev = c.events();
    let run = spawn_run(&c);
    until_state(&mut ev, State::Up).await;
    c.stop();
    run.await.unwrap().unwrap();
    assert_eq!(c.state(), State::Down);
    assert!(c.network().is_none());

    // Dropping the run future stops it too, and allows another run.
    let (c, _) = client(vec![Step::UpForever(H3), Step::UpForever(H3)]);
    let mut ev = c.events();
    let run = spawn_run(&c);
    until_state(&mut ev, State::Up).await;
    run.abort();
    let _ = run.await;
    assert_eq!(c.state(), State::Down);
    let run = spawn_run(&c);
    until_state(&mut ev, State::Up).await;
    c.stop();
    run.await.unwrap().unwrap();
}

#[tokio::test(start_paused = true)]
async fn second_run_is_refused() {
    let (c, _) = client(vec![Step::UpForever(H3)]);
    let mut ev = c.events();
    let run = spawn_run(&c);
    until_state(&mut ev, State::Up).await;
    assert_eq!(
        c.run(device()).await.unwrap_err().kind(),
        &ErrorKind::AlreadyRunning
    );
    assert_eq!(c.state(), State::Up);
    c.stop();
    run.await.unwrap().unwrap();
}

#[tokio::test(start_paused = true)]
async fn device_is_exclusive_until_its_run_ends() {
    let (first, first_tunnel) = client(vec![Step::UpForever(H3)]);
    let (second, second_tunnel) = client(vec![Step::UpForever(H3)]);
    let (dev, _tx, _rx) = Device::packets(4);
    let reserved = first.run(dev.clone());
    let rejected = tokio::time::timeout(EVENT_WAIT, second.run(dev.clone())).await;
    assert_eq!(
        rejected.expect("second run waited").unwrap_err().kind(),
        &ErrorKind::AlreadyRunning
    );
    assert_eq!(first_tunnel.attempts(), 0);
    assert_eq!(second_tunnel.attempts(), 0);

    drop(reserved);
    let mut events = second.events();
    let accepted = tokio::spawn(second.run(dev.clone()));
    until_state(&mut events, State::Up).await;
    assert_eq!(
        first.run(dev.clone()).await.unwrap_err().kind(),
        &ErrorKind::AlreadyRunning
    );
    second.stop();
    accepted.await.unwrap().unwrap();

    let mut events = first.events();
    let reused = tokio::spawn(first.run(dev));
    until_state(&mut events, State::Up).await;
    first.stop();
    reused.await.unwrap().unwrap();
}

#[tokio::test(start_paused = true)]
async fn core_19_network_change_reconnects_at_once() {
    let (c, fake) = client(vec![Step::UpForever(H3), Step::UpForever(H3)]);
    let mut ev = c.events();
    let run = spawn_run(&c);
    until_state(&mut ev, State::Up).await;
    tokio::time::sleep(Duration::from_secs(3)).await;
    c.network_changed();
    let down = until_state(&mut ev, State::Down).await;
    assert_eq!(down.error.unwrap().kind(), &ErrorKind::NetworkChanged);
    until_state(&mut ev, State::Up).await;
    assert_eq!(fake.starts(), vec![Duration::from_secs(3)]);
    assert_eq!(c.stats().reconnects, 1);
    c.stop();
    run.await.unwrap().unwrap();
}

#[tokio::test(start_paused = true)]
async fn core_20_network_change_cuts_backoff_short() {
    let steps = (0..5).map(|_| Step::Fail(transient())).collect();
    let (c, fake) = client(steps);
    let run = spawn_run(&c);
    while fake.attempts() < 4 {
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    // Now waiting 8 s after the fourth failure. Cut it short: the next
    // attempt starts at once, and the wait after it is back to 1 s.
    tokio::time::sleep(Duration::from_secs(1)).await;
    c.network_changed();
    while fake.attempts() < 6 {
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    c.stop();
    run.await.unwrap().unwrap();
    let ms: Vec<u128> = fake.starts().iter().map(|d| d.as_millis() / 100).collect();
    assert_eq!(ms, vec![10, 20, 40, 11, 10]);
}

#[tokio::test(start_paused = true)]
async fn core_21_change_while_not_running_does_nothing() {
    let (c, fake) = client(vec![Step::UpForever(H3)]);
    c.network_changed();
    let mut ev = c.events();
    let run = spawn_run(&c);
    until_state(&mut ev, State::Up).await;
    tokio::time::sleep(Duration::from_secs(10)).await;
    assert_eq!(fake.attempts(), 1);
    c.stop();
    run.await.unwrap().unwrap();
}

#[tokio::test(start_paused = true)]
async fn core_22_concurrent_changes_count_as_one() {
    let (c, fake) = client(vec![
        Step::UpForever(H3),
        Step::UpForever(H3),
        Step::UpForever(H3),
    ]);
    let mut ev = c.events();
    let run = spawn_run(&c);
    until_state(&mut ev, State::Up).await;
    let threads: Vec<_> = (0..8)
        .map(|_| {
            let c = c.clone();
            std::thread::spawn(move || c.network_changed())
        })
        .collect();
    for t in threads {
        t.join().unwrap();
    }
    until_state(&mut ev, State::Up).await;
    tokio::time::sleep(Duration::from_secs(10)).await;
    assert_eq!(fake.attempts(), 2);
    c.stop();
    run.await.unwrap().unwrap();
}

#[tokio::test(start_paused = true)]
async fn core_23_24_slow_reader_loses_oldest_keeps_newest() {
    let mut steps: Vec<Step> = (0..20).map(|_| Step::Fail(transient())).collect();
    steps.push(Step::UpForever(H3));
    let (c, fake) = client(steps);
    let mut ev = c.events(); // never read until the end
    c.set_stable_after(Duration::from_secs(60));
    let run = spawn_run(&c);
    while fake.attempts() < 21 {
        tokio::time::sleep(Duration::from_secs(1)).await;
    }
    settle().await;
    let mut got = Vec::new();
    while let Some(e) = ev.try_recv() {
        got.push(e.state);
    }
    assert!(ev.missed() > 0);
    assert_eq!(got.len(), EVENT_BUFFER);
    assert_eq!(*got.last().unwrap(), State::Up);
    assert_eq!(c.state(), State::Up);
    c.stop();
    run.await.unwrap().unwrap();
}

#[tokio::test(start_paused = true)]
async fn core_25_counters() {
    struct Counting;
    impl Tunnel for Counting {
        fn run<'a>(
            &'a self,
            _c: &'a Credential,
            _d: Arc<DeviceLink>,
            r: Arc<Reporter>,
        ) -> BoxFuture<'a, Error> {
            Box::pin(async move {
                r.up(net(), H3);
                r.sent(100);
                r.received(60);
                r.dropped();
                tokio::time::sleep(Duration::from_secs(2)).await;
                transient()
            })
        }
    }
    let c = Client::with_tunnel(
        Box::new(Counting),
        Arc::new(Static::new("tok").unwrap()),
        Backoff::default(),
    );
    let mut ev = c.events();
    let run = spawn_run(&c);
    for _ in 0..2 {
        until_state(&mut ev, State::Down).await;
    }
    c.stop();
    run.await.unwrap().unwrap();
    let s = c.stats();
    assert_eq!((s.packets_out, s.bytes_out), (2, 200));
    assert_eq!((s.packets_in, s.bytes_in), (2, 120));
    assert_eq!((s.dropped, s.reconnects), (2, 2));
    assert_eq!(s.path, Some(H3));
}

#[tokio::test(start_paused = true)]
async fn core_26_fallback_reports_fallback() {
    let (c, _) = client(vec![Step::UpForever(H2_FALLBACK)]);
    let mut ev = c.events();
    let run = spawn_run(&c);
    let e = until_state(&mut ev, State::Fallback).await;
    assert_eq!(e.path, Some(H2_FALLBACK));
    assert_eq!(c.state(), State::Fallback);
    assert!(c.network().is_some());
    c.stop();
    run.await.unwrap().unwrap();
}

// A network change reported while the loop waits on the credential source
// does not end the attempt that follows, but it still counts: the tunnel
// forgets the HTTP/3 skip and the grown move-back wait, and the backoff
// starts over.
#[tokio::test(start_paused = true)]
async fn change_during_credential_fetch_resets_the_skip_and_backoff() {
    const MOVE_BACK: Duration = Duration::from_secs(30);

    /// Models the MASQUE tunnel's choice of transport: HTTP/3 fails on the
    /// first attempt, which skips it and grows the move-back wait.
    #[derive(Default)]
    struct Skipping {
        skip_h3: Mutex<bool>,
        move_back: Mutex<Option<Duration>>,
        /// For each attempt: the transport it tried first, the move-back
        /// wait it started with, and when it started.
        tries: Mutex<Vec<(Transport, Duration, Instant)>>,
    }
    impl Tunnel for Arc<Skipping> {
        fn network_changed(&self) {
            *self.skip_h3.lock().unwrap() = false;
            *self.move_back.lock().unwrap() = Some(MOVE_BACK);
        }

        fn run<'a>(
            &'a self,
            _credential: &'a Credential,
            _device: Arc<DeviceLink>,
            reporter: Arc<Reporter>,
        ) -> BoxFuture<'a, Error> {
            Box::pin(async move {
                let skip = *self.skip_h3.lock().unwrap();
                let first = if skip { Transport::H2 } else { Transport::H3 };
                let wait = self.move_back.lock().unwrap().unwrap_or(MOVE_BACK);
                let n = {
                    let mut tries = self.tries.lock().unwrap();
                    tries.push((first, wait, Instant::now()));
                    tries.len()
                };
                match n {
                    1 => {
                        // HTTP/3 fails, and so does a move back: skip it and
                        // double the wait. The HTTP/2 session then drops.
                        *self.skip_h3.lock().unwrap() = true;
                        *self.move_back.lock().unwrap() = Some(MOVE_BACK * 2);
                        reporter.up(net(), H2_FALLBACK);
                        transient()
                    }
                    2 => transient(),
                    _ => {
                        reporter.up(net(), if skip { H2_FALLBACK } else { H3 });
                        std::future::pending().await
                    }
                }
            })
        }
    }

    // The second fetch, the one before the second attempt, waits for the
    // test.
    let calls = Arc::new(AtomicU32::new(0));
    let resume = Arc::new(tokio::sync::Notify::new());
    let source = {
        let calls = calls.clone();
        let resume = resume.clone();
        Arc::new(Callback::new(move || {
            let i = calls.fetch_add(1, Ordering::SeqCst);
            let resume = resume.clone();
            async move {
                if i == 1 {
                    resume.notified().await;
                }
                BearerToken::new("tok")
            }
        }))
    };
    let tunnel = Arc::new(Skipping::default());
    let c = Client::with_tunnel(Box::new(tunnel.clone()), source, Backoff::default());
    let mut ev = c.events();
    let run = spawn_run(&c);

    until_state(&mut ev, State::Fallback).await;
    // After the HTTP/2 session drops, the client waits 1 s, doubles the
    // backoff to 2 s and fetches the credential again.
    while calls.load(Ordering::SeqCst) < 2 {
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    settle().await;
    c.network_changed();
    settle().await;
    resume.notify_one();

    let up = loop {
        let e = next_event(&mut ev).await;
        if matches!(e.state, State::Up | State::Fallback) {
            break e;
        }
    };
    c.stop();
    run.await.unwrap().unwrap();

    let tries = tunnel.tries.lock().unwrap();
    assert_eq!(tries.len(), 3);
    // The attempt after the change tries HTTP/3 first, with the move-back
    // wait back at its initial value.
    assert_eq!((tries[1].0, tries[1].1), (Transport::H3, MOVE_BACK));
    // The backoff started over: 1 s after that attempt failed, not 2 s.
    assert_eq!(tries[2].2 - tries[1].2, Backoff::default().initial);
    assert_eq!(up.path, Some(H3));
}

// A stop between the call to run and the first poll of its future ends the
// run: the client is running from the call.
#[tokio::test(start_paused = true)]
async fn stop_before_first_poll_ends_the_run() {
    let (c, fake) = client(vec![Step::UpForever(H3)]);
    let run = c.run(device());
    c.stop();
    let r = tokio::time::timeout(EVENT_WAIT, run).await;
    r.expect("stop was lost").unwrap();
    assert_eq!(fake.attempts(), 0);
    assert_eq!(c.state(), State::Down);

    // The same through a task that has not run yet.
    let run = tokio::spawn(c.run(device()));
    c.stop();
    let r = tokio::time::timeout(EVENT_WAIT, run).await;
    r.expect("stop was lost").unwrap().unwrap();
    assert_eq!(fake.attempts(), 0);

    // The stop ended that run only; the next one runs.
    let mut ev = c.events();
    let run = spawn_run(&c);
    until_state(&mut ev, State::Up).await;
    c.stop();
    run.await.unwrap().unwrap();
}

#[tokio::test(start_paused = true)]
async fn unpolled_run_holds_the_claim_until_dropped() {
    let (c, fake) = client(vec![Step::UpForever(H3)]);
    let first = c.run(device());
    assert_eq!(
        c.run(device()).await.unwrap_err().kind(),
        &ErrorKind::AlreadyRunning
    );
    drop(first);
    assert_eq!(fake.attempts(), 0);
    let mut ev = c.events();
    let run = spawn_run(&c);
    until_state(&mut ev, State::Up).await;
    c.stop();
    run.await.unwrap().unwrap();
}

#[tokio::test(start_paused = true)]
async fn invalid_config_from_the_tunnel_ends_the_run() {
    let (c, fake) = client(vec![Step::Fail(Error::invalid_config("bad header"))]);
    let mut ev = c.events();
    let r = tokio::time::timeout(EVENT_WAIT, c.run(device())).await;
    assert_eq!(
        r.expect("retried").unwrap_err().kind(),
        &ErrorKind::InvalidConfig
    );
    assert_eq!(fake.attempts(), 1);
    let down = until_state(&mut ev, State::Down).await;
    assert_eq!(down.error.unwrap().kind(), &ErrorKind::InvalidConfig);
    assert_eq!(c.state(), State::Down);
}

// The tunnel's future is gone when run's future completes, so nothing of
// the attempt outlives the run.
#[tokio::test(start_paused = true)]
async fn tunnel_future_is_dropped_before_run_returns() {
    struct Flag(Arc<AtomicBool>);
    impl Drop for Flag {
        fn drop(&mut self) {
            self.0.store(true, Ordering::SeqCst);
        }
    }
    struct Holding(Arc<AtomicBool>);
    impl Tunnel for Holding {
        fn run<'a>(
            &'a self,
            _c: &'a Credential,
            _d: Arc<DeviceLink>,
            r: Arc<Reporter>,
        ) -> BoxFuture<'a, Error> {
            let flag = Flag(self.0.clone());
            Box::pin(async move {
                let _flag = flag;
                r.up(net(), H3);
                std::future::pending().await
            })
        }
    }
    let dropped = Arc::new(AtomicBool::new(false));
    let c = Client::with_tunnel(
        Box::new(Holding(dropped.clone())),
        Arc::new(Static::new("tok").unwrap()),
        Backoff::default(),
    );
    let mut ev = c.events();
    let run = c.run(device());
    tokio::pin!(run);
    tokio::select! {
        _ = &mut run => panic!("run ended"),
        _ = until_state(&mut ev, State::Up) => {}
    }
    assert!(!dropped.load(Ordering::SeqCst));
    c.stop();
    run.await.unwrap();
    assert!(dropped.load(Ordering::SeqCst));
}

// Connector keys: a 401 is retried until the propagation deadline, a 403
// is final. Other sources keep the refetch-once rule (CORE-07 to CORE-10
// above).

fn key_refused(status: u16) -> Error {
    Error::credential_refused(status, format!("{status}"))
}

fn key_client(steps: Vec<Step>, propagation: Option<Duration>) -> (Client, Arc<Fake>) {
    let seed: [u8; 32] = std::array::from_fn(|i| i as u8);
    let mut key = crate::credential::ConnectorKey::new(
        &seed,
        "03a107bff3ce10be1d70dd18e74bc09967e4d6309ba50d5f1ddc8664125531b8",
        "tenant-ns/vpc",
    )
    .unwrap();
    if let Some(p) = propagation {
        key = key.with_propagation(p);
    }
    client_with(steps, Arc::new(key))
}

fn secs(d: &[Duration]) -> Vec<u64> {
    d.iter().map(Duration::as_secs).collect()
}

#[tokio::test(start_paused = true)]
async fn cred_09_key_refused_with_401_retries_then_comes_up() {
    let mut steps: Vec<Step> = (0..4).map(|_| Step::Fail(key_refused(401))).collect();
    steps.push(Step::UpForever(H3));
    let (c, fake) = key_client(steps, None);
    let mut ev = c.events();
    let run = spawn_run(&c);
    let down = until_state(&mut ev, State::Down).await;
    let error = down.error.unwrap();
    assert_eq!(error.kind(), &ErrorKind::CredentialRefused);
    assert_eq!(error.http_status(), Some(401));
    until_state(&mut ev, State::Up).await;
    assert_eq!(secs(&fake.starts()), vec![1, 2, 4, 8]);
    // Each attempt signed its own token.
    let tokens = fake.tokens.lock().unwrap().clone();
    for (i, t) in tokens.iter().enumerate() {
        assert!(!tokens[..i].contains(t), "token {i} repeats an earlier one");
    }
    c.stop();
    run.await.unwrap().unwrap();
}

#[tokio::test(start_paused = true)]
async fn cred_10_key_refused_at_the_default_deadline_revokes() {
    let steps = (0..20).map(|_| Step::Fail(key_refused(401))).collect();
    let (c, fake) = key_client(steps, None);
    let started = Instant::now();
    let r = c.run(device()).await;
    assert_eq!(r.unwrap_err().kind(), &ErrorKind::Revoked);
    assert_eq!(c.state(), State::Revoked);
    // Tries about 1, 3, 7, 15, 23 and 30 s after the first 401.
    assert_eq!(secs(&fake.starts()), vec![1, 2, 4, 8, 8, 7]);
    assert_eq!(started.elapsed(), Duration::from_secs(30));
}

#[tokio::test(start_paused = true)]
async fn cred_10_key_refused_at_a_configured_deadline_revokes() {
    let steps = (0..20).map(|_| Step::Fail(key_refused(401))).collect();
    let (c, fake) = key_client(steps, Some(Duration::from_secs(5)));
    let r = c.run(device()).await;
    assert_eq!(r.unwrap_err().kind(), &ErrorKind::Revoked);
    assert_eq!(secs(&fake.starts()), vec![1, 2, 2]);
}

#[tokio::test(start_paused = true)]
async fn cred_11_key_refused_with_403_revokes_at_once() {
    let (c, fake) = key_client(vec![Step::Fail(key_refused(403))], None);
    let r = c.run(device()).await;
    assert_eq!(r.unwrap_err().kind(), &ErrorKind::Revoked);
    assert_eq!(fake.attempts(), 1);

    // A move's new session refused with 403 ends the tunnel after up.
    let (c, fake) = key_client(
        vec![
            Step::Up(H3, Duration::from_secs(5), key_refused(403)),
            Step::UpForever(H3),
        ],
        None,
    );
    let r = c.run(device()).await;
    assert_eq!(r.unwrap_err().kind(), &ErrorKind::Revoked);
    assert_eq!(fake.attempts(), 1);
}

#[tokio::test(start_paused = true)]
async fn key_refused_with_401_after_up_backs_off_as_any_source() {
    let (c, fake) = key_client(
        vec![
            Step::Up(H3, Duration::from_secs(5), key_refused(401)),
            Step::UpForever(H3),
        ],
        None,
    );
    let mut ev = c.events();
    let run = spawn_run(&c);
    until_state(&mut ev, State::Up).await;
    until_state(&mut ev, State::Up).await;
    assert_eq!(fake.starts(), vec![Duration::from_secs(6)]);
    c.stop();
    run.await.unwrap().unwrap();
}

#[tokio::test(start_paused = true)]
async fn cred_12_network_change_during_a_key_wait_keeps_the_deadline() {
    let steps = (0..20).map(|_| Step::Fail(key_refused(401))).collect();
    let (c, fake) = key_client(steps, None);
    let started = Instant::now();
    let run = spawn_run(&c);
    // Tries at 0 and 1 s, then waits 2 s. Cut that wait short.
    while fake.attempts() < 2 {
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    tokio::time::sleep(Duration::from_millis(500)).await;
    c.network_changed();
    let r = run.await.unwrap();
    assert_eq!(r.unwrap_err().kind(), &ErrorKind::Revoked);
    // The change reconnected at once, and the run still ended 30 s after
    // the first 401.
    let ms: Vec<u128> = fake.starts().iter().map(|d| d.as_millis() / 100).collect();
    assert_eq!(ms[0], 10);
    assert!((5..=6).contains(&ms[1]), "{ms:?}");
    assert_eq!(started.elapsed(), Duration::from_secs(30));
}

#[tokio::test(start_paused = true)]
async fn cred_13_a_tunnel_that_comes_up_resets_the_deadline() {
    let p = Duration::from_secs(5);
    let mut steps: Vec<Step> = vec![
        Step::Fail(key_refused(401)),
        Step::Up(H3, Duration::from_secs(10), transient()),
    ];
    steps.extend((0..20).map(|_| Step::Fail(key_refused(401))));
    let (c, fake) = key_client(steps, Some(p));
    let r = c.run(device()).await;
    assert_eq!(r.unwrap_err().kind(), &ErrorKind::Revoked);
    // 401 at 0, up at 1 for 10 s, down, backoff 1 s, then a full 5 s
    // window from the next 401 at 12: tries at 13, 15 and 17.
    assert_eq!(secs(&fake.starts()), vec![1, 11, 1, 2, 2]);
}

#[tokio::test(start_paused = true)]
async fn other_sources_keep_the_refetch_once_rule_for_401_and_403() {
    for status in [401, 403] {
        let (c, fake) = client(vec![Step::Fail(key_refused(status))]);
        let r = c.run(device()).await;
        assert_eq!(r.unwrap_err().kind(), &ErrorKind::Revoked);
        // The static source returned the refused token: revoked at once.
        assert_eq!(fake.attempts(), 1);
    }
}
