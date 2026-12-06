//! Keeps the presence monitor and passive capture in the state the owner asked for (Phase 13, reliability).
//!
//! The owner's intent is persisted (`presence_autostart` / `capture_autostart`): set true by a successful
//! POST …/start, false by …/stop. On boot and whenever the network or sleep state changes, [`decide`] says
//! what to do: start, pause (disconnected / unknown network), restart on the new network or after a resume,
//! or give up because the consent the feature needs was withdrawn. Start failures back off (30 s → 10 min) and
//! are retried at once when the network changes.
use std::sync::Arc;
use std::time::Duration;

use futures_util::future::BoxFuture;
use nc_store::Store;
use tracing::{info, warn};
use ulid::Ulid;

use crate::netwatch::{Link, NetRx};

/// What the supervisor sees about the network relative to a monitor.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Net {
    /// Not known yet (startup) or no watcher on this platform: leave things as they are.
    Pending,
    Down,
    /// Connected to a network that was never observed (no session on it yet).
    Unknown,
    Known(Ulid),
}

impl Net {
    pub fn of(link: &Link) -> Self {
        match link {
            Link::Pending => Net::Pending,
            Link::Down => Net::Down,
            Link::Up { network: Some(n), .. } => Net::Known(*n),
            Link::Up { network: None, .. } => Net::Unknown,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Inputs {
    /// The owner wants it running (persisted intent).
    pub wanted: bool,
    pub running: bool,
    /// The consent the feature needs is still granted (always true for features without one).
    pub consent: bool,
    pub net: Net,
    /// Network the running monitor attributes its data to.
    pub bound: Option<Ulid>,
    /// A resume from sleep happened since the last decision.
    pub resumed: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Action {
    Nothing,
    Start,
    /// Stop, keep the intent, show the note.
    Pause(String),
    /// Stop and start again (new network, or after sleep).
    Restart(String),
    /// Not running and not startable now: show the note.
    Wait(String),
    /// The consent is gone: stop if running and clear the intent.
    Withdraw(String),
}

/// The pure decision (see module docs). `what` names the feature in notes.
pub fn decide(i: &Inputs, what: &str) -> Action {
    if !i.wanted {
        return Action::Nothing;
    }
    if !i.consent {
        return Action::Withdraw(format!("The {what} was not resumed: its consent setting is off. Turn it on and start it again."));
    }
    match (i.running, i.net) {
        (_, Net::Pending) => Action::Nothing,
        (true, Net::Down) => Action::Pause(format!("Paused: the network is disconnected. The {what} resumes when it is back.")),
        (true, Net::Unknown) => Action::Pause(format!(
            "Paused: this computer joined a network that has not been observed yet. Start a session on it and the {what} resumes there."
        )),
        (true, Net::Known(n)) if i.bound != Some(n) => Action::Restart("the network changed".into()),
        (true, Net::Known(_)) if i.resumed => Action::Restart("the computer resumed from sleep".into()),
        (true, Net::Known(_)) => Action::Nothing,
        (false, Net::Down) => Action::Wait(format!("Waiting for the network: the {what} resumes when it is back.")),
        (false, Net::Unknown) => Action::Wait(format!("Waiting: this network has not been observed yet. Start a session on it and the {what} resumes.")),
        (false, Net::Known(_)) => Action::Start,
    }
}

/// Retry delay after `failures` consecutive start failures: 30 s, 60 s, … capped at 10 min.
pub fn backoff(failures: u32) -> Duration {
    Duration::from_secs((30u64 << failures.min(5)).min(600))
}

/// A monitor the supervisor can drive. Implemented by the presence and capture managers.
pub trait Supervised: Send + Sync + 'static {
    /// "presence monitor" / "passive capture" (for notes and logs).
    fn what(&self) -> &'static str;
    /// Settings key of the persisted intent.
    fn intent_key(&self) -> &'static str;
    fn wanted(&self) -> bool;
    fn set_wanted(&self, on: bool);
    fn running(&self) -> bool;
    fn bound_network(&self) -> Option<Ulid>;
    fn consent(&self) -> BoxFuture<'_, bool>;
    /// Start as the system (not the owner); Err = reason it could not start now.
    fn start_system(&self) -> BoxFuture<'_, Result<(), String>>;
    /// Stop as the system, keeping the intent; `note` is shown in the status (None clears it).
    fn stop_system(&self, note: Option<String>) -> BoxFuture<'_, ()>;
    /// Show (or clear) a note in the status while not running.
    fn set_note(&self, note: Option<String>);
}

/// Persist the owner's intent (best effort; logged on failure).
pub async fn persist_intent(store: &Store, key: &str, on: bool) {
    if let Err(e) = store.set_setting(key, &serde_json::Value::Bool(on)).await {
        warn!(key, "could not store the monitor intent: {e}");
    }
}

pub async fn load_intent(store: &Store, key: &str) -> bool {
    matches!(store.get_setting(key).await, Ok(Some(serde_json::Value::Bool(true))))
}

/// Supervision loop. Re-evaluates on every network/sleep change and every 30 s.
pub async fn supervise(m: Arc<dyn Supervised>, store: Store, mut net: NetRx) {
    let what = m.what();
    if load_intent(&store, m.intent_key()).await {
        info!("{what}: resuming after restart (owner left it on)");
        m.set_wanted(true);
    }
    let mut tick = tokio::time::interval(Duration::from_secs(30));
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let mut seen_resume = net.borrow().resume_epoch;
    let mut seen_change = net.borrow().change_epoch;
    let mut failures = 0u32;
    let mut retry_at: Option<tokio::time::Instant> = None;
    let mut last_note: Option<String> = None;
    loop {
        tokio::select! {
            r = net.changed() => {
                if r.is_err() {
                    // Watcher gone: keep supervising on the timer only.
                    tick.tick().await;
                }
            }
            _ = tick.tick() => {}
        }
        let now = net.borrow().clone();
        let resumed = now.resume_epoch != seen_resume;
        if now.change_epoch != seen_change || resumed {
            // Something changed: retry a failed start at once.
            failures = 0;
            retry_at = None;
        }
        seen_change = now.change_epoch;
        let inputs = Inputs {
            wanted: m.wanted(),
            running: m.running(),
            consent: m.consent().await,
            net: Net::of(&now.link),
            bound: m.bound_network(),
            resumed,
        };
        let action = decide(&inputs, what);
        match &action {
            Action::Nothing => {}
            Action::Start => {
                if retry_at.is_some_and(|t| tokio::time::Instant::now() < t) {
                    continue;
                }
                match m.start_system().await {
                    Ok(()) => {
                        info!("{what}: started by the supervisor");
                        failures = 0;
                        retry_at = None;
                        last_note = None;
                    }
                    Err(e) => {
                        let wait = backoff(failures);
                        failures = failures.saturating_add(1);
                        retry_at = Some(tokio::time::Instant::now() + wait);
                        let note = format!("Could not resume yet ({e}); retrying in {} s.", wait.as_secs());
                        if last_note.as_deref() != Some(note.as_str()) {
                            warn!("{what}: {note}");
                        }
                        m.set_note(Some(note.clone()));
                        last_note = Some(note);
                    }
                }
            }
            Action::Pause(note) => {
                info!("{what}: {note}");
                m.stop_system(Some(note.clone())).await;
                last_note = Some(note.clone());
            }
            Action::Restart(why) => {
                info!("{what}: restarting because {why}");
                m.stop_system(None).await;
                if let Err(e) = m.start_system().await {
                    let wait = backoff(failures);
                    failures = failures.saturating_add(1);
                    retry_at = Some(tokio::time::Instant::now() + wait);
                    let note = format!("Could not restart after {why} ({e}); retrying in {} s.", wait.as_secs());
                    warn!("{what}: {note}");
                    m.set_note(Some(note.clone()));
                    last_note = Some(note);
                }
            }
            Action::Wait(note) => {
                if last_note.as_deref() != Some(note.as_str()) {
                    info!("{what}: {note}");
                    m.set_note(Some(note.clone()));
                    last_note = Some(note.clone());
                }
            }
            Action::Withdraw(note) => {
                warn!("{what}: {note}");
                if inputs.running {
                    m.stop_system(Some(note.clone())).await;
                } else {
                    m.set_note(Some(note.clone()));
                }
                m.set_wanted(false);
                persist_intent(&store, m.intent_key(), false).await;
                last_note = Some(note.clone());
            }
        }
        // Only consume the resume once it has been acted on (a pending network keeps it for later).
        if !matches!(inputs.net, Net::Pending) {
            seen_resume = now.resume_epoch;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn base() -> Inputs {
        Inputs { wanted: true, running: false, consent: true, net: Net::Known(Ulid::nil()), bound: None, resumed: false }
    }

    #[test]
    fn not_wanted_does_nothing() {
        for running in [false, true] {
            let i = Inputs { wanted: false, running, net: Net::Down, ..base() };
            assert_eq!(decide(&i, "x"), Action::Nothing);
        }
    }

    #[test]
    fn boot_resume_on_known_network_starts() {
        assert_eq!(decide(&base(), "x"), Action::Start);
    }

    #[test]
    fn withdrawn_consent_blocks_and_clears() {
        let i = Inputs { consent: false, ..base() };
        assert!(matches!(decide(&i, "passive capture"), Action::Withdraw(_)));
        let i = Inputs { consent: false, running: true, bound: Some(Ulid::nil()), ..base() };
        assert!(matches!(decide(&i, "passive capture"), Action::Withdraw(_)));
    }

    #[test]
    fn pending_network_waits_silently() {
        let i = Inputs { net: Net::Pending, ..base() };
        assert_eq!(decide(&i, "x"), Action::Nothing);
        let i = Inputs { net: Net::Pending, running: true, bound: Some(Ulid::nil()), resumed: true, ..base() };
        assert_eq!(decide(&i, "x"), Action::Nothing);
    }

    #[test]
    fn disconnected_pauses_or_waits() {
        let i = Inputs { net: Net::Down, running: true, bound: Some(Ulid::nil()), ..base() };
        assert!(matches!(decide(&i, "x"), Action::Pause(_)));
        let i = Inputs { net: Net::Down, ..base() };
        assert!(matches!(decide(&i, "x"), Action::Wait(_)));
    }

    #[test]
    fn unknown_network_never_attributes_to_the_old_one() {
        let i = Inputs { net: Net::Unknown, running: true, bound: Some(Ulid::nil()), ..base() };
        assert!(matches!(decide(&i, "x"), Action::Pause(_)));
        let i = Inputs { net: Net::Unknown, ..base() };
        assert!(matches!(decide(&i, "x"), Action::Wait(_)));
    }

    #[test]
    fn switch_to_other_known_network_restarts() {
        let other = Ulid::from_parts(1, 1);
        let i = Inputs { net: Net::Known(other), running: true, bound: Some(Ulid::nil()), ..base() };
        assert!(matches!(decide(&i, "x"), Action::Restart(_)));
    }

    #[test]
    fn resume_restarts_and_steady_state_does_nothing() {
        let i = Inputs { running: true, bound: Some(Ulid::nil()), resumed: true, ..base() };
        assert!(matches!(decide(&i, "x"), Action::Restart(_)));
        let i = Inputs { running: true, bound: Some(Ulid::nil()), ..base() };
        assert_eq!(decide(&i, "x"), Action::Nothing);
    }

    #[test]
    fn backoff_grows_and_caps() {
        assert_eq!(backoff(0), Duration::from_secs(30));
        assert_eq!(backoff(1), Duration::from_secs(60));
        assert_eq!(backoff(4), Duration::from_secs(480));
        assert_eq!(backoff(5), Duration::from_secs(600));
        assert_eq!(backoff(50), Duration::from_secs(600));
    }
}
