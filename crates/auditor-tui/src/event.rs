//! Async bridge forwarding crossterm key and resize events into Tokio.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread::{self, JoinHandle};
use std::time::Duration;

use auditor_core::engines::aur::{AurFetchedFiles, AurPackageInfo};
use auditor_core::model::AuditReport;
use crossterm::event::{self, Event, KeyEvent, KeyEventKind, MouseEvent};
use tokio::sync::mpsc;

// Poll slice so the reader thread notices the shutdown flag promptly.
const POLL_INTERVAL: Duration = Duration::from_millis(50);

/// Events delivered asynchronously to the Ratatui event loop.
#[derive(Debug)]
pub enum AppEvent {
    Key(KeyEvent),
    Mouse(MouseEvent),
    Resize,
    AuditProgress(String),
    AuditComplete {
        report: Box<AuditReport>,
        aur_snapshots: Vec<(AurPackageInfo, AurFetchedFiles)>,
    },
    AuditFailed(String),
}

/// Owns the background terminal reader thread and async event receiver.
pub struct EventHandler {
    rx: mpsc::UnboundedReceiver<AppEvent>,
    stop: Arc<AtomicBool>,
    reader: Option<JoinHandle<()>>,
}

/// Maps a raw crossterm terminal event into an 'AppEvent', dropping key release noise.
fn map_terminal_event(ev: Event) -> Option<AppEvent> {
    match ev {
        // Forward Press and Repeat for held-key scrolling, while dropping Release events.
        Event::Key(key) if matches!(key.kind, KeyEventKind::Press | KeyEventKind::Repeat) => {
            Some(AppEvent::Key(key))
        }
        Event::Mouse(mouse) => Some(AppEvent::Mouse(mouse)),
        Event::Resize(_, _) => Some(AppEvent::Resize),
        _ => None,
    }
}

impl EventHandler {
    /// Spawns the background crossterm listener and returns the handler plus an event sender.
    pub fn spawn() -> (Self, mpsc::UnboundedSender<AppEvent>) {
        let (tx, rx) = mpsc::unbounded_channel();
        let reader_tx = tx.clone();
        let stop = Arc::new(AtomicBool::new(false));
        let reader_stop = Arc::clone(&stop);

        let reader = thread::spawn(move || {
            while !reader_stop.load(Ordering::Relaxed) {
                let Ok(ready) = event::poll(POLL_INTERVAL) else {
                    break;
                };
                if !ready {
                    continue;
                }

                let Ok(ev) = event::read() else {
                    break;
                };

                let mapped = map_terminal_event(ev);

                if let Some(app_event) = mapped
                    && reader_tx.send(app_event).is_err()
                {
                    break;
                }
            }
        });

        (
            Self {
                rx,
                stop,
                reader: Some(reader),
            },
            tx,
        )
    }

    /// Waits asynchronously for the next terminal event.
    pub async fn next(&mut self) -> Option<AppEvent> {
        self.rx.recv().await
    }

    /// Drains already-queued events so bursts can be coalesced before redrawing.
    pub fn try_recv(&mut self) -> Option<AppEvent> {
        self.rx.try_recv().ok()
    }
}

impl Drop for EventHandler {
    /// Stops the background reader thread and joins it.
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(handle) = self.reader.take() {
            let _ = handle.join();
        }
    }
}

#[cfg(test)]
mod tests {
    use crossterm::event::{KeyCode, KeyModifiers};

    use super::*;

    fn key_event(code: KeyCode, kind: KeyEventKind) -> Event {
        let mut key = KeyEvent::new(code, KeyModifiers::NONE);
        key.kind = kind;
        Event::Key(key)
    }

    #[test]
    fn map_terminal_event_forwards_press_and_repeat_but_drops_release() {
        assert!(matches!(
            map_terminal_event(key_event(KeyCode::Char('j'), KeyEventKind::Press)),
            Some(AppEvent::Key(k)) if k.kind == KeyEventKind::Press
        ));
        assert!(matches!(
            map_terminal_event(key_event(KeyCode::Char('j'), KeyEventKind::Repeat)),
            Some(AppEvent::Key(k)) if k.kind == KeyEventKind::Repeat
        ));
        assert!(map_terminal_event(key_event(KeyCode::Char('j'), KeyEventKind::Release)).is_none());
    }
}
