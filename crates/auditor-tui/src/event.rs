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

                let mapped = match ev {
                    // Ignore key release/repeat noise on Windows terminals.
                    Event::Key(key) if key.kind == KeyEventKind::Press => Some(AppEvent::Key(key)),
                    Event::Mouse(mouse) => Some(AppEvent::Mouse(mouse)),
                    Event::Resize(_, _) => Some(AppEvent::Resize),
                    _ => None,
                };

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
