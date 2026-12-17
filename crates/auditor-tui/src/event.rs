//! Asnc event bridge forwarding corssterm keyboard and resize input into Tokio.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread::{self, JoinHandle};
use std::time::Duration;

use crossterm::event::{self, Event, KeyEvent, KeyEventKind};
use tokio::sync::mpsc;

/// Polling slice used by the reader thread to check the shutdown flag cleanly.
const POLL_INTERVAL: Duration = Duration::from_millis(50);

#[allow(dead_code)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AppEvent {
    /// Keyboard press delivered from the terminal.
    Key(KeyEvent),
    /// Terminal dimensions changed ('width', 'height').
    Resize(u16, u16),
}

/// Manages the background terminal reader thread and async 'AppEvent' receiver.
#[allow(dead_code)]
pub struct EventHandler {
    rx: mpsc::UnboundedReceiver<AppEvent>,
    stop: Arc<AtomicBool>,
    reader: Option<JoinHandle<()>>,
}

#[allow(dead_code)]
impl EventHandler {
    /// Spawns the background crossterm listener thread and returns an async receiver.
    pub fn spawn() -> Self {
        let (tx, rx) = mpsc::unbounded_channel();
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
                    Event::Resize(w, h) => Some(AppEvent::Resize(w, h)),
                    _ => None,
                };

                if let Some(app_event) = mapped
                    && tx.send(app_event).is_err()
                {
                    break;
                }
            }
        });

        Self {
            rx,
            stop,
            reader: Some(reader),
        }
    }

    /// Waits asynchronously for the next terminal event without burning idle CPU.
    pub async fn next(&mut self) -> Option<AppEvent> {
        self.rx.recv().await
    }
}

impl Drop for EventHandler {
    /// Signals the background reader thread to exit and waits for clean shutdown.
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(handle) = self.reader.take() {
            let _ = handle.join();
        }
    }
}
