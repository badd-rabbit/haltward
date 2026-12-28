//! `haltward --try`: report only. No admin rights, no settings changed, nothing written to disk.

use crate::messages;
use haltward_engine::{Verdict, analyze_program};
use haltward_platform::ProcessWatcher;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

const INTERVAL: Duration = Duration::from_millis(25);

pub fn run(paths: &[PathBuf], limit: Option<Duration>) -> Result<u8, String> {
    println!("{}\n", messages::PREVIEW_INTRO);
    if !paths.is_empty() {
        crate::scan(paths, false, false)?;
        println!();
    }

    let stop = Arc::new(AtomicBool::new(false));
    let signal = Arc::clone(&stop);
    ctrlc::set_handler(move || signal.store(true, Ordering::Relaxed)).map_err(|e| e.to_string())?;
    let mut watcher = ProcessWatcher::new().map_err(|e| e.to_string())?;
    println!("Watching commands, including ones already running. Press Ctrl-C to finish.\n");

    let started = Instant::now();
    let (mut seen, mut reported) = (0u64, 0u64);
    while !stop.load(Ordering::Relaxed) && limit.is_none_or(|l| started.elapsed() < l) {
        for event in watcher.poll().map_err(|e| e.to_string())? {
            seen += 1;
            let mut argv = event.argv.clone();
            let (report, joined) = analyze_program(&event.argv, || {
                let programs: Vec<_> = watcher.pipeline_of(&event).into_iter().map(|p| p.argv).collect();
                argv = programs.join(&"|".to_string());
                programs
            });
            let shown = if joined { &argv } else { &event.argv };
            if report.verdict() != Verdict::Clear {
                reported += 1;
                println!("{}\n", messages::running_command(shown, &report));
            }
        }
        std::thread::sleep(INTERVAL);
    }
    println!("Preview finished. Commands checked: {seen}. Reported: {reported}. Nothing was changed.");
    Ok(0)
}
