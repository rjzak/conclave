// SPDX-License-Identifier: Apache-2.0

#![cfg_attr(
    all(not(debug_assertions), feature = "gui"),
    windows_subsystem = "windows"
)]
#![deny(clippy::all)]
//#![deny(clippy::cargo)]
#![deny(clippy::pedantic)]
#![forbid(unsafe_code)]

use conclave_tracker::TrackerConfig;

use std::path::PathBuf;

use clap::{Parser, ValueHint};

pub use conclave_common::VERSION_BANNER as VERSION;

/// Conclave Tracker
#[derive(Parser, Debug)]
#[command(author, about, version = VERSION)]
struct Args {
    /// Path to config
    #[arg(short, long, value_hint = ValueHint::FilePath, default_value = conclave_tracker::default_config_path().into_os_string())]
    config: PathBuf,

    #[arg(long, hide = true, default_value_t = false, action)]
    gen_config: bool,
}

#[cfg(not(feature = "gui"))]
#[tokio::main]
async fn main() -> anyhow::Result<std::process::ExitCode> {
    conclave_common::init_tracing_with_system_logger(
        #[cfg(target_family = "windows")]
        "Conclave Tracker",
    );
    let args = Args::parse();
    let config = TrackerConfig::load_or_save(&args.config)
        .map_err(|e| panic!("Unable to read {}: {e}", args.config.display()))
        .unwrap();

    let blocked_count = config.blocked.len();
    let tracker = conclave_tracker::State::new(
        config.ip,
        config.port,
        config.public,
        config.keys,
        config.blocked,
    );
    if !args.gen_config {
        if blocked_count > 0 {
            println!(
                "Listening on {}:{}, blocking {blocked_count}.",
                config.ip, config.port
            );
        } else {
            println!("Listening on {}:{}", config.ip, config.port);
        }
        tracker.serve().await?;
    }
    Ok(std::process::ExitCode::SUCCESS)
}

#[cfg(feature = "gui")]
fn main() -> eframe::Result {
    #[cfg(target_family = "windows")]
    conclave_common::init_tracing_with_system_logger(
        #[cfg(target_family = "windows")]
        "Conclave Tracker",
    );
    #[cfg(not(target_family = "windows"))]
    conclave_common::init_tracing();
    let args = Args::parse();
    let config = TrackerConfig::load_or_save(&args.config)
        .map_err(|e| panic!("Unable to read {}: {e}", args.config.display()))
        .unwrap();

    if args.gen_config {
        return Ok(());
    }

    let blocked_count = config.blocked.len();
    let tracker = conclave_tracker::State::new(
        config.ip,
        config.port,
        config.public,
        config.keys,
        config.blocked,
    );
    if blocked_count > 0 {
        println!(
            "Listening on {}:{}, blocking {blocked_count}.",
            config.ip, config.port
        );
    } else {
        println!("Listening on {}:{}", config.ip, config.port);
    }

    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .unwrap();
    let tracker_copy = tracker.clone();
    rt.spawn(async move {
        if let Err(e) = tracker_copy.serve().await {
            eprintln!("Tracker error: {e}");
        }
    });

    let options = eframe::NativeOptions {
        viewport: eframe::egui::ViewportBuilder::default()
            .with_icon(eframe::egui::IconData {
                rgba: image::load_from_memory(include_bytes!("../tracker.png"))
                    .unwrap()
                    .to_rgba8()
                    .to_vec(),
                width: 182,
                height: 221,
            })
            .with_inner_size([240.0, 85.0])
            .with_resizable(false),
        ..Default::default()
    };

    eframe::run_native(
        "Conclave Tracker",
        options,
        Box::new(|_cc| Ok(Box::new(tracker))),
    )
}

#[test]
fn cli() {
    use clap::CommandFactory;

    Args::command().debug_assert();
}
