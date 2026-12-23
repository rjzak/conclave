// SPDX-License-Identifier: Apache-2.0

#![cfg_attr(
    all(not(debug_assertions), feature = "gui"),
    windows_subsystem = "windows"
)]
#![doc = include_str!("../README.md")]
#![deny(clippy::all)]
//#![deny(clippy::cargo)]
#![deny(clippy::pedantic)]
#![allow(clippy::assert_is_empty)]
#![forbid(unsafe_code)]

use conclave_server::{ServerConfig, State, default_config_paths};

use std::net::{IpAddr, Ipv4Addr};
use std::path::PathBuf;

use anyhow::Result;
use clap::{Parser, Subcommand, ValueHint};
use dialoguer::Password;
use zeroize::Zeroize;

pub use conclave_common::VERSION_BANNER as VERSION;

/// Conclave Server
#[derive(Parser, Debug)]
#[command(author, about, version = VERSION)]
enum Args {
    /// Administrative commands
    Admin(Admin),

    /// Run the server with configuration from a file (default)
    Run(Run),
}

impl Default for Args {
    fn default() -> Self {
        Args::Run(Run::default())
    }
}

#[derive(Parser, Debug)]
struct Admin {
    /// Database file path
    #[arg(short, long, value_hint = ValueHint::FilePath, default_value = default_config_paths().1.into_os_string())]
    db: PathBuf,

    /// Admin action
    #[clap(subcommand)]
    action: AdminActions,
}

#[derive(Subcommand, Clone, Debug)]
enum AdminActions {
    /// Reset the admin password
    ResetAdminPassword,

    /// Request to see how many users are currently connected
    #[cfg(unix)]
    CurrentUsers,

    /// List the trackers used by this server
    #[cfg(unix)]
    ListTrackers,

    /// Allow anonymous users to connect
    #[cfg(unix)]
    EnableAnonymous,

    /// Disallow anonymous users from connecting
    #[cfg(unix)]
    DisableAnonymous,

    /// Send a broadcast message to everyone connected to the running server
    #[cfg(unix)]
    Broadcast {
        /// The message to send
        message: String,
    },
}

/// Get a file path and parse as configuration
#[derive(Parser, Debug)]
struct Run {
    /// Database file path
    #[arg(short, long, value_hint = ValueHint::FilePath, default_value = default_config_paths().1.into_os_string())]
    database: PathBuf,

    /// Config file path
    #[arg(short, long, value_hint = ValueHint::FilePath, default_value = default_config_paths().0.into_os_string())]
    config: PathBuf,

    #[arg(long, hide = true, default_value_t = false, action)]
    gen_config: bool,
}

impl Default for Run {
    fn default() -> Self {
        let (config, database) = default_config_paths();
        Self {
            database,
            config,
            gen_config: false,
        }
    }
}

async fn common_main(args: Args) -> Result<State> {
    #[cfg(unix)]
    use conclave_server::ipc;

    let run = match args {
        Args::Admin(admin) => {
            #[cfg(unix)]
            let mut request = None;

            match &admin.action {
                #[cfg(unix)]
                AdminActions::Broadcast { message } => {
                    request = Some(ipc::IpcRequest::SendBroadcast(message.clone()));
                }
                #[cfg(unix)]
                AdminActions::CurrentUsers => {
                    request = Some(ipc::IpcRequest::GetNumberOfConnectedUsers);
                }
                #[cfg(unix)]
                AdminActions::ListTrackers => {
                    request = Some(ipc::IpcRequest::ListTrackers);
                }
                #[cfg(unix)]
                AdminActions::EnableAnonymous => {
                    request = Some(ipc::IpcRequest::EnableAnonymous);
                }
                #[cfg(unix)]
                AdminActions::DisableAnonymous => {
                    request = Some(ipc::IpcRequest::DisableAnonymous);
                }
                AdminActions::ResetAdminPassword => {
                    // The IP, ports, and mdns options don't matter as we won't start the server.
                    let state =
                        State::load(IpAddr::V4(Ipv4Addr::LOCALHOST), 9998, false, &admin.db)?;
                    let password = Password::new()
                        .with_prompt("New Password")
                        .with_confirmation("Confirm password", "Passwords mismatch")
                        .interact()?;
                    state.reset_admin_password(&password).await?;
                }
            }

            #[cfg(unix)]
            if let Some(ipc_request) = request {
                let directory = admin.db.parent().unwrap_or(std::path::Path::new(""));
                let path = ipc::socket_path(directory);
                let sender = ipc::LocalInstanceIpcSender::connect(&path).await?;
                match sender.request(&ipc_request).await? {
                    ipc::IpcResponse::BroadcastSent => {
                        println!("Broadcast sent.");
                    }
                    ipc::IpcResponse::ConnectedUsers(users) => {
                        println!("Connected users: {users}");
                    }
                    ipc::IpcResponse::TrackersList(trackers) => {
                        println!("{} trackers", trackers.len());
                        for tracker in trackers {
                            println!("{tracker}");
                        }
                    }
                    ipc::IpcResponse::OtherActionCompleted => {
                        println!("Action completed.");
                    }
                    ipc::IpcResponse::Error(e) => anyhow::bail!(e),
                }
            }
            std::process::exit(0);
        }
        Args::Run(run) => run,
    };

    let config = ServerConfig::load_or_save(&run.config)?;
    let state = if run.database.exists() {
        let s = State::load(config.ip, config.port, config.mdns, &run.database)?;
        if run.gen_config {
            std::process::exit(0);
        }
        s
    } else {
        let (state, mut password) = State::new(
            "Conclave".into(),
            "Conclave server".into(),
            config.ip,
            config.domain,
            config.port,
            config.mdns,
            &run.database,
        )?;
        println!(
            "Admin password: {}\nTake note, as this will not appear again.",
            password.as_str()
        );
        password.zeroize();
        if run.gen_config {
            std::process::exit(0);
        }
        state
    };

    Ok(state
        .with_share_directory(config.share)
        .with_blocked_ips(config.blocked))
}

/// Start the local admin socket. A failure is logged but doesn't stop the server.
#[cfg(unix)]
fn start_ipc(state: &State) {
    if let Err(e) = state.start_ipc() {
        tracing::error!("Local admin requests are unavailable: {e}");
    }
}

/// Resolves when the process is asked to stop: Ctrl-C (SIGINT) anywhere, and
/// SIGTERM (`kill`, `systemctl stop`) on Unix.
async fn shutdown_signal() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{SignalKind, signal};
        match signal(SignalKind::terminate()) {
            Ok(mut terminate) => {
                tokio::select! {
                    _ = tokio::signal::ctrl_c() => {}
                    _ = terminate.recv() => {}
                }
                return;
            }
            Err(e) => tracing::error!("Can't listen for SIGTERM: {e}"),
        }
    }
    if let Err(e) = tokio::signal::ctrl_c().await {
        tracing::error!("Can't listen for Ctrl-C: {e}");
        std::future::pending::<()>().await;
    }
}

#[cfg(not(feature = "gui"))]
#[tokio::main]
async fn main() -> Result<std::process::ExitCode> {
    conclave_common::init_tracing_with_system_logger(
        #[cfg(target_family = "windows")]
        "Conclave Server",
    );
    let args = if std::env::args().collect::<Vec<String>>().len() > 1 {
        Args::parse()
    } else {
        Args::default()
    };
    let state = common_main(args).await?;
    #[cfg(unix)]
    start_ipc(&state);

    tokio::select! {
        result = state.serve() => result.expect("Failed to start server"),
        () = shutdown_signal() => {
            tracing::info!("Shutting down");
        }
    };

    #[cfg(unix)]
    state.stop_ipc().await;
    Ok(std::process::ExitCode::SUCCESS)
}

#[cfg(feature = "gui")]
fn main() -> Result<std::process::ExitCode> {
    use std::sync::{Arc, Mutex};

    conclave_server::init_gui_tracing();

    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .expect("Failed to create Tokio runtime");

    let args = if std::env::args().collect::<Vec<String>>().len() > 1 {
        Args::parse()
    } else {
        Args::default()
    };

    let state = rt
        .block_on(common_main(args))
        .expect("Failed to load server state from provided arguments or database file.");

    // Let the GUI thread `tokio::spawn` work (such as sending a broadcast) onto the runtime.
    let _runtime = rt.enter();

    #[cfg(unix)]
    start_ipc(&state);

    #[cfg(debug_assertions)]
    {
        let wgpu = wgpu::Instance::enabled_backend_features();
        eprintln!("WGPU Features: {wgpu:?}");
    }

    let options = eframe::NativeOptions {
        viewport: eframe::egui::ViewportBuilder::default()
            .with_icon(eframe::egui::IconData {
                rgba: image::load_from_memory(include_bytes!("../server.png"))
                    .unwrap()
                    .to_rgba8()
                    .to_vec(),
                width: 182,
                height: 221,
            })
            .with_inner_size([250.0, 130.0])
            .with_resizable(false),
        ..Default::default()
    };

    let serve_error: Arc<Mutex<Option<anyhow::Error>>> = Arc::default();
    let app = ServerApp {
        state: state.clone(),
        error: serve_error.clone(),
    };
    let serving = state.clone();
    let serve_error_task = serve_error.clone();
    let result = eframe::run_native(
        "Conclave Server",
        options,
        Box::new(move |cc| {
            // On Ctrl-C or SIGTERM, close the window as if the user had, so
            // `run_native` returns and the cleanup below runs.
            let ctx = cc.egui_ctx.clone();
            tokio::spawn(async move {
                shutdown_signal().await;
                tracing::info!("Shutting down");
                ctx.send_viewport_cmd(eframe::egui::ViewportCommand::Close);
                ctx.request_repaint();
            });

            // Serve from here or if the server can't run redraw to show why.
            let ctx = cc.egui_ctx.clone();
            tokio::spawn(async move {
                if let Err(e) = serving.serve().await {
                    tracing::error!("Server error: {e}");
                    *serve_error_task
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(e);
                    ctx.request_repaint();
                }
            });

            Ok(Box::new(app))
        }),
    );

    #[cfg(unix)]
    rt.block_on(state.stop_ipc());
    result.map_err(|e| anyhow::anyhow!("{e}"))?;
    if let Some(e) = serve_error
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .take()
    {
        return Err(e);
    }
    Ok(std::process::ExitCode::SUCCESS)
}

/// The server's window: the usual server GUI, or once serving has failed, the
/// error and a button to quit.
#[cfg(feature = "gui")]
struct ServerApp {
    state: State,
    error: std::sync::Arc<std::sync::Mutex<Option<anyhow::Error>>>,
}

#[cfg(feature = "gui")]
impl eframe::App for ServerApp {
    fn ui(&mut self, ui: &mut eframe::egui::Ui, frame: &mut eframe::Frame) {
        let message = self
            .error
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .as_ref()
            .map(ToString::to_string);
        let Some(message) = message else {
            self.state.ui(ui, frame);
            return;
        };
        eframe::egui::CentralPanel::default().show(ui, |ui| {
            ui.heading("Server stopped");
            ui.colored_label(ui.visuals().error_fg_color, message);
            ui.add_space(8.0);
            if ui.button("Quit").clicked() {
                ui.ctx()
                    .send_viewport_cmd(eframe::egui::ViewportCommand::Close);
            }
        });
    }
}

#[test]
fn cli() {
    use clap::CommandFactory;

    Args::command().debug_assert();
}
