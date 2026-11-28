pub mod commands;

use std::io;
use std::sync::LazyLock;

use axo_pass_core::core::build_sha;
use axo_pass_core::core::dirs::{log_data_dir, vaults_dir};
use clap::{CommandFactory, Parser, Subcommand};
use clap_complete::{Shell, generate};
use tracing_appender::rolling::{RollingFileAppender, Rotation};
use tracing_subscriber::fmt::MakeWriter;
use tracing_subscriber::layer::SubscriberExt;
use tracing_subscriber::util::SubscriberInitExt;
use tracing_subscriber::{EnvFilter, fmt};

use crate::cli::commands::age::AgeCommand;
use crate::cli::commands::agent::AgentCommand;
use crate::cli::commands::browser::BrowserCommand;
use crate::cli::commands::env::EnvCommand;
use crate::cli::commands::exec::ExecCommand;
use crate::cli::commands::inject::InjectCommand;
use crate::cli::commands::item::{ItemCommand, ItemReference};
use crate::cli::commands::keychain::KeychainCommand;
use crate::cli::commands::ssh_agent::SshAgentCommand;
use crate::cli::commands::sync::SyncCommand;
use crate::cli::commands::vault::VaultCommand;
use crate::cli::commands::{pinentry, ssh_askpass};

/// The agent's log file, ~/Library/Logs/Axo Pass/agent.log.*. Used by
/// `ap agent run`. `None` if the appender could not be created.
static AGENT_LOG: LazyLock<Option<RollingFileAppender>> = LazyLock::new(|| {
    RollingFileAppender::builder()
        .max_log_files(7)
        .rotation(Rotation::DAILY)
        .filename_prefix("agent.log")
        .build(log_data_dir())
        .ok()
});

/// Log writer for the agent. It must not panic: a panic here
/// re-enters the logger from the panic hook and aborts the process. If the
/// log file is unavailable, output is discarded.
fn agent_log_writer() -> Box<dyn io::Write> {
    match AGENT_LOG.as_ref() {
        Some(appender) => Box::new(appender.make_writer()),
        None => Box::new(io::sink()),
    }
}

/// Logs panics with a backtrace. The agent's stderr is /dev/null, so a panic
/// that is not logged here leaves no record.
pub(crate) fn log_panics() {
    let default_hook = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |info| {
        let thread = std::thread::current();
        let thread = thread.name().unwrap_or("<unnamed>");
        let backtrace = std::backtrace::Backtrace::force_capture();
        log::error!("panic in thread {thread}: {info}\n{backtrace}");
        default_hook(info);
    }));
}

#[derive(Parser, Debug)]
pub struct AxoPassCli {
    #[command(subcommand)]
    pub command: Option<AxoPassCommand>,
}

#[derive(Subcommand, Debug)]
pub enum AxoPassCommand {
    /// Commands for managing vaults
    Vault(VaultCommand),

    /// Commands for managing items and credentials
    Item(ItemCommand),

    /// Commands for vault sync locations
    Sync(SyncCommand),

    /// Get item credential secret(s)
    Read {
        #[arg(required = true)]
        item_reference: Vec<ItemReference>,

        /// String to print between values (supports \n, \t, \r, \0, \xHH
        /// escapes)
        #[arg(long, short = 'd', default_value = "\\n")]
        delimiter: String,
    },

    /// Run a command with secrets interpolated into the environment
    Exec(ExecCommand),

    /// Print shell exports for env files with secrets interpolated
    Env(EnvCommand),

    /// Inject secrets into a file
    Inject(InjectCommand),

    /// Commands for managing items stored in keychain
    Keychain(KeychainCommand),

    /// Commands for age encryption
    Age(AgeCommand),

    /// Native messaging manifests for the browser extension
    #[command(hide = true)]
    Browser(BrowserCommand),

    /// Show version and build
    Info,

    SshAgent(SshAgentCommand),

    /// Long-lived agent process run by launchd
    #[command(hide = true)]
    Agent(AgentCommand),

    /// Serve gpg-agent's pinentry protocol on stdin/stdout
    #[command(hide = true)]
    Pinentry,

    /// What `SSH_ASKPASS` should point at
    #[command(hide = true)]
    SshAskpass {
        prompt: String,
    },

    #[command(hide = true)]
    Shellenv {
        #[arg(value_enum)]
        shell: Shell,
    },
}

impl AxoPassCommand {
    pub fn execute(&self) {
        let debug_log = std::env::var("FRITTATA_DEBUG").is_ok() || cfg!(debug_assertions);
        if matches!(self, AxoPassCommand::Agent(agent) if agent.logs_to_file()) {
            // launchd sends stderr to /dev/null, so the agent always logs to
            // its file, including in release builds.
            let level = if debug_log { "debug" } else { "info" };
            tracing_subscriber::registry()
                .with(EnvFilter::new(format!("{level},ssh_agent_lib=error")))
                .with(
                    fmt::layer()
                        .with_ansi(false)
                        .with_writer(agent_log_writer as fn() -> Box<dyn io::Write>),
                )
                .init();
        } else if debug_log {
            tracing_subscriber::registry()
                .with(EnvFilter::new("debug,ssh_agent_lib=error"))
                .with(
                    fmt::layer()
                        .with_ansi(true)
                        .with_writer(io::stderr as fn() -> io::Stderr),
                )
                .init();
        } else {
            // Show errors in release builds. Commands report failures with
            // log::error! and exit, so without a logger they fail silently.
            tracing_subscriber::registry()
                .with(EnvFilter::new("error,ssh_agent_lib=off"))
                .with(
                    fmt::layer()
                        .without_time()
                        .with_target(false)
                        .with_writer(io::stderr as fn() -> io::Stderr),
                )
                .init();
        }

        let detach = match self {
            AxoPassCommand::Agent(agent) => agent.should_detach(),
            AxoPassCommand::SshAgent(ssh_agent) => ssh_agent.should_detach(),
            _ => false,
        };
        if detach {
            log::debug!("Starting detached agent process...");
            commands::agent::spawn_detached();
        }

        // Initialize tokio runtime
        tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()
            .unwrap()
            .block_on(async {
                self.execute_async().await;
            });
    }

    async fn execute_async(&self) {
        match self {
            AxoPassCommand::Keychain(keychain) => keychain.execute().await,
            AxoPassCommand::Vault(vault) => vault.execute().await,
            AxoPassCommand::Item(item) => item.execute().await,
            AxoPassCommand::Sync(sync) => sync.execute().await,
            AxoPassCommand::Read {
                item_reference,
                delimiter,
            } => {
                if let Err(e) = ItemCommand::cmd_read(item_reference, None, delimiter) {
                    log::error!("{e}");
                    std::process::exit(1);
                }
            },
            AxoPassCommand::Exec(exec) => exec.execute().await,
            AxoPassCommand::Env(env) => env.execute().await,
            AxoPassCommand::Inject(inject) => inject.execute().await,
            AxoPassCommand::Age(age) => age.execute().await,
            AxoPassCommand::Browser(browser) => browser.execute().await,
            AxoPassCommand::Info => {
                println!("ap {}", env!("CARGO_PKG_VERSION"));
                println!("Built at: {}", build_sha::BUILT_AT.unwrap_or("not set"));
                println!("Build: {}", build_sha::BUILD_SHA.unwrap_or("not set"));
                println!("Vault dir: {}", vaults_dir().display());
            },
            AxoPassCommand::SshAgent(ssh_agent) => ssh_agent.run().await,
            AxoPassCommand::Agent(agent) => agent.execute().await,
            AxoPassCommand::Pinentry => pinentry::run().await,
            AxoPassCommand::SshAskpass { prompt } => ssh_askpass::run(prompt.clone()).await,
            AxoPassCommand::Shellenv { shell } => {
                // add the following to ~/.zshrc:
                // source <(ap shellenv zsh)

                // add completions
                let mut cmd = AxoPassCli::command();
                generate(*shell, &mut cmd, "ap", &mut io::stdout());

                // add ssh agent and askpass environment setup (only zsh
                // supported)
                // todo: add config flag
                if matches!(shell, Shell::Zsh) {
                    println!("{}", include_str!("commands/ssh_agent/ssh_agent.zsh"));
                    print!("{}", axo_pass_core::shell_integration::askpass_exports());
                    println!(
                        "export {}=1",
                        axo_pass_core::shell_integration::HOOK_ENV_VAR
                    );
                }
            },
        }
    }
}
