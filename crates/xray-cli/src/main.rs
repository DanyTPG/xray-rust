/// Prints `tracing` events (Decoy222/dialMode verdicts, socket-option
/// failures) to stderr, as Xray-core logs them. Level from `XRAY_LOG`
/// (error|warn|info|debug|trace), default info.
fn init_logging() {
    use std::fmt::Write as _;
    use tracing::field::{Field, Visit};
    struct Visitor(String);
    impl Visit for Visitor {
        fn record_debug(&mut self, field: &Field, value: &dyn std::fmt::Debug) {
            if field.name() == "message" {
                let _ = write!(self.0, " {value:?}");
            } else {
                let _ = write!(self.0, " {}={value:?}", field.name());
            }
        }
    }
    struct Subscriber(tracing::Level);
    impl tracing::Subscriber for Subscriber {
        fn enabled(&self, metadata: &tracing::Metadata<'_>) -> bool {
            metadata.level() <= &self.0
        }
        fn new_span(&self, _: &tracing::span::Attributes<'_>) -> tracing::span::Id {
            tracing::span::Id::from_u64(1)
        }
        fn record(&self, _: &tracing::span::Id, _: &tracing::span::Record<'_>) {}
        fn record_follows_from(&self, _: &tracing::span::Id, _: &tracing::span::Id) {}
        fn event(&self, event: &tracing::Event<'_>) {
            let mut visitor = Visitor(String::new());
            event.record(&mut visitor);
            eprintln!("[{}]{}", event.metadata().level(), visitor.0);
        }
        fn enter(&self, _: &tracing::span::Id) {}
        fn exit(&self, _: &tracing::span::Id) {}
    }
    let level = match std::env::var("XRAY_LOG").as_deref() {
        Ok("error") => tracing::Level::ERROR,
        Ok("warn") => tracing::Level::WARN,
        Ok("debug") => tracing::Level::DEBUG,
        Ok("trace") => tracing::Level::TRACE,
        _ => tracing::Level::INFO,
    };
    let _ = tracing::subscriber::set_global_default(Subscriber(level));
}

fn main() {
    init_logging();
    let mut builder = tokio::runtime::Builder::new_multi_thread();
    // Multiplexed transports share connection state. Extra workers add lock
    // handoffs; keep a bounded default while preserving Tokio's explicit override.
    if std::env::var_os("TOKIO_WORKER_THREADS").is_none() {
        builder.worker_threads(2);
    }
    let runtime = builder.enable_all().build().expect("create Tokio runtime");
    runtime.block_on(run());
}

async fn run() {
    if let Err(error) = xray_cli::run_cli_with_shutdown(std::env::args(), shutdown_signal()).await {
        let code = match &error {
            xray_cli::CliError::ConfigCheckFailed { code } => i32::from(*code),
            xray_cli::CliError::InvalidArguments(_) | xray_cli::CliError::Output { .. } => 2,
            _ => 1,
        };
        // A check has already emitted its complete text or JSON report.
        if !matches!(error, xray_cli::CliError::ConfigCheckFailed { .. }) {
            eprintln!("{error}");
        }
        std::process::exit(code);
    }
}

/// Completes on the first graceful stop request. On unix that is SIGINT or
/// SIGTERM, the two signals Xray-core stops on; SIGTERM is what
/// `systemctl stop`, `docker stop` and launchd send. Other targets wait for
/// Ctrl+C.
///
/// The handlers are installed on the first poll, so a signal that arrives
/// before then still ends the process at once, as one sent to Xray-core
/// before its server has started does.
#[cfg(unix)]
async fn shutdown_signal() {
    use tokio::signal::unix::{signal, SignalKind};

    let (mut interrupt, mut terminate) = match (
        signal(SignalKind::interrupt()),
        signal(SignalKind::terminate()),
    ) {
        (Ok(interrupt), Ok(terminate)) => (interrupt, terminate),
        (Err(error), _) | (_, Err(error)) => {
            eprintln!("failed to wait for shutdown signal: {error}");
            return;
        }
    };
    tokio::select! {
        _ = interrupt.recv() => {}
        _ = terminate.recv() => {}
    }
}

#[cfg(not(unix))]
async fn shutdown_signal() {
    if let Err(error) = tokio::signal::ctrl_c().await {
        eprintln!("failed to wait for shutdown signal: {error}");
    }
}
