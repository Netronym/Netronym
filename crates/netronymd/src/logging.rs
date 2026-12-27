//! The server's log: standard error from the start, plus daily files once `[log] dir` is read.

use netronym_server::config::LogConfig;
use tracing_subscriber::layer::SubscriberExt;
use tracing_subscriber::util::SubscriberInitExt;
use tracing_subscriber::{EnvFilter, Registry, fmt, reload};

type FileLayer = fmt::Layer<
    Registry,
    fmt::format::DefaultFields,
    fmt::format::Format,
    tracing_appender::non_blocking::NonBlocking,
>;

/// Changes the logging set up by [`init`].
pub struct Logging {
    file: reload::Handle<Option<FileLayer>, Registry>,
    filter: reload::Handle<
        EnvFilter,
        tracing_subscriber::layer::Layered<reload::Layer<Option<FileLayer>, Registry>, Registry>,
    >,
    from_env: bool,
}

/// Logs to standard error at `NETRONYM_LOG` (default `info`).
pub fn init() -> Logging {
    let env = EnvFilter::try_from_env("NETRONYM_LOG");
    let from_env = env.is_ok();
    let (file_layer, file) = reload::Layer::new(None::<FileLayer>);
    let (filter_layer, filter) = reload::Layer::new(env.unwrap_or_else(|_| EnvFilter::new("info")));
    tracing_subscriber::registry()
        .with(file_layer)
        .with(filter_layer)
        .with(fmt::layer().with_writer(std::io::stderr))
        .init();
    Logging {
        file,
        filter,
        from_env,
    }
}

impl Logging {
    /// Applies `[log]`; the returned guard flushes the file when dropped.
    pub fn apply(
        &self,
        c: &LogConfig,
    ) -> Result<Option<tracing_appender::non_blocking::WorkerGuard>, String> {
        if let (Some(level), false) = (&c.level, self.from_env) {
            let f = EnvFilter::try_new(level).map_err(|e| format!("[log] level: {e}"))?;
            self.filter.reload(f).map_err(|e| e.to_string())?;
        }
        let Some(dir) = &c.dir else {
            return Ok(None);
        };
        std::fs::create_dir_all(dir).map_err(|e| format!("{}: {e}", dir.display()))?;
        let appender = tracing_appender::rolling::Builder::new()
            .rotation(tracing_appender::rolling::Rotation::DAILY)
            .filename_prefix("netronym")
            .filename_suffix("log")
            .max_log_files(c.max_files.max(1))
            .build(dir)
            .map_err(|e| format!("{}: {e}", dir.display()))?;
        let (writer, guard) = tracing_appender::non_blocking(appender);
        let layer = fmt::layer().with_ansi(false).with_writer(writer);
        self.file.reload(Some(layer)).map_err(|e| e.to_string())?;
        tracing::info!(dir = %dir.display(), "logging to files");
        Ok(Some(guard))
    }
}
