use tracing::level_filters::LevelFilter;
use tracing_subscriber::util::SubscriberInitExt;

pub fn init(level: &str, format: &str) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let filter = match level {
        "trace" => LevelFilter::TRACE,
        "debug" => LevelFilter::DEBUG,
        "info" => LevelFilter::INFO,
        "warn" => LevelFilter::WARN,
        "error" => LevelFilter::ERROR,
        _ => return Err("invalid log level".into()),
    };
    if format == "json" {
        tracing_subscriber::fmt()
            .with_max_level(filter)
            .with_writer(std::io::stderr)
            .json()
            .finish()
            .try_init()?;
    } else if format == "text" {
        tracing_subscriber::fmt()
            .with_max_level(filter)
            .with_writer(std::io::stderr)
            .finish()
            .try_init()?;
    } else {
        return Err("invalid log format".into());
    }
    Ok(())
}
