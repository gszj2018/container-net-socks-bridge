//! Runtime errors with project-level categories and optional underlying causes.

use std::fmt;
use std::io;

use rustix::io::Errno;

pub type Result<T> = std::result::Result<T, Error>;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ErrorKind {
    InvalidConfiguration,
    InvalidArgument,
    InvalidPathType,
    InvalidOutgoingMessage,
    InvalidIncomingMessage,
    UnsupportedProtocolVersion,
    UnexpectedMessage,
    InvalidOffer,
    InvalidHello,
    PeerRejected,
    InvalidDescriptor,
    EndOfStream,
    IncompleteSend,
    DeadlineExceeded,
    SequenceExhausted,
    InstanceBusy,
    InvalidWorkerEnvironment,
    InvalidWorkerConfiguration,
    EngineExited,
    InternalState,
    PermissionDenied,
    UnsupportedOperation,
    ResourceNotFound,
    DeviceUnavailable,
    ResourceConflict,
    WouldBlock,
    IoTimeout,
    Io,
    Netlink,
}

pub struct Error {
    kind: ErrorKind,
    message: String,
    source: Option<Box<dyn std::error::Error + Send + Sync + 'static>>,
    raw_os_error: Option<i32>,
}

impl Error {
    pub fn new(kind: ErrorKind, message: impl Into<String>) -> Self {
        Self {
            kind,
            message: message.into(),
            source: None,
            raw_os_error: None,
        }
    }

    /// The message must be safe to display; sources are not formatted automatically.
    pub fn with_source(
        kind: ErrorKind,
        message: impl Into<String>,
        source: impl std::error::Error + Send + Sync + 'static,
    ) -> Self {
        Self {
            source: Some(Box::new(source)),
            ..Self::new(kind, message)
        }
    }

    /// Only use sources whose Display is safe to expose.
    pub(crate) fn from_source(kind: ErrorKind, source: impl std::error::Error + Send + Sync + 'static) -> Self {
        Self::with_source(kind, source.to_string(), source)
    }

    pub(crate) fn map_source<E: std::error::Error + Send + Sync + 'static>(kind: ErrorKind) -> impl FnOnce(E) -> Self {
        move |source| Self::from_source(kind, source)
    }

    pub(crate) fn map_message<M: Into<String>>(kind: ErrorKind) -> impl FnOnce(M) -> Self {
        move |message| Self::new(kind, message)
    }

    pub fn kind(&self) -> ErrorKind {
        self.kind
    }

    pub fn raw_os_error(&self) -> Option<i32> {
        self.raw_os_error
    }

    pub(crate) fn with_raw_os_error(mut self, raw_os_error: Option<i32>) -> Self {
        self.raw_os_error = raw_os_error;
        self
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)
    }
}

impl fmt::Debug for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Error")
            .field("kind", &self.kind)
            .field("message", &self.message)
            .field("raw_os_error", &self.raw_os_error)
            .finish_non_exhaustive()
    }
}

impl std::error::Error for Error {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        self.source.as_deref().map(|source| source as &dyn std::error::Error)
    }
}

impl ErrorKind {
    pub(crate) fn from_io(error: &io::Error) -> Self {
        if error
            .raw_os_error()
            .is_some_and(|code| code == Errno::NODEV.raw_os_error() || code == Errno::NXIO.raw_os_error())
        {
            return Self::DeviceUnavailable;
        }
        match error.kind() {
            io::ErrorKind::InvalidInput => Self::InvalidArgument,
            io::ErrorKind::PermissionDenied => Self::PermissionDenied,
            io::ErrorKind::Unsupported => Self::UnsupportedOperation,
            io::ErrorKind::NotFound => Self::ResourceNotFound,
            io::ErrorKind::AlreadyExists => Self::ResourceConflict,
            io::ErrorKind::WouldBlock => Self::WouldBlock,
            io::ErrorKind::TimedOut => Self::IoTimeout,
            io::ErrorKind::UnexpectedEof => Self::EndOfStream,
            _ => Self::Io,
        }
    }
}

impl From<io::Error> for Error {
    fn from(error: io::Error) -> Self {
        let errno = error.raw_os_error();
        Self::from_source(ErrorKind::from_io(&error), error).with_raw_os_error(errno)
    }
}

impl From<Errno> for Error {
    fn from(error: Errno) -> Self {
        io::Error::from(error).into()
    }
}
