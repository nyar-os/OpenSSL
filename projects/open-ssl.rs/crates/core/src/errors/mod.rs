mod convert;
mod display;

use serde::Serialize;

/// The result type of this crate.
pub type Result<T> = std::result::Result<T, Error>;

/// The only capability-level states a consumer may observe.
#[derive(Debug, Copy, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum CapabilityState {
    /// The current host cannot provide this capability at all.
    UnsupportedPlatform,
    /// The capability exists in the product model but is not implemented yet.
    NotImplemented,
    /// A required dependency or admission gate is missing.
    DependencyBlocked,
}

impl CapabilityState {
    /// Stable machine-readable code.
    pub const fn code(self) -> &'static str {
        match self {
            Self::UnsupportedPlatform => "unsupported_platform",
            Self::NotImplemented => "not_implemented",
            Self::DependencyBlocked => "dependency_blocked",
        }
    }

    /// Parse a stable code back into its state.
    pub fn from_code(code: &str) -> Option<Self> {
        match code {
            "unsupported_platform" => Some(Self::UnsupportedPlatform),
            "not_implemented" => Some(Self::NotImplemented),
            "dependency_blocked" => Some(Self::DependencyBlocked),
            _ => None,
        }
    }
}

/// Stable error codes shared by the native boundary and the CLI.
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub enum ErrorCode {
    /// A capability is unavailable on the current platform.
    UnsupportedPlatform,
    /// A capability is registered but not implemented.
    NotImplemented,
    /// A required dependency is missing or not admitted.
    DependencyBlocked,
    /// The caller passed an invalid argument.
    InvalidArgument,
    /// An I/O operation failed.
    Io,
    /// The network transport failed or refused the request.
    Network,
    /// A remote peer or document violated the protocol contract.
    Protocol,
    /// The host, provider, or server denied the operation.
    Denied,
    /// An internal invariant failed.
    Internal,
}

impl ErrorCode {
    /// Stable machine-readable code.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::UnsupportedPlatform => "unsupported_platform",
            Self::NotImplemented => "not_implemented",
            Self::DependencyBlocked => "dependency_blocked",
            Self::InvalidArgument => "invalid_argument",
            Self::Io => "io_error",
            Self::Network => "network_error",
            Self::Protocol => "protocol_error",
            Self::Denied => "denied",
            Self::Internal => "internal_error",
        }
    }

    /// Map a capability state to the matching error code.
    pub const fn from_state(state: CapabilityState) -> Self {
        match state {
            CapabilityState::UnsupportedPlatform => Self::UnsupportedPlatform,
            CapabilityState::NotImplemented => Self::NotImplemented,
            CapabilityState::DependencyBlocked => Self::DependencyBlocked,
        }
    }
}

/// The concrete failure behind an [`Error`]; the variant alone fixes the code.
///
/// Callers pass only the data that the failure carries, never a code or a
/// preformatted message. [`ErrorKind::code`] derives the stable code and
/// [`ErrorKind::message`] derives the human-readable detail.
#[derive(Debug, Clone)]
pub enum ErrorKind {
    /// The current host cannot provide the capability at all.
    UnsupportedPlatform {
        /// Stable capability id, when the failure belongs to one.
        capability: Option<String>,
        /// What the host cannot provide.
        detail: String,
    },
    /// The capability exists in the product model but is not implemented yet.
    NotImplemented {
        /// Stable capability id, when the failure belongs to one.
        capability: Option<String>,
        /// What is missing.
        detail: String,
    },
    /// A required dependency or admission gate is missing.
    DependencyBlocked {
        /// Missing dependency, such as the WebView runtime.
        dependency: String,
        /// Stable capability id, when the failure belongs to one.
        capability: Option<String>,
        /// What is missing.
        detail: String,
    },
    /// The caller passed an invalid argument.
    InvalidArgument {
        /// Explanation of the rejected argument.
        detail: String,
    },
    /// An I/O operation failed.
    Io {
        /// Explanation including the failing path.
        detail: String,
    },
    /// The network transport failed or refused the request.
    Network {
        /// Explanation of the transport failure.
        detail: String,
    },
    /// A remote peer or document violated the protocol contract.
    Protocol {
        /// Which contract was violated.
        detail: String,
    },
    /// The host, provider, or server denied the operation.
    Denied {
        /// What was denied and why.
        detail: String,
    },
    /// An internal invariant failed.
    Internal {
        /// Which invariant failed.
        detail: String,
    },
}

impl ErrorKind {
    /// The stable code implied by this failure kind.
    pub const fn code(&self) -> ErrorCode {
        match self {
            Self::UnsupportedPlatform { .. } => ErrorCode::UnsupportedPlatform,
            Self::NotImplemented { .. } => ErrorCode::NotImplemented,
            Self::DependencyBlocked { .. } => ErrorCode::DependencyBlocked,
            Self::InvalidArgument { .. } => ErrorCode::InvalidArgument,
            Self::Io { .. } => ErrorCode::Io,
            Self::Network { .. } => ErrorCode::Network,
            Self::Protocol { .. } => ErrorCode::Protocol,
            Self::Denied { .. } => ErrorCode::Denied,
            Self::Internal { .. } => ErrorCode::Internal,
        }
    }

    /// The capability id, when the failure belongs to one.
    pub fn capability(&self) -> Option<&str> {
        match self {
            Self::UnsupportedPlatform { capability, .. }
            | Self::NotImplemented { capability, .. }
            | Self::DependencyBlocked { capability, .. } => capability.as_deref(),
            _ => None,
        }
    }

    /// The human-readable detail. Never contains credentials.
    pub fn message(&self) -> &str {
        match self {
            Self::UnsupportedPlatform { detail, .. }
            | Self::NotImplemented { detail, .. }
            | Self::DependencyBlocked { detail, .. }
            | Self::InvalidArgument { detail }
            | Self::Io { detail }
            | Self::Network { detail }
            | Self::Protocol { detail }
            | Self::Denied { detail }
            | Self::Internal { detail } => detail,
        }
    }
}

/// A structured error crossing the native and CLI boundaries.
#[derive(Debug, Clone)]
pub struct Error {
    kind: ErrorKind,
}

impl Error {
    /// Build an error from its failure kind.
    pub const fn new(kind: ErrorKind) -> Self {
        Self { kind }
    }

    /// The concrete failure kind.
    pub const fn kind(&self) -> &ErrorKind {
        &self.kind
    }

    /// The stable error code implied by the failure kind.
    pub const fn code(&self) -> ErrorCode {
        self.kind.code()
    }

    /// The capability id, when the error belongs to one.
    pub fn capability(&self) -> Option<&str> {
        self.kind.capability()
    }

    /// The human-readable message. Never contains credentials.
    pub fn message(&self) -> &str {
        self.kind.message()
    }
}

impl From<ErrorKind> for Error {
    fn from(kind: ErrorKind) -> Self {
        Self::new(kind)
    }
}
