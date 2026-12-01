use super::*;

impl From<std::io::Error> for Error {
    fn from(value: std::io::Error) -> Self {
        Self::new(ErrorKind::Io { detail: value.to_string() })
    }
}

impl From<serde_json::Error> for Error {
    fn from(value: serde_json::Error) -> Self {
        Self::new(ErrorKind::Internal { detail: value.to_string() })
    }
}

impl From<boost_net::NetError> for Error {
    fn from(value: boost_net::NetError) -> Self {
        Self::new(ErrorKind::Network { detail: value.to_string() })
    }
}

impl From<boost_net::acme::AcmeError> for Error {
    fn from(value: boost_net::acme::AcmeError) -> Self {
        use boost_net::acme::AcmeError;
        let detail = value.message().to_owned();
        let kind = match value {
            AcmeError::Protocol(_) => ErrorKind::Protocol { detail },
            AcmeError::Network(_) => ErrorKind::Network { detail },
            AcmeError::Denied(_) => ErrorKind::Denied { detail },
            AcmeError::InvalidArgument(_) => ErrorKind::InvalidArgument { detail },
        };
        Self::new(kind)
    }
}
