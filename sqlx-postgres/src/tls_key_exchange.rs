//! Optional PostgreSQL key exchange policy, independent of the cached TLS connector.

use crate::error::Error;
use crate::{
    PgConnectOptions, PgConnection, PgSslMode, TlsNamedGroup, TlsNegotiation, TlsProtocolVersion,
};

/// The negotiated TLS parameters did not meet the client's
/// [key exchange requirement](crate::PgConnectOptions::require_tls_key_exchange).
///
/// This is the source of [`Error::Tls`] when the driver rejects the negotiation.
#[derive(Debug, thiserror::Error)]
#[error("TLS key exchange mismatch: expected {required:?}, got {negotiated:?}")]
pub struct PgTlsKeyExchangeMismatch {
    /// The protocol version and group required by the client.
    pub required: TlsNegotiation,
    /// The selected values, or `None` if the backend did not report them.
    pub negotiated: Option<TlsNegotiation>,
}

impl PgConnectOptions {
    /// Require an exact TLS protocol version and named group by their wire identifiers.
    ///
    /// This checks the negotiated result before sending the PostgreSQL startup message.
    /// It leaves the groups offered by the TLS provider unchanged. Connections fail if
    /// the SSL mode is not [`PgSslMode::VerifyFull`] or the backend cannot report both
    /// values. Only rustls currently reports them.
    ///
    /// The requirement is disabled by default and is not serialized into connection URLs.
    ///
    /// ```rust
    /// use sqlx_postgres::{PgConnectOptions, PgSslMode, TlsNamedGroup, TlsProtocolVersion};
    ///
    /// let tls_1_3 = TlsProtocolVersion(0x0304);
    /// let x25519_mlkem_768 = TlsNamedGroup(0x11ec);
    /// let options = PgConnectOptions::new()
    ///     .ssl_mode(PgSslMode::VerifyFull)
    ///     .require_tls_key_exchange(tls_1_3, x25519_mlkem_768);
    /// ```
    pub fn require_tls_key_exchange(
        mut self,
        protocol_version: TlsProtocolVersion,
        named_group: TlsNamedGroup,
    ) -> Self {
        self.required_tls = Some(TlsNegotiation {
            protocol_version,
            named_group: Some(named_group),
        });
        self
    }

    pub(crate) fn validate_tls_requirement(&self) -> Result<(), Error> {
        if self.required_tls.is_some() && !matches!(self.get_ssl_mode(), PgSslMode::VerifyFull) {
            return Err(Error::Configuration(
                "require_tls_key_exchange requires sslmode=verify-full".into(),
            ));
        }
        Ok(())
    }

    pub(crate) fn check_tls_negotiation(
        &self,
        negotiated: Option<TlsNegotiation>,
    ) -> Result<(), Error> {
        match self.required_tls {
            Some(required) if negotiated != Some(required) => {
                Err(Error::Tls(Box::new(PgTlsKeyExchangeMismatch {
                    required,
                    negotiated,
                })))
            }
            _ => Ok(()),
        }
    }
}

impl PgConnection {
    /// Returns the TLS protocol and named group negotiated on this physical connection.
    ///
    /// Returns `None` for plaintext and for TLS backends that do not report the
    /// handshake parameters. Currently only rustls reports them.
    pub fn tls_negotiation(&self) -> Option<TlsNegotiation> {
        self.inner.stream.tls_negotiation
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use futures_util::FutureExt;

    const TLS_1_3: TlsProtocolVersion = TlsProtocolVersion(0x0304);
    const X25519_MLKEM_768: TlsNamedGroup = TlsNamedGroup(0x11ec);

    #[test]
    fn required_key_exchange_rejects_missing_evidence() {
        let options = PgConnectOptions::new_without_pgpass()
            .ssl_mode(PgSslMode::VerifyFull)
            .require_tls_key_exchange(TLS_1_3, X25519_MLKEM_768);
        let missing_group = TlsNegotiation {
            protocol_version: TLS_1_3,
            named_group: None,
        };
        for actual in [None, Some(missing_group)] {
            assert!(matches!(
                options.check_tls_negotiation(actual),
                Err(Error::Tls(_))
            ));
        }
    }

    #[test]
    fn required_key_exchange_rejects_weaker_ssl_modes_before_connecting() {
        for mode in [
            PgSslMode::Disable,
            PgSslMode::Allow,
            PgSslMode::Prefer,
            PgSslMode::Require,
            PgSslMode::VerifyCa,
        ] {
            let options = PgConnectOptions::new_without_pgpass()
                .require_tls_key_exchange(TLS_1_3, X25519_MLKEM_768)
                .ssl_mode(mode);
            let result = PgConnection::establish(&options).now_or_never();
            assert!(matches!(result, Some(Err(Error::Configuration(_)))));
        }
    }
}
