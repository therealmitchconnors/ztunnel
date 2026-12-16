// Copyright Istio Authors
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

use crate::identity::Identity;
use std::error::Error;
use std::fmt::{Debug, Display};

use crate::tls::policy::WorkloadTlsPolicy;
use crate::tls::{ServerCertProvider, TlsError};
use futures_util::TryFutureExt;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};

use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::server::danger::{ClientCertVerified, ClientCertVerifier};
use rustls::{
    CertRevocationListError, ClientConfig, DigitallySignedStruct, DistinguishedName, OtherError,
    RootCertStore, SignatureScheme,
};
use std::future::Future;
use std::io;
use std::pin::Pin;
use std::sync::Arc;
use tokio::io::{AsyncRead, AsyncWrite};
use webpki::{CertRevocationList, KeyUsage};

use crate::strng::Strng;
use crate::tls;
use tokio::net::TcpStream;
use tokio_rustls::client;
use tracing::{debug, trace};

#[derive(Clone, Debug)]
pub struct InboundAcceptor<F: ServerCertProvider> {
    provider: F,
}

impl<F: ServerCertProvider> InboundAcceptor<F> {
    pub fn new(provider: F) -> Self {
        Self { provider }
    }
}

#[derive(Debug)]
pub(super) struct TrustDomainVerifier {
    base: Arc<dyn ClientCertVerifier>,
    trust_domain: Option<Strng>,
    policy: Arc<WorkloadTlsPolicy>,
}

impl TrustDomainVerifier {
    pub fn new(
        base: Arc<dyn ClientCertVerifier>,
        trust_domain: Option<Strng>,
        policy: Arc<WorkloadTlsPolicy>,
    ) -> Arc<Self> {
        Arc::new(Self {
            base,
            trust_domain,
            policy,
        })
    }

    fn verify_trust_domain(&self, client_cert: &CertificateDer<'_>) -> Result<(), rustls::Error> {
        use x509_parser::prelude::*;
        let Some(want_trust_domain) = &self.trust_domain else {
            // No need to verify
            return Ok(());
        };
        let (_, c) = X509Certificate::from_der(client_cert).map_err(|_e| {
            rustls::Error::InvalidCertificate(rustls::CertificateError::BadEncoding)
        })?;
        let ids = tls::certificate::identities(&c).map_err(|_e| {
            rustls::Error::InvalidCertificate(
                rustls::CertificateError::ApplicationVerificationFailure,
            )
        })?;
        trace!(
            "verifying client identities {ids:?} against trust domain {:?}",
            want_trust_domain
        );
        ids.iter()
            .find(|id| match id {
                Identity::Spiffe { trust_domain, .. } => trust_domain == want_trust_domain,
            })
            .ok_or_else(|| {
                rustls::Error::InvalidCertificate(rustls::CertificateError::Other(
                    rustls::OtherError(Arc::new(TlsError::SanTrustDomainError(
                        want_trust_domain.to_string(),
                        ids.clone(),
                    ))),
                ))
            })
            .map(|_| ())
    }
}

fn check_signature_scheme(
    policy: &WorkloadTlsPolicy,
    scheme: SignatureScheme,
) -> Result<(), rustls::Error> {
    if !policy.schemes.contains(&scheme) {
        return Err(rustls::PeerMisbehaved::SignedHandshakeWithUnadvertisedSigScheme.into());
    }
    Ok(())
}

impl ClientCertVerifier for TrustDomainVerifier {
    fn root_hint_subjects(&self) -> &[DistinguishedName] {
        self.base.root_hint_subjects()
    }

    fn verify_client_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        now: UnixTime,
    ) -> Result<ClientCertVerified, rustls::Error> {
        let res = self
            .base
            .verify_client_cert(end_entity, intermediates, now)?;
        self.verify_trust_domain(end_entity)?;
        Ok(res)
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        check_signature_scheme(&self.policy, dss.scheme)?;
        self.base.verify_tls12_signature(message, cert, dss)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        check_signature_scheme(&self.policy, dss.scheme)?;
        self.base.verify_tls13_signature(message, cert, dss)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.policy.schemes.clone()
    }
}

impl<F> tls_listener::AsyncTls<TcpStream> for InboundAcceptor<F>
where
    F: ServerCertProvider + 'static,
{
    type Stream = tokio_rustls::server::TlsStream<TcpStream>;
    type Error = TlsError;
    type AcceptFuture = Pin<Box<dyn Future<Output = Result<Self::Stream, Self::Error>> + Send>>;

    fn accept(&self, conn: TcpStream) -> Self::AcceptFuture {
        let mut acceptor = self.provider.clone();
        Box::pin(async move {
            let tls = acceptor.fetch_cert().await?;
            tokio_rustls::TlsAcceptor::from(tls)
                .accept(conn)
                .map_err(TlsError::Handshake)
                .await
        })
    }
}

#[derive(Clone, Debug)]
pub struct OutboundConnector {
    pub(super) client_config: Arc<ClientConfig>,
}

impl OutboundConnector {
    pub async fn connect<IO>(self, stream: IO) -> Result<client::TlsStream<IO>, io::Error>
    where
        IO: AsyncRead + AsyncWrite + Unpin,
    {
        let c = tokio_rustls::TlsConnector::from(self.client_config);
        // Use dummy value for domain because it doesn't matter.
        c.connect(
            ServerName::IpAddress(std::net::Ipv4Addr::new(0, 0, 0, 0).into()),
            stream,
        )
        .await
    }
}

/// Which server certificates `client_config` accepts.
#[derive(Debug)]
pub enum ServerIdentityMatch {
    /// Any one of these Istio identities.
    OneOf(Vec<Identity>),
    /// A SPIFFE ID of any format, or any ID under its path: `spiffe://td/a` matches
    /// `spiffe://td/a/b`, but not `spiffe://td/ab`. A SPIFFE ID with no path, such as
    /// `spiffe://td`, matches no ID.
    SpiffeIdPrefix(spiffe::SpiffeId),
}

#[derive(Debug)]
pub struct IdentityVerifier {
    pub(super) roots: Arc<RootCertStore>,
    pub(super) identity: ServerIdentityMatch,
    pub(super) crl_manager: Option<Arc<crate::tls::crl::CrlManager>>,
    pub(super) policy: Arc<WorkloadTlsPolicy>,
}

/// Maps `rustls-webpki` errors to `rustls::Error`.
///
/// We map the variants that carry structured `CertificateError` / CRL types used by rustls for
/// handshake reporting; everything else (signature-algorithm context, uncommon path failures, and
/// future `#[non_exhaustive]` variants) is wrapped in [`CertificateError::Other`] while preserving
/// the original `webpki::Error` for logs.
fn webpki_error_to_rustls(error: webpki::Error) -> rustls::Error {
    use rustls::CertificateError;
    use webpki::Error;

    match error {
        Error::BadDer | Error::BadDerTime | Error::TrailingData(_) => {
            CertificateError::BadEncoding.into()
        }
        Error::CertNotValidYet { time, not_before } => {
            CertificateError::NotValidYetContext { time, not_before }.into()
        }
        Error::CertExpired { time, not_after } => {
            CertificateError::ExpiredContext { time, not_after }.into()
        }
        Error::UnknownIssuer => CertificateError::UnknownIssuer.into(),
        Error::CertNotValidForName(ctx) => CertificateError::NotValidForNameContext {
            expected: ctx.expected,
            presented: ctx.presented,
        }
        .into(),
        Error::CertRevoked => CertificateError::Revoked.into(),
        Error::UnknownRevocationStatus => CertificateError::UnknownRevocationStatus.into(),
        Error::CrlExpired { time, next_update } => {
            CertificateError::ExpiredRevocationListContext { time, next_update }.into()
        }
        Error::IssuerNotCrlSigner => CertRevocationListError::IssuerInvalidForCrl.into(),
        Error::InvalidSignatureForPublicKey => CertificateError::BadSignature.into(),
        #[allow(deprecated)]
        Error::RequiredEkuNotFound | Error::RequiredEkuNotFoundContext(_) => {
            CertificateError::InvalidPurpose.into()
        }
        e => CertificateError::Other(OtherError(std::sync::Arc::new(e))).into(),
    }
}

impl IdentityVerifier {
    fn verify_full_san(&self, server_cert: &CertificateDer<'_>) -> Result<(), rustls::Error> {
        use x509_parser::prelude::*;
        let (_, c) = X509Certificate::from_der(server_cert).map_err(|_e| {
            rustls::Error::InvalidCertificate(rustls::CertificateError::BadEncoding)
        })?;
        let want = match &self.identity {
            ServerIdentityMatch::OneOf(want) => want,
            ServerIdentityMatch::SpiffeIdPrefix(want) => return verify_spiffe_id(&c, want),
        };
        let id = tls::certificate::identities(&c).map_err(|_e| {
            rustls::Error::InvalidCertificate(
                rustls::CertificateError::ApplicationVerificationFailure,
            )
        })?;
        trace!("verifying server identities {id:?} against {want:?}");
        for ident in id.iter() {
            if let Some(_i) = want.iter().find(|id| id == &ident) {
                return Ok(());
            }
        }
        debug!("identity mismatch {id:?} != {want:?}");
        Err(rustls::Error::InvalidCertificate(
            rustls::CertificateError::Other(rustls::OtherError(Arc::new(DebugAsDisplay(
                TlsError::SanError(want.clone(), id),
            )))),
        ))
    }
}

fn verify_spiffe_id(
    cert: &x509_parser::certificate::X509Certificate<'_>,
    prefix: &spiffe::SpiffeId,
) -> Result<(), rustls::Error> {
    let uri = tls::certificate::uri_san(cert).map_err(|e| {
        rustls::Error::InvalidCertificate(rustls::CertificateError::Other(rustls::OtherError(
            Arc::new(DebugAsDisplay(e)),
        )))
    })?;
    let under_prefix = |id: spiffe::SpiffeId| {
        !prefix.path().is_empty()
            && id.trust_domain() == prefix.trust_domain()
            && id
                .path()
                .strip_prefix(prefix.path())
                .is_some_and(|rest| rest.is_empty() || rest.starts_with('/'))
    };
    // `uri_san` returns the one URI SAN of an X.509 SVID (X509-SVID, section 2). It must also be a
    // valid SPIFFE ID. An invalid ID, such as `spiffe://td/a/../b`, must not match `spiffe://td/a`.
    if uri.is_some_and(|uri| spiffe::SpiffeId::new(uri).is_ok_and(under_prefix)) {
        return Ok(());
    }
    let got: Vec<String> = uri.into_iter().map(String::from).collect();
    let expected = format!("{prefix} or an ID under it");
    debug!("SPIFFE ID mismatch {got:?} != {expected}");
    Err(rustls::Error::InvalidCertificate(
        rustls::CertificateError::Other(rustls::OtherError(Arc::new(DebugAsDisplay(
            TlsError::SpiffeIdError(expected, got),
        )))),
    ))
}

/// DebugAsDisplay is a shim to make an object implement Debug with its Display format
/// This is to workaround rustls only using Debug which makes our errors worse.
struct DebugAsDisplay<T>(T);

impl<T: Display> Debug for DebugAsDisplay<T> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        Display::fmt(&self.0, f)
    }
}
impl<T: Display> Display for DebugAsDisplay<T> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        Display::fmt(&self.0, f)
    }
}

impl<T: Error + Display> Error for DebugAsDisplay<T> {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        self.0.source()
    }
}

// Rustls doesn't natively validate URI SAN.
// Build our own verifier, inspired by https://github.com/rustls/rustls/blob/ccb79947a4811412ee7dcddcd0f51ea56bccf101/rustls/src/webpki/server_verifier.rs#L239.
impl ServerCertVerifier for IdentityVerifier {
    /// Will verify the certificate is valid in the following ways:
    /// - Signed by a trusted `RootCertStore` CA
    /// - Not expired
    /// - Optional CRL checking (same webpki policy as inbound `WebPkiClientVerifier` when enabled)
    /// - SPIFFE URI SAN matches expected identities (not DNS `ServerName`)
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        _sn: &ServerName,
        ocsp_response: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        let crls: Arc<Vec<CertRevocationList<'static>>> = self
            .crl_manager
            .as_deref()
            .map(|mgr| mgr.get_crls())
            .unwrap_or_default();

        // Shared cert chain + CRL-revocation verification
        crate::tls::revocation::verify_cert_chain(
            end_entity,
            intermediates,
            &self.roots,
            now,
            KeyUsage::server_auth(),
            &crls,
        )
        .map_err(webpki_error_to_rustls)?;

        if !ocsp_response.is_empty() {
            trace!("Unvalidated OCSP response: {ocsp_response:?}");
        }

        self.verify_full_san(end_entity)?;

        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        check_signature_scheme(&self.policy, dss.scheme)?;
        rustls::crypto::verify_tls12_signature(
            message,
            cert,
            dss,
            &self.policy.provider.signature_verification_algorithms,
        )
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        check_signature_scheme(&self.policy, dss.scheme)?;
        rustls::crypto::verify_tls13_signature(
            message,
            cert,
            dss,
            &self.policy.provider.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.policy.schemes.clone()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_helpers::helpers;
    use crate::tls::WorkloadCertificate;
    use crate::tls::mock::{TEST_ROOT, TEST_ROOT_KEY, TestIdentity, generate_test_certs_with_root};
    use std::str::FromStr;
    use std::time::{Duration, SystemTime};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;
    use tokio_rustls::TlsAcceptor;

    fn verifier(trust_domain: Option<&str>) -> TrustDomainVerifier {
        TrustDomainVerifier {
            base: rustls::server::WebPkiClientVerifier::no_client_auth(),
            trust_domain: trust_domain.map(Into::into),
            policy: WorkloadTlsPolicy::baseline(),
        }
    }

    fn cert_with_sans(sans: &[&str]) -> CertificateDer<'static> {
        use rcgen::{CertificateParams, KeyPair, SanType, string::Ia5String};
        let mut p = CertificateParams::default();
        // A "dns:" prefix makes a DNS SAN; bare values are URI SANs.
        p.subject_alt_names = sans
            .iter()
            .map(|s| match s.strip_prefix("dns:") {
                Some(d) => SanType::DnsName(Ia5String::try_from(d.to_string()).unwrap()),
                None => SanType::URI(Ia5String::try_from(s.to_string()).unwrap()),
            })
            .collect();
        let kp = KeyPair::generate().unwrap();
        p.self_signed(&kp).unwrap().der().clone()
    }

    /// An X509-SVID carries exactly one URI SAN, and the one the verifier checks has to be the
    /// one `tls::identity` later hands to authorization. Anything else and the trust domain gate
    /// could pass on one SAN while the connection is authorized as another.
    #[test]
    fn trust_domain_requires_exactly_one_uri_san() {
        let v = verifier(Some("cluster.local"));

        let ok = cert_with_sans(&["spiffe://cluster.local/ns/a/sa/b"]);
        assert!(v.verify_trust_domain(&ok).is_ok());

        // Other SAN types are permitted alongside the single URI SAN.
        let with_dns = cert_with_sans(&["spiffe://cluster.local/ns/a/sa/b", "dns:a.example.com"]);
        assert!(v.verify_trust_domain(&with_dns).is_ok());

        // No URI SAN at all leaves no identity for authorization to match on.
        assert!(v.verify_trust_domain(&cert_with_sans(&[])).is_err());
        assert!(
            v.verify_trust_domain(&cert_with_sans(&["dns:a.example.com"]))
                .is_err()
        );

        // A single identity from another trust domain is rejected, as before.
        let foreign = cert_with_sans(&["spiffe://other.local/ns/a/sa/b"]);
        assert!(v.verify_trust_domain(&foreign).is_err());

        // A second URI SAN is rejected even when it is not a SPIFFE ID, and two SPIFFE IDs are
        // rejected in either order and when both are local.
        for sans in [
            ["spiffe://cluster.local/ns/a/sa/b", "https://a.example.com"],
            [
                "spiffe://other.local/ns/prod/sa/admin",
                "spiffe://cluster.local/ns/a/sa/b",
            ],
            [
                "spiffe://cluster.local/ns/a/sa/b",
                "spiffe://other.local/ns/prod/sa/admin",
            ],
            [
                "spiffe://cluster.local/ns/a/sa/b",
                "spiffe://cluster.local/ns/c/sa/d",
            ],
        ] {
            assert!(
                v.verify_trust_domain(&cert_with_sans(&sans)).is_err(),
                "{sans:?} was accepted"
            );
        }
    }

    fn workload_cert(id: &TestIdentity) -> WorkloadCertificate {
        let (key, cert) = generate_test_certs_with_root(
            id,
            SystemTime::now(),
            SystemTime::now() + Duration::from_secs(3600),
            None,
            TEST_ROOT_KEY,
        );
        WorkloadCertificate::new(key.as_bytes(), cert.as_bytes(), vec![TEST_ROOT]).unwrap()
    }

    /// Runs a real handshake against `server_config` and returns the identity the server would
    /// authorize the connection as, or the error that stopped the handshake.
    async fn handshake_identity(
        server: &WorkloadCertificate,
        client: &WorkloadCertificate,
        server_id: Identity,
    ) -> Result<Option<Identity>, io::Error> {
        let acceptor = TlsAcceptor::from(Arc::new(server.server_config(None).unwrap()));
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let accepted = tokio::task::spawn(async move {
            let (stream, _) = listener.accept().await?;
            let mut tls = acceptor.accept(stream).await?;
            let id = {
                let (_, ssl) = tls.get_ref();
                tls::identity(&tls::certificate_from_connection(ssl))
            };
            // Write once so the test only reports success for a handshake that really completed.
            tls.write_all(b"serv").await?;
            Ok::<_, io::Error>(id)
        });

        let connector = client.outbound_connector(vec![server_id], None).unwrap();
        let stream = TcpStream::connect(addr).await.unwrap();
        if let Ok(mut tls) = connector.connect(stream).await {
            let mut buf = [0u8; 4];
            let _ = tls.read_exact(&mut buf).await;
        }
        accepted.await.unwrap()
    }

    /// The identity the server authorizes an inbound connection as is the one the client cert
    /// verifier checked the trust domain of.
    #[tokio::test]
    async fn inbound_authorizes_the_verified_identity() {
        helpers::initialize_telemetry();
        let server_id = Identity::from_str("spiffe://cluster.local/ns/srv/sa/srv").unwrap();
        let server = workload_cert(&TestIdentity::Identity(server_id.clone()));

        let client = workload_cert(&TestIdentity::Identity(
            Identity::from_str("spiffe://cluster.local/ns/a/sa/b").unwrap(),
        ));
        let id = handshake_identity(&server, &client, server_id.clone())
            .await
            .unwrap();
        assert_eq!(
            id.map(|i| i.to_string()).as_deref(),
            Some("spiffe://cluster.local/ns/a/sa/b")
        );

        // Same root, a foreign identity first and a local one second. The handshake used to
        // succeed on the local SAN and the connection was then authorized as
        // other.local/ns/prod/sa/admin, which namespace and serviceAccount rules match on.
        let two_ids = workload_cert(&TestIdentity::Uris(vec![
            "spiffe://other.local/ns/prod/sa/admin".to_string(),
            "spiffe://cluster.local/ns/a/sa/b".to_string(),
        ]));
        handshake_identity(&server, &two_ids, server_id.clone())
            .await
            .unwrap_err();

        // A cert with no URI SAN does not get a connection either; there would be no identity
        // to authorize it as.
        let no_uri = workload_cert(&TestIdentity::Ip("10.0.0.1".parse().unwrap()));
        handshake_identity(&server, &no_uri, server_id)
            .await
            .unwrap_err();
    }
}

#[cfg(all(test, any(feature = "tls-ring", feature = "tls-aws-lc")))]
mod policy_tests {
    use super::*;
    use crate::tls::WorkloadCertificate;
    use crate::xds::istio::workload::MeshTlsConfig;
    use rcgen::{
        CertificateParams, Issuer, KeyPair, PKCS_ECDSA_P256_SHA256, PKCS_ECDSA_P384_SHA384,
    };
    use rustls::{CipherSuite, NamedGroup, ProtocolVersion};
    use tokio_rustls::TlsAcceptor;

    fn certificates() -> (WorkloadCertificate, WorkloadCertificate) {
        let [p256, p384] = issue([&PKCS_ECDSA_P256_SHA256, &PKCS_ECDSA_P384_SHA384]);
        (p256, p384)
    }

    fn issue<const N: usize>(
        algorithms: [&'static rcgen::SignatureAlgorithm; N],
    ) -> [WorkloadCertificate; N] {
        // Sign both leaves with P-384. A P-256-only handshake policy must still trust the chain.
        let ca_key = KeyPair::generate_for(&PKCS_ECDSA_P384_SHA384).unwrap();
        let mut ca = CertificateParams::default();
        ca.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        let root = ca.self_signed(&ca_key).unwrap();
        let issuer = Issuer::from_params(&ca, &ca_key);
        algorithms.map(|alg| {
            let key = KeyPair::generate_for(alg).unwrap();
            let mut params = CertificateParams::default();
            params.subject_alt_names = vec![rcgen::SanType::URI(
                "spiffe://cluster.local/ns/app/sa/test".try_into().unwrap(),
            )];
            let cert = params.signed_by(&key, &issuer).unwrap();
            WorkloadCertificate::from_der(key.serialized_der(), cert.der(), root.der()).unwrap()
        })
    }

    async fn negotiate(
        server: &WorkloadCertificate,
        server_policy: Arc<WorkloadTlsPolicy>,
        client: &WorkloadCertificate,
        client_policy: Arc<WorkloadTlsPolicy>,
    ) -> io::Result<(ProtocolVersion, NamedGroup, CipherSuite)> {
        let acceptor = TlsAcceptor::from(Arc::new(
            server
                .server_config_with_policy(None, server_policy)
                .unwrap(),
        ));
        let connector = client
            .outbound_connector_with_policy(vec![server.identity().unwrap()], None, client_policy)
            .unwrap();
        let (a, b) = tokio::io::duplex(65536);
        let (accepted, _) = tokio::try_join!(acceptor.accept(a), connector.connect(b))?;
        let (_, conn) = accepted.get_ref();
        assert_eq!(conn.alpn_protocol(), Some(b"h2".as_slice()));
        Ok((
            conn.protocol_version().unwrap(),
            conn.negotiated_key_exchange_group().unwrap().name(),
            conn.negotiated_cipher_suite().unwrap().suite(),
        ))
    }

    #[tokio::test]
    async fn handshake_signature_policy_applies_to_both_keys_and_both_peers() {
        let (p256, p384) = certificates();
        let strict = Arc::new(
            WorkloadTlsPolicy::compile(MeshTlsConfig {
                signature_algorithms: vec!["ecdsa_secp256r1_sha256".into()],
                ..Default::default()
            })
            .unwrap(),
        );
        let default = WorkloadTlsPolicy::baseline();
        negotiate(&p256, strict.clone(), &p256, strict.clone())
            .await
            .unwrap();
        negotiate(&p384, default.clone(), &p384, default.clone())
            .await
            .unwrap();
        for (server, client) in [(&p256, &p384), (&p384, &p256)] {
            negotiate(server, strict.clone(), client, default.clone())
                .await
                .unwrap_err();
            negotiate(server, default.clone(), client, strict.clone())
                .await
                .unwrap_err();
        }
    }

    #[cfg(feature = "tls-aws-lc")]
    #[tokio::test]
    async fn p521_handshake_and_key_rotation() {
        let [p521, rsa, replacement] = issue([
            &rcgen::PKCS_ECDSA_P521_SHA512,
            &rcgen::PKCS_RSA_SHA256,
            &rcgen::PKCS_ECDSA_P521_SHA512,
        ]);
        let policy = Arc::new(
            WorkloadTlsPolicy::compile(MeshTlsConfig {
                min_protocol_version: 2,
                signature_algorithms: vec!["ecdsa_secp521r1_sha512".into()],
                ..Default::default()
            })
            .unwrap(),
        );
        for leaf in [&p521, &replacement] {
            let (version, group, _) = negotiate(leaf, policy.clone(), &p521, policy.clone())
                .await
                .unwrap();
            assert_eq!(version, ProtocolVersion::TLSv1_3);
            assert_ne!(group, NamedGroup::secp521r1);
            negotiate(&rsa, policy.clone(), leaf, policy.clone())
                .await
                .unwrap_err();
        }
        // TLS 1.3 must skip PKCS1 even when configured ahead of PSS.
        let rsa_policy = Arc::new(
            WorkloadTlsPolicy::compile(MeshTlsConfig {
                min_protocol_version: 2,
                signature_algorithms: vec!["rsa_pkcs1_sha256".into(), "rsa_pss_rsae_sha256".into()],
                ..Default::default()
            })
            .unwrap(),
        );
        negotiate(&rsa, rsa_policy.clone(), &rsa, rsa_policy)
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn negotiated_group_is_constrained_on_both_sides() {
        if *crate::PQC_ENABLED {
            return;
        }
        let (cert, _) = certificates();
        let policy = |group: &str| {
            Arc::new(
                WorkloadTlsPolicy::compile(MeshTlsConfig {
                    min_protocol_version: 2,
                    ecdh_curves: vec![group.into()],
                    ..Default::default()
                })
                .unwrap(),
            )
        };
        let (version, group, _) = negotiate(&cert, policy("P-384"), &cert, policy("P-384"))
            .await
            .unwrap();
        assert_eq!(version, ProtocolVersion::TLSv1_3);
        assert_eq!(group, NamedGroup::secp384r1);
        negotiate(&cert, policy("P-384"), &cert, policy("P-256"))
            .await
            .unwrap_err();
    }

    #[tokio::test]
    async fn tls12_peer_observes_mesh_cipher_list_and_protocol_floor() {
        if !*crate::TLS12_ENABLED || *crate::PQC_ENABLED {
            return;
        }
        let (cert, _) = certificates();
        let tls12 = |suite: &str| {
            let mut policy = WorkloadTlsPolicy::compile(MeshTlsConfig {
                cipher_suites: vec![suite.into()],
                ..Default::default()
            })
            .unwrap();
            // Simulate a TLS 1.2-only peer without mutating process-wide settings.
            policy.versions = vec![&rustls::version::TLS12];
            Arc::new(policy)
        };
        let aes128 = tls12("ECDHE-ECDSA-AES128-GCM-SHA256");
        let aes256 = tls12("ECDHE-ECDSA-AES256-GCM-SHA384");
        let tls13 = Arc::new(
            WorkloadTlsPolicy::compile(MeshTlsConfig {
                min_protocol_version: 2,
                ..Default::default()
            })
            .unwrap(),
        );
        let (version, _, suite) = negotiate(&cert, aes128.clone(), &cert, aes128.clone())
            .await
            .unwrap();
        assert_eq!(version, ProtocolVersion::TLSv1_2);
        assert_eq!(suite, CipherSuite::TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256);
        for incompatible in [aes256, tls13] {
            negotiate(&cert, incompatible.clone(), &cert, aes128.clone())
                .await
                .unwrap_err();
            negotiate(&cert, aes128.clone(), &cert, incompatible)
                .await
                .unwrap_err();
        }
    }
}
