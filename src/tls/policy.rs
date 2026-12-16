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

use std::collections::HashSet;
use std::sync::{Arc, RwLock};

use anyhow::{Result, anyhow, ensure};
use rustls::crypto::CryptoProvider;
use rustls::{NamedGroup, SignatureScheme, SupportedCipherSuite, SupportedProtocolVersion};
use serde::{Serialize, Serializer};
use tokio::sync::watch;

use super::lib::{CRYPTO_PROVIDER, provider, tls_versions};
use crate::xds::istio::workload::MeshTlsConfig;

#[derive(Debug)]
pub struct WorkloadTlsPolicy {
    pub(crate) provider: Arc<CryptoProvider>,
    pub(crate) versions: Vec<&'static SupportedProtocolVersion>,
    pub(crate) schemes: Vec<SignatureScheme>,
    pub(crate) explicit_signatures: bool,
    pub(crate) generation: u64,
    config: MeshTlsConfig,
}

fn resolve<T>(field: &str, names: &[String], lookup: impl Fn(&str) -> Option<T>) -> Result<Vec<T>> {
    let mut seen = HashSet::new();
    names
        .iter()
        .map(|name| {
            ensure!(seen.insert(name), "duplicate {field} value {name:?}");
            ensure!(
                cfg!(any(feature = "tls-aws-lc", feature = "tls-ring")),
                "{field} value {name:?}: explicit lists not qualified for {CRYPTO_PROVIDER}"
            );
            lookup(name).ok_or_else(|| {
                anyhow!(
                    "{field} value {name:?} unsupported or disallowed by {CRYPTO_PROVIDER} (pqc={})",
                    *crate::PQC_ENABLED
                )
            })
        })
        .collect()
}

// The runtime provider omits TLS 1.2 suites when TLS12_ENABLED is false.
// Still validate inactive entries against the backend's allowed catalog.
#[cfg(any(feature = "tls-aws-lc", feature = "tls-ring"))]
fn cipher(name: &str) -> Option<SupportedCipherSuite> {
    #[cfg(feature = "tls-aws-lc")]
    use rustls::crypto::aws_lc_rs::cipher_suite::*;
    #[cfg(feature = "tls-ring")]
    use rustls::crypto::ring::cipher_suite::*;
    Some(match name {
        "ECDHE-ECDSA-AES128-GCM-SHA256" => TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
        "ECDHE-ECDSA-AES256-GCM-SHA384" => TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
        "ECDHE-RSA-AES128-GCM-SHA256" => TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
        "ECDHE-RSA-AES256-GCM-SHA384" => TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
        _ => return None,
    })
}

#[cfg(any(feature = "tls-boring", feature = "tls-openssl"))]
fn cipher(_: &str) -> Option<SupportedCipherSuite> {
    None
}

fn signature(name: &str) -> Option<SignatureScheme> {
    use SignatureScheme::*;
    Some(match name {
        "ecdsa_secp256r1_sha256" => ECDSA_NISTP256_SHA256,
        "ecdsa_secp384r1_sha384" => ECDSA_NISTP384_SHA384,
        "ecdsa_secp521r1_sha512" => ECDSA_NISTP521_SHA512,
        "rsa_pss_rsae_sha256" => RSA_PSS_SHA256,
        "rsa_pss_rsae_sha384" => RSA_PSS_SHA384,
        "rsa_pss_rsae_sha512" => RSA_PSS_SHA512,
        "rsa_pkcs1_sha256" => RSA_PKCS1_SHA256,
        "rsa_pkcs1_sha384" => RSA_PKCS1_SHA384,
        "rsa_pkcs1_sha512" => RSA_PKCS1_SHA512,
        "ed25519" => ED25519,
        _ => return None,
    })
}

impl WorkloadTlsPolicy {
    pub fn baseline() -> Arc<Self> {
        Arc::new(Self::compile(MeshTlsConfig::default()).expect("valid local TLS defaults"))
    }

    pub(crate) fn compile(config: MeshTlsConfig) -> Result<Self> {
        Self::compile_with(config, provider(), tls_versions())
    }

    fn compile_with(
        config: MeshTlsConfig,
        mut base: Arc<CryptoProvider>,
        local_versions: &[&'static SupportedProtocolVersion],
    ) -> Result<Self> {
        let versions = match config.min_protocol_version {
            0 | 1 => local_versions.to_vec(),
            2 => vec![&rustls::version::TLS13],
            n => anyhow::bail!("unknown minProtocolVersion {n} for {CRYPTO_PROVIDER}"),
        };
        if !config.ecdh_curves.is_empty() {
            let groups = resolve("ecdhCurves", &config.ecdh_curves, |name| {
                let id = match name {
                    "P-256" => NamedGroup::secp256r1,
                    "P-384" => NamedGroup::secp384r1,
                    "X25519" => NamedGroup::X25519,
                    "X25519MLKEM768" => NamedGroup::X25519MLKEM768,
                    _ => return None,
                };
                if *crate::PQC_ENABLED && id != NamedGroup::X25519MLKEM768 {
                    return None;
                }
                base.kx_groups.iter().copied().find(|g| g.name() == id)
            })?;
            Arc::make_mut(&mut base).kx_groups = groups;
        }
        if !config.cipher_suites.is_empty() {
            let suites = resolve("cipherSuites", &config.cipher_suites, cipher)?;
            let provider = Arc::make_mut(&mut base);
            provider.cipher_suites.retain(|s| s.tls13().is_some());
            if versions.contains(&&rustls::version::TLS12) {
                provider.cipher_suites.extend(suites);
            }
        }
        let supported = base.signature_verification_algorithms.supported_schemes();
        let explicit_signatures = !config.signature_algorithms.is_empty();
        let schemes = if explicit_signatures {
            let selected = resolve(
                "signatureAlgorithms",
                &config.signature_algorithms,
                |name| signature(name).filter(|s| supported.contains(s)),
            )?;
            ensure!(
                selected.iter().any(|s| !matches!(
                    s,
                    SignatureScheme::RSA_PKCS1_SHA256
                        | SignatureScheme::RSA_PKCS1_SHA384
                        | SignatureScheme::RSA_PKCS1_SHA512
                )),
                "signatureAlgorithms {:?} have no TLS 1.3 handshake scheme for {CRYPTO_PROVIDER}",
                config.signature_algorithms
            );
            selected
        } else {
            supported
        };
        Ok(Self {
            provider: base,
            versions,
            schemes,
            explicit_signatures,
            generation: 0,
            config,
        })
    }
}

#[derive(Debug)]
struct State {
    applied: Option<Arc<WorkloadTlsPolicy>>,
    version: Option<String>,
    delivery: &'static str,
    rejection: Option<String>,
}

#[derive(Clone, Debug)]
pub struct WorkloadTlsPolicyStore {
    state: Arc<RwLock<State>>,
    generation: watch::Sender<u64>,
}

impl Default for WorkloadTlsPolicyStore {
    fn default() -> Self {
        Self::new(false)
    }
}

impl WorkloadTlsPolicyStore {
    pub(crate) fn new(required: bool) -> Self {
        Self {
            state: Arc::new(RwLock::new(State {
                applied: (!required).then(WorkloadTlsPolicy::baseline),
                version: None,
                delivery: if required { "waiting" } else { "inactive" },
                rejection: None,
            })),
            generation: watch::channel(0).0,
        }
    }

    // Don't wait for certificate issuance while initial discovery is blocked.
    // Take the actual handshake snapshot only after the certificate arrives.
    pub(crate) fn ensure_ready(&self) -> Result<(), super::Error> {
        if self.state.read().unwrap().applied.is_none() {
            return Err(super::Error::PolicyNotReady);
        }
        Ok(())
    }

    pub(crate) fn snapshot(&self) -> Result<Arc<WorkloadTlsPolicy>, super::Error> {
        self.state
            .read()
            .unwrap()
            .applied
            .clone()
            .ok_or(super::Error::PolicyNotReady)
    }

    pub(crate) fn generation(&self) -> u64 {
        *self.generation.borrow()
    }

    pub(crate) fn subscribe(&self) -> watch::Receiver<u64> {
        self.generation.subscribe()
    }

    pub(crate) fn install(&self, config: MeshTlsConfig, version: String) -> Result<()> {
        let mut candidate = WorkloadTlsPolicy::compile(config)?;
        let mut state = self.state.write().unwrap();
        if state
            .applied
            .as_ref()
            .is_none_or(|p| p.config != candidate.config)
        {
            candidate.generation = self.generation() + 1;
            let generation = candidate.generation;
            state.applied = Some(Arc::new(candidate));
            self.generation.send_replace(generation);
            tracing::info!(%version, generation, "installed workload TLS policy");
        }
        state.version = Some(version);
        state.delivery = "accepted";
        state.rejection = None;
        Ok(())
    }

    pub(crate) fn reject(&self, version: String, reason: String) {
        let mut state = self.state.write().unwrap();
        tracing::warn!(%version, applied = ?state.version, %reason, "rejected workload TLS policy");
        state.delivery = "rejected";
        state.rejection = Some(format!("{version}: {reason}"));
    }

    pub(crate) fn disconnected(&self) {
        self.state.write().unwrap().delivery = "disconnected";
    }

    pub(crate) fn connected(&self) {
        self.state.write().unwrap().delivery = "waiting";
    }
}

impl Serialize for WorkloadTlsPolicyStore {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let state = self.state.read().unwrap();
        let effective = state.applied.as_ref().map(|p| {
            serde_json::json!({
                "generation": p.generation,
                "versions": p.versions.iter().map(|v| format!("{:?}", v.version)).collect::<Vec<_>>(),
                "ecdhCurves": p.provider.kx_groups.iter().map(|g| format!("{:?}", g.name())).collect::<Vec<_>>(),
                "cipherSuites": p.provider.cipher_suites.iter()
                    .filter(|s| p.versions.contains(&s.version()))
                    .map(|s| format!("{:?}", s.suite())).collect::<Vec<_>>(),
                "signatureAlgorithms": p.schemes.iter().map(|s| format!("{s:?}")).collect::<Vec<_>>(),
            })
        });
        serde_json::json!({
            "source": if state.delivery == "inactive" { "local" } else { "ADS/mesh" },
            "delivery": state.delivery,
            "provider": CRYPTO_PROVIDER,
            "appliedVersion": state.version,
            "effective": effective,
            "lastRejection": state.rejection,
        })
        .serialize(serializer)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rustls::version::{TLS12, TLS13};

    #[test]
    fn reset_restores_defaults_and_does_not_change_pinned_handshakes() {
        let store = WorkloadTlsPolicyStore::new(true);
        assert!(matches!(
            store.snapshot(),
            Err(crate::tls::Error::PolicyNotReady)
        ));
        let mut changes = store.subscribe();
        let config = MeshTlsConfig {
            min_protocol_version: 2,
            ..Default::default()
        };
        store.install(config.clone(), "one".into()).unwrap();
        let pinned = store.snapshot().unwrap();
        assert_eq!(pinned.versions, [&TLS13]);
        assert_eq!(*changes.borrow_and_update(), pinned.generation);
        store.install(config, "replay".into()).unwrap();
        assert!(!changes.has_changed().unwrap());

        let invalid = MeshTlsConfig {
            ecdh_curves: vec!["P-256".into(), "P-521".into()],
            ..Default::default()
        };
        let err = store.install(invalid, "bad".into()).unwrap_err();
        store.reject("bad".into(), err.to_string());
        assert!(Arc::ptr_eq(&pinned, &store.snapshot().unwrap()));
        assert!(!changes.has_changed().unwrap());
        let dump = serde_json::to_value(&store).unwrap();
        assert_eq!(dump["appliedVersion"], "replay");
        assert_eq!(dump["delivery"], "rejected");
        store.install(Default::default(), "reset".into()).unwrap();
        let reset = store.snapshot().unwrap();
        assert_eq!(reset.generation, pinned.generation + 1);
        assert_eq!(reset.versions, tls_versions());
        assert!(Arc::ptr_eq(&reset.provider, &provider()));
    }

    #[test]
    fn reject_unknown_duplicate_or_unusable_values() {
        for invalid in [
            MeshTlsConfig {
                min_protocol_version: 99,
                ..Default::default()
            },
            MeshTlsConfig {
                ecdh_curves: vec!["P-521".into()],
                ..Default::default()
            },
            MeshTlsConfig {
                cipher_suites: vec![
                    "ECDHE-RSA-AES128-GCM-SHA256".into(),
                    "AES128-GCM-SHA256".into(),
                ],
                ..Default::default()
            },
            MeshTlsConfig {
                signature_algorithms: vec!["rsa_pkcs1_sha256".into()],
                ..Default::default()
            },
            MeshTlsConfig {
                signature_algorithms: vec!["rsa_pss_rsae_sha256".into(), "rsa_pkcs1_sha1".into()],
                ..Default::default()
            },
            MeshTlsConfig {
                signature_algorithms: vec!["ed25519".into(), "ed25519".into()],
                ..Default::default()
            },
        ] {
            assert!(WorkloadTlsPolicy::compile(invalid).is_err());
        }
    }

    #[test]
    fn minimum_never_enables_tls12() {
        for (minimum, local, expected) in [
            (1, &[&TLS13][..], &[&TLS13][..]),
            (1, &[&TLS13, &TLS12][..], &[&TLS13, &TLS12][..]),
            (2, &[&TLS13, &TLS12][..], &[&TLS13][..]),
        ] {
            let config = MeshTlsConfig {
                min_protocol_version: minimum,
                ..Default::default()
            };
            let policy = WorkloadTlsPolicy::compile_with(config, provider(), local).unwrap();
            assert_eq!(policy.versions, expected);
        }
    }

    #[cfg(any(feature = "tls-ring", feature = "tls-aws-lc"))]
    #[test]
    fn ordered_lists_preserve_tls13_suites() {
        let config = MeshTlsConfig {
            cipher_suites: vec![
                "ECDHE-RSA-AES128-GCM-SHA256".into(),
                "ECDHE-ECDSA-AES256-GCM-SHA384".into(),
            ],
            signature_algorithms: vec!["rsa_pss_rsae_sha256".into(), "ed25519".into()],
            ecdh_curves: vec!["P-384".into(), "P-256".into()],
            ..Default::default()
        };
        if *crate::PQC_ENABLED {
            assert!(WorkloadTlsPolicy::compile(config).is_err());
            return;
        }
        let mut expected: Vec<_> = provider()
            .cipher_suites
            .iter()
            .filter(|s| s.tls13().is_some())
            .map(|s| s.suite())
            .collect();
        let inactive =
            WorkloadTlsPolicy::compile_with(config.clone(), provider(), &[&TLS13]).unwrap();
        let suites = |p: &WorkloadTlsPolicy| {
            p.provider
                .cipher_suites
                .iter()
                .map(|s| s.suite())
                .collect::<Vec<_>>()
        };
        assert_eq!(suites(&inactive), expected);
        let active =
            WorkloadTlsPolicy::compile_with(config, provider(), &[&TLS13, &TLS12]).unwrap();
        expected.extend([
            rustls::CipherSuite::TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
            rustls::CipherSuite::TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
        ]);
        assert_eq!(suites(&active), expected);
        assert_eq!(
            active.schemes,
            [SignatureScheme::RSA_PSS_SHA256, SignatureScheme::ED25519]
        );
        assert_eq!(
            active
                .provider
                .kx_groups
                .iter()
                .map(|g| g.name())
                .collect::<Vec<_>>(),
            [NamedGroup::secp384r1, NamedGroup::secp256r1]
        );
    }

    #[test]
    fn p521_signature_is_not_a_key_exchange_group() {
        let config = MeshTlsConfig {
            signature_algorithms: vec!["ecdsa_secp521r1_sha512".into()],
            ..Default::default()
        };
        assert_eq!(
            WorkloadTlsPolicy::compile(config).is_ok(),
            cfg!(feature = "tls-aws-lc")
        );
    }

    #[cfg(any(feature = "tls-boring", feature = "tls-openssl"))]
    #[test]
    fn unqualified_backend_rejects_even_known_list_entries() {
        let config = MeshTlsConfig {
            signature_algorithms: vec!["rsa_pss_rsae_sha256".into()],
            ..Default::default()
        };
        let err = WorkloadTlsPolicy::compile(config).unwrap_err().to_string();
        assert!(err.contains(CRYPTO_PROVIDER) && err.contains("rsa_pss_rsae_sha256"));
    }
}
