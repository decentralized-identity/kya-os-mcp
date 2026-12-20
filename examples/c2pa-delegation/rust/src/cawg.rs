//! CAWG X.509 fixture. The claim signer never receives the agent private key.
use crate::{one, ACTIONS, LABEL};
use anyhow::{ensure, Context, Result};
use base64::{engine::general_purpose::STANDARD, Engine};
use c2pa::{
    dynamic_assertion::{DynamicAssertion, DynamicAssertionContent, PartialClaim},
    identity::{builder::CredentialHolder, x509::X509CredentialHolder, SignerPayload},
    settings::{TrustAnchor, TrustListKind},
    HashedUri, RawSigner, RawSignerError, Reader, Settings, SigningAlg,
};
use openssl::{
    asn1::Asn1Time,
    bn::BigNum,
    ec::{EcGroup, EcKey},
    hash::MessageDigest,
    nid::Nid,
    pkey::{Id, PKey},
    x509::{
        extension::{
            AuthorityKeyIdentifier, BasicConstraints, ExtendedKeyUsage, KeyUsage,
            SubjectKeyIdentifier,
        },
        X509NameBuilder, X509,
    },
};
use serde::{Deserialize, Serialize};
use serde_json::json;
use sha2::{Digest, Sha256};
use std::{
    io::{self, Write},
    sync::{Arc, OnceLock},
};

const ID: &str = "cawg.identity";
const HARD: &str = "c2pa.hash.data";
const RESERVED: usize = 4096;
pub type FinalReference = Arc<OnceLock<HashedUri>>;

// Dynamic assertions all see the original placeholders. Recreate the exact
// salted JSON box payload for this fixture so the agent signs the final hash.
// The reader independently compares this reference to the signed claim.
pub fn evidence_reference(placeholder: &HashedUri, body: &str) -> Result<HashedUri> {
    let salt = placeholder
        .salt()
        .as_deref()
        .context("missing evidence salt")?;
    // JSON content UUID followed by the requestable, labelled, salted
    // description flags. Hash the jumd and json boxes, excluding outer jumb.
    let mut desc = b"json\0\x11\0\x10\x80\0\0\xaa\0\x38\x9b\x71\x13".to_vec();
    desc.extend(LABEL.as_bytes());
    desc.push(0);
    desc.extend(((8 + salt.len()) as u32).to_be_bytes());
    desc.extend(b"c2sh");
    desc.extend(salt);
    let hash = Sha256::new()
        .chain_update(((8 + desc.len()) as u32).to_be_bytes())
        .chain_update(b"jumd")
        .chain_update(desc)
        .chain_update(((8 + body.len()) as u32).to_be_bytes())
        .chain_update(b"json")
        .chain_update(body)
        .finalize();
    Ok(HashedUri::new(placeholder.url(), placeholder.alg(), &hash))
}

// Issue a short-lived document-signing leaf. Only this exact leaf is pinned
// by the fixture, not the ephemeral issuer or the manifest signing chain.
pub fn certificate(agent: &[u8]) -> Result<Vec<u8>> {
    let key = PKey::public_key_from_raw_bytes(agent, Id::ED25519)?;
    let group = EcGroup::from_curve_name(Nid::X9_62_PRIME256V1)?;
    let ca = PKey::from_ec_key(EcKey::generate(&group)?)?;
    let mut issuer = X509NameBuilder::new()?;
    issuer.append_entry_by_text("CN", "KYA-OS fixture issuer")?;
    let issuer = issuer.build();
    let mut subject = X509NameBuilder::new()?;
    subject.append_entry_by_text("O", "KYA-OS fixture")?;
    subject.append_entry_by_text("CN", "Crop agent")?;
    let subject = subject.build();
    let start = Asn1Time::days_from_now(0)?;
    let end = Asn1Time::days_from_now(1)?;
    let serial = BigNum::from_u32(1)?.to_asn1_integer()?;
    let mut root = X509::builder()?;
    root.set_version(2)?;
    root.set_serial_number(&serial)?;
    root.set_subject_name(&issuer)?;
    root.set_issuer_name(&issuer)?;
    root.set_pubkey(&ca)?;
    root.set_not_before(&start)?;
    root.set_not_after(&end)?;
    root.append_extension(BasicConstraints::new().critical().ca().build()?)?;
    root.append_extension(SubjectKeyIdentifier::new().build(&root.x509v3_context(None, None))?)?;
    root.sign(&ca, MessageDigest::sha256())?;
    let root = root.build();
    let mut leaf = X509::builder()?;
    leaf.set_version(2)?;
    let serial = BigNum::from_u32(2)?.to_asn1_integer()?;
    leaf.set_serial_number(&serial)?;
    leaf.set_subject_name(&subject)?;
    leaf.set_issuer_name(&issuer)?;
    leaf.set_pubkey(&key)?;
    leaf.set_not_before(&start)?;
    leaf.set_not_after(&end)?;
    leaf.append_extension(BasicConstraints::new().critical().build()?)?;
    leaf.append_extension(KeyUsage::new().critical().digital_signature().build()?)?;
    leaf.append_extension(
        ExtendedKeyUsage::new()
            .other("1.3.6.1.5.5.7.3.36")
            .build()?,
    )?;
    leaf.append_extension(
        SubjectKeyIdentifier::new().build(&leaf.x509v3_context(Some(&root), None))?,
    )?;
    leaf.append_extension(
        AuthorityKeyIdentifier::new()
            .keyid(true)
            .build(&leaf.x509v3_context(Some(&root), None))?,
    )?;
    leaf.sign(&ca, MessageDigest::sha256())?;
    Ok(leaf.build().to_der()?)
}

struct Agent(Vec<u8>);
impl RawSigner for Agent {
    fn alg(&self) -> SigningAlg {
        SigningAlg::Ed25519
    }
    fn max_signature_size(&self) -> usize {
        64
    }
    fn sign(&self, data: &[u8]) -> Result<Vec<u8>, RawSignerError> {
        let exchange = || -> Result<Vec<u8>> {
            println!(
                "{}",
                json!({"certificate":STANDARD.encode(&self.0),"cose":STANDARD.encode(data)})
            );
            io::stdout().flush()?;
            let mut line = String::new();
            io::stdin().read_line(&mut line)?;
            let sig = STANDARD.decode(line.trim())?;
            ensure!(sig.len() == 64, "expected Ed25519 signature");
            Ok(sig)
        };
        exchange().map_err(|e| RawSignerError::CryptoLibraryError(e.to_string()))
    }
}

#[derive(Serialize)]
struct Identity {
    signer_payload: SignerPayload,
    #[serde(with = "serde_bytes")]
    signature: Vec<u8>,
    #[serde(with = "serde_bytes")]
    pad1: Vec<u8>,
}

pub struct Endorsement(pub Vec<u8>, pub FinalReference);
impl Endorsement {
    fn encode(&self, claim: &PartialClaim) -> Result<Vec<u8>> {
        let holder = X509CredentialHolder::from_raw_signer(
            Box::new(Agent(self.0.clone())),
            vec![self.0.clone()],
        );
        let payload = SignerPayload {
            sig_type: holder.sig_type().into(),
            roles: vec![],
            referenced_assertions: vec![
                one(claim.assertions(), HARD)?.clone(),
                one(claim.assertions(), ACTIONS)?.clone(),
                self.1
                    .get()
                    .context("evidence must precede identity")?
                    .clone(),
            ],
        };
        let signature = holder.sign(&payload)?;
        // Keep the CBOR byte-string header at the same width while sizing pad1.
        let mut identity = Identity {
            signer_payload: payload,
            signature,
            pad1: vec![0; 256],
        };
        let used = c2pa_cbor::to_vec(&identity)?.len();
        ensure!(used <= RESERVED, "oversized CAWG assertion");
        identity.pad1.resize(256 + RESERVED - used, 0);
        let bytes = c2pa_cbor::to_vec(&identity)?;
        ensure!(bytes.len() == RESERVED, "CAWG size mismatch");
        Ok(bytes)
    }
}
impl DynamicAssertion for Endorsement {
    fn label(&self) -> String {
        ID.into()
    }
    fn reserve_size(&self) -> c2pa::Result<usize> {
        Ok(RESERVED)
    }
    fn content(
        &self,
        _: &str,
        _: Option<usize>,
        claim: &PartialClaim,
    ) -> c2pa::Result<DynamicAssertionContent> {
        self.encode(claim)
            .map(DynamicAssertionContent::Cbor)
            .map_err(|e| c2pa::Error::BadParam(e.to_string()))
    }
}

pub fn reader(der: &[u8]) -> Result<Reader> {
    let cert = X509::from_der(der)?;
    ensure!(
        cert.public_key()?.id() == Id::ED25519,
        "expected Ed25519 leaf"
    );
    let mut settings = Settings::default();
    settings.trust.anchors = Some(vec![TrustAnchor {
        trust_kind: TrustListKind::CAWG,
        trust_anchors: String::new(),
        trust_uri: Some("urn:example:crop-agent".into()),
        allowed_list: Some(String::from_utf8(cert.to_pem()?)?),
        trust_config: None,
        trusted_ica_issuers: None,
    }]);
    let context = c2pa::Context::new().with_settings(settings)?.into_shared();
    Ok(Reader::from_shared_context(&context))
}

#[derive(Deserialize)]
struct Report {
    signer_payload: SignerPayload,
}
pub fn verify(reader: &Reader) -> Result<()> {
    let m = reader.active_manifest().context("missing manifest")?;
    one(m.assertion_references(), ID)?;
    let active = reader
        .validation_results()
        .and_then(|r| r.active_manifest())
        .context("missing results")?;
    for code in [
        "cawg.x509.signature.validated",
        "cawg.x509.credential.trusted",
        "cawg.identity.well-formed",
    ] {
        let matched = active.success().iter().any(|status| {
            status.code() == code
                && status
                    .url()
                    .is_some_and(|uri| uri.ends_with("/c2pa.assertions/cawg.identity"))
        });
        ensure!(matched, "missing {code} on active CAWG identity");
    }
    let report: Report = m
        .assertions()
        .iter()
        .find(|a| a.label() == ID)
        .context("missing identity")?
        .to_assertion()?;
    let payload = report.signer_payload;
    ensure!(
        payload.sig_type == "cawg.x509.cose" && payload.referenced_assertions.len() == 3,
        "unexpected endorsement"
    );
    for label in [HARD, ACTIONS, LABEL] {
        let actual = one(payload.referenced_assertions.iter(), label)?;
        let expected = one(m.assertion_references(), label)?;
        ensure!(
            actual.hash() == expected.hash(),
            "incorrect endorsement of {label}"
        );
    }
    Ok(())
}
