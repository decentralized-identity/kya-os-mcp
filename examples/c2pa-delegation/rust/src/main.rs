mod cawg;
use anyhow::{ensure, Context, Result};
use base64::{engine::general_purpose::STANDARD, Engine};
use c2pa::{
    create_signer,
    dynamic_assertion::{DynamicAssertion, DynamicAssertionContent, PartialClaim},
    Builder, BuilderIntent, HashedUri, ManifestAssertionKind, Signer, SigningAlg, ValidationState,
};
use openssl::x509::X509;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::{
    fs,
    io::{self, Cursor, Write},
    path::Path,
};

const LABEL: &str = "org.kya-os.delegation";
const ACTIONS: &str = "c2pa.actions.v2";
const SPACE: usize = 16384;

fn one<'a>(refs: impl Iterator<Item = &'a HashedUri>, label: &str) -> Result<&'a HashedUri> {
    let mut matching = refs.filter(|r| {
        let url = r.url();
        let name = url.rsplit('/').next().unwrap_or_default();
        name == label || name.starts_with(&format!("{label}__"))
    });
    let item = matching.next().context("missing reference")?;
    ensure!(
        matching.next().is_none() && item.url().ends_with(&format!("/{label}")),
        "ambiguous {label}"
    );
    ensure!(
        item.alg().as_deref().unwrap_or("sha256") == "sha256" && item.hash().len() == 32,
        "expected SHA-256"
    );
    Ok(item)
}
fn digest(bytes: &[u8]) -> String {
    format!("sha256:{}", hex::encode(bytes))
}

// The actions box is salted by the SDK. Ask the service to sign its real
// hashed reference during claim construction, before the claim is signed.
struct Evidence(String, cawg::FinalReference);
impl DynamicAssertion for Evidence {
    fn label(&self) -> String {
        LABEL.into()
    }
    fn reserve_size(&self) -> c2pa::Result<usize> {
        Ok(SPACE)
    }
    fn content(
        &self,
        _: &str,
        _: Option<usize>,
        claim: &PartialClaim,
    ) -> c2pa::Result<DynamicAssertionContent> {
        let actions =
            one(claim.assertions(), ACTIONS).map_err(|e| c2pa::Error::BadParam(e.to_string()))?;
        println!(
            "{}",
            json!({"dataHash":self.0,"actionsDigest":digest(&actions.hash())})
        );
        io::stdout().flush()?;
        let mut line = String::new();
        io::stdin().read_line(&mut line)?;
        let evidence: Value = serde_json::from_str(&line)?;
        let mut body = serde_json::to_string(&evidence)?;
        if body.len() > SPACE {
            return Err(c2pa::Error::BadParam("evidence too large".into()));
        }
        // JSON trailing whitespace keeps the reserved assertion size constant.
        body.push_str(&" ".repeat(SPACE - body.len()));
        let reference = one(claim.assertions(), LABEL)
            .and_then(|r| cawg::evidence_reference(r, &body))
            .map_err(|e| c2pa::Error::BadParam(e.to_string()))?;
        self.1
            .set(reference)
            .map_err(|_| c2pa::Error::BadParam("duplicate evidence".into()))?;
        Ok(DynamicAssertionContent::Json(body))
    }
}
struct CropSigner(Box<dyn Signer>, String, Vec<u8>);
impl Signer for CropSigner {
    fn sign(&self, data: &[u8]) -> c2pa::Result<Vec<u8>> {
        self.0.sign(data)
    }
    fn alg(&self) -> SigningAlg {
        self.0.alg()
    }
    fn certs(&self) -> c2pa::Result<Vec<Vec<u8>>> {
        self.0.certs()
    }
    fn reserve_size(&self) -> usize {
        self.0.reserve_size()
    }
    fn dynamic_assertions(&self) -> Vec<Box<dyn DynamicAssertion>> {
        let reference = cawg::FinalReference::default();
        vec![
            Box::new(Evidence(self.1.clone(), reference.clone())),
            Box::new(cawg::Endorsement(self.2.clone(), reference)),
        ]
    }
}
fn sign(fixtures: &Path, dest: &Path) -> Result<()> {
    let src = fs::read(fixtures.join("earth_apollo17.jpg"))?;
    let mut request = String::new();
    io::stdin().read_line(&mut request)?;
    let ([x, y, w, h], public): ([u32; 4], String) = serde_json::from_str(&request)?;
    let cert = cawg::certificate(&STANDARD.decode(public)?)?;
    let original = image::load_from_memory(&src)?;
    ensure!(
        w > 0
            && h > 0
            && x.checked_add(w).is_some_and(|r| r <= original.width())
            && y.checked_add(h).is_some_and(|r| r <= original.height()),
        "invalid crop"
    );
    let cropped = original.crop_imm(x, y, w, h);
    let mut jpeg = Cursor::new(Vec::new());
    cropped.write_to(&mut jpeg, image::ImageFormat::Jpeg)?;
    jpeg.set_position(0);
    // Mark the edit as created here so the SDK prepends the opening action
    // to this same assertion instead of creating a second actions list.
    let definition = json!({
        "assertions": [{
            "label": ACTIONS,
            "created": true,
            "data": { "actions": [{"action": "c2pa.cropped"}] }
        }]
    });
    let mut b = Builder::default().with_definition(definition.to_string())?;
    b.set_intent(BuilderIntent::Edit);
    b.add_ingredient_from_stream(
        r#"{"title":"Earth","relationship":"parentOf"}"#,
        "image/jpeg",
        &mut Cursor::new(src),
    )?;
    let key = create_signer::from_keys(
        &fs::read(fixtures.join("certs/es256.pub"))?,
        &fs::read(fixtures.join("certs/es256.pem"))?,
        SigningAlg::Es256,
        None,
    )?;
    let signer = CropSigner(key, digest(&Sha256::digest(jpeg.get_ref())), cert);
    let mut out = Cursor::new(Vec::new());
    b.sign(&signer, "image/jpeg", &mut jpeg, &mut out)?;
    fs::File::create_new(dest)?.write_all(out.get_ref())?;
    Ok(())
}
// This example only writes one APP11 segment immediately after the JFIF
// header. Refuse other layouts instead of trusting arbitrary exclusions.
fn check_data_hash(jpeg: &[u8], data: &Value) -> Result<String> {
    let start = 20;
    ensure!(
        jpeg.len() >= 64
            && jpeg.starts_with(&[0xff, 0xd8, 0xff, 0xe0, 0, 16])
            && jpeg[start..start + 2] == [0xff, 0xeb]
            && &jpeg[24..26] == b"JP"
            && &jpeg[36..40] == b"jumb"
            && &jpeg[48..52] == b"c2pa",
        "unsupported JPEG layout"
    );
    let length = 2 + u16::from_be_bytes([jpeg[22], jpeg[23]]) as usize;
    ensure!(
        length >= 44
            && start + length < jpeg.len()
            && data["alg"] == "sha256"
            && data["exclusions"] == json!([{"start":start,"length":length}]),
        "unexpected data hash exclusions"
    );
    let hash = Sha256::new()
        .chain_update(&jpeg[..start])
        .chain_update(&jpeg[start + length..])
        .finalize();
    ensure!(
        data["hash"] == format!("b64'{}'", STANDARD.encode(hash)),
        "included JPEG bytes differ"
    );
    Ok(digest(&hash))
}

fn inspect(fixtures: &Path, path: &Path) -> Result<()> {
    let jpeg = fs::read(path)?;
    let mut pin = String::new();
    io::stdin().read_line(&mut pin)?;
    let reader = cawg::reader(&STANDARD.decode(pin.trim())?)?
        .with_stream("image/jpeg", Cursor::new(&jpeg))?;
    ensure!(
        reader.validation_state() != ValidationState::Invalid,
        "invalid C2PA {:?}",
        reader.validation_status()
    );
    let active = reader
        .validation_results()
        .and_then(|v| v.active_manifest())
        .context("missing active validation results")?;
    for required in ["claimSignature.validated", "assertion.dataHash.match"] {
        ensure!(
            active.success().iter().any(|s| s.code() == required),
            "missing {required}"
        );
    }
    cawg::verify(&reader)?;
    let m = reader.active_manifest().context("missing manifest")?;
    let cert = X509::from_pem(
        m.signature_info()
            .context("missing claim signature")?
            .cert_chain()
            .as_bytes(),
    )?;
    let expected = X509::from_pem(&fs::read(fixtures.join("certs/es256.pub"))?)?;
    ensure!(
        cert.to_der()? == expected.to_der()?,
        "unexpected test signer"
    );
    let actions = one(m.assertion_references(), ACTIONS)?;
    one(m.assertion_references(), LABEL)?;
    one(m.assertion_references(), "c2pa.hash.data")?;
    let assertion = m
        .assertions()
        .iter()
        .find(|a| a.label() == LABEL)
        .context("missing evidence")?;
    ensure!(
        matches!(assertion.kind(), ManifestAssertionKind::Json),
        "expected JSON evidence"
    );
    let evidence: Value = assertion.to_assertion()?;
    // Manifest::assertions omits hard bindings. Isolate the SDK-specific
    // diagnostic representation here and independently rehash included bytes.
    let detail: Value = serde_json::from_str(&reader.detailed_json_checked()?)?;
    let store = &detail["manifests"][reader.active_label().context("label")?]["assertion_store"];
    let hash = check_data_hash(&jpeg, &store["c2pa.hash.data"])?;
    let entries = store[ACTIONS]["actions"]
        .as_array()
        .context("missing actions")?;
    ensure!(
        entries.len() == 2
            && entries[0]["action"] == "c2pa.opened"
            && entries[1]["action"] == "c2pa.cropped",
        "unexpected actions"
    );
    println!(
        "{}",
        json!({"evidence":evidence,"manifest":{"dataHash":hash,"actionsDigest":digest(&actions.hash()),"actions":entries}})
    );
    Ok(())
}
fn main() -> Result<()> {
    let a: Vec<_> = std::env::args().skip(1).collect();
    match a.as_slice() {
        [op, dir, file] if op == "sign" => sign(Path::new(dir), Path::new(file)),
        [op, dir, file] if op == "inspect" => inspect(Path::new(dir), Path::new(file)),
        _ => anyhow::bail!("expected sign|inspect FIXTURES JPEG"),
    }
}
