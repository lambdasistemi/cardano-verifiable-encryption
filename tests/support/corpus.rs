//! The corpus of test vectors, built from the fixed test inputs by the reference. Nothing here is
//! read back from an earlier corpus: the same inputs always give the same bytes.

use super::honest::{encrypt_to_recipient, ephemeral_scalar, honest, recipient, salt};
use super::inputs::SOURCE;
use super::json::Json;
use super::numbers::{hex, modulus_minus_one, modulus_plus, plus_modulus};
use super::refutations;
use super::sha256::sha256_hex;
use std::path::Path;
use verifiable_encryption::reference::byte_format::{
    decode, decode_body, decode_field, encode, hash_frame, BodyError, DecodeError, EncodeError,
    FieldError, FrameError,
};
use verifiable_encryption::reference::encryption::{
    body_digest, decrypt, mask, Ciphertext, DecryptError,
};
use verifiable_encryption::reference::field::{modulus, subgroup_order, Field, U256};
use verifiable_encryption::reference::jubjub::{
    decode_point, encode_point, generator, Point, PointError,
};
use verifiable_encryption::reference::poseidon;

/// The version of the corpus layout.
pub const FORMAT_VERSION: i64 = 1;

/// The Lean revision the corpus implements.
pub const LEAN_REVISION: &str = "0adf620";

/// The Lean files the reference implements, relative to the checkout.
pub const LEAN_FILES: [&str; 5] = [
    "lean/VerifiableEncryption/ByteFormat.lean",
    "lean/VerifiableEncryption/Poseidon.lean",
    "lean/VerifiableEncryption/Circuit.lean",
    "lean/VerifiableEncryption/Crypto.lean",
    "lean/VerifiableEncryption/Toy.lean",
];

/// The one file the generator writes, relative to the checkout.
pub const CORPUS_PATH: &str = "vectors/corpus.json";

pub fn bytes_hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn text(value: impl Into<String>) -> Json {
    Json::string(value)
}

fn word(n: &U256) -> Json {
    text(n.to_hex())
}

fn field(f: &Field) -> Json {
    word(&f.to_u256())
}

fn fields(list: &[Field]) -> Json {
    Json::Array(list.iter().map(field).collect())
}

fn words(list: &[U256]) -> Json {
    Json::Array(list.iter().map(word).collect())
}

fn point(p: &Point) -> Json {
    Json::object(vec![
        ("x", field(&p.x)),
        ("y", field(&p.y)),
        ("bytes", text(bytes_hex(&encode_point(p)))),
    ])
}

fn flag(value: bool) -> Json {
    Json::Bool(value)
}

fn count(n: usize) -> Json {
    Json::Int(n as i64)
}

/// A refusal: the name of the failed check and, where the check has one, the number it failed on.
pub struct Reason {
    pub name: &'static str,
    pub detail: Option<i64>,
}

fn reason(name: &'static str, detail: Option<i64>) -> Reason {
    Reason { name, detail }
}

/// The value of a natural number that is small enough to name in a refusal.
fn small(n: &U256) -> Option<i64> {
    (n.0[1..] == [0, 0, 0] && n.0[0] <= i64::MAX as u64).then_some(n.0[0] as i64)
}

pub fn decode_reason(error: &DecodeError) -> Reason {
    match error {
        DecodeError::WrongFieldCount { count } => reason("wrong_field_count", Some(*count as i64)),
        DecodeError::SaltAtOrAboveModulus => reason("salt_at_or_above_modulus", None),
        DecodeError::LengthAbove93 { length } => reason("length_above_93", small(length)),
        DecodeError::SlotAbove248Bits { slot } => reason("slot_above_248_bits", Some(*slot as i64)),
        DecodeError::NonzeroPadding => reason("nonzero_padding", None),
    }
}

fn encode_reason(error: &EncodeError) -> Reason {
    match error {
        EncodeError::SaltAtOrAboveModulus => reason("salt_at_or_above_modulus", None),
        EncodeError::LengthAbove93 { length } => reason("length_above_93", Some(*length as i64)),
    }
}

fn field_reason(error: &FieldError) -> Reason {
    match error {
        FieldError::WrongWidth { width } => reason("wrong_width", Some(*width as i64)),
        FieldError::AtOrAboveModulus => reason("at_or_above_modulus", None),
    }
}

fn body_reason(error: &BodyError) -> Reason {
    match error {
        BodyError::WrongLength { length } => reason("wrong_length", Some(*length as i64)),
        BodyError::AtOrAboveModulus { index } => {
            reason("word_at_or_above_modulus", Some(*index as i64))
        }
    }
}

fn point_reason(error: &PointError) -> Reason {
    match error {
        PointError::WrongLength { length } => reason("wrong_length", Some(*length as i64)),
        PointError::XAtOrAboveModulus => reason("x_at_or_above_modulus", None),
        PointError::YAtOrAboveModulus => reason("y_at_or_above_modulus", None),
        PointError::NotOnCurve => reason("not_on_curve", None),
        PointError::Identity => reason("identity", None),
        PointError::NotInSubgroup => reason("not_in_subgroup", None),
    }
}

fn reason_pairs(reason: &Reason) -> Vec<(String, Json)> {
    let mut pairs = vec![("reason".to_string(), text(reason.name))];
    if let Some(detail) = reason.detail {
        pairs.push(("reason_number".to_string(), Json::Int(detail)));
    }
    pairs
}

/// The bytes used for a message of `length` bytes: 1, 2, 3 and so on, as in the Lean cases.
fn counting_bytes(length: usize) -> Vec<u8> {
    (0..length).map(|i| ((i + 1) % 256) as u8).collect()
}

fn field_list(fields: &[Field; 5]) -> Vec<U256> {
    fields.iter().map(Field::to_u256).collect()
}

fn accepted_case(name: &str, bytes: &[u8]) -> Json {
    let fields = encode(&salt(), bytes).expect("a message of at most 93 bytes");
    let (decoded_salt, decoded) = decode(&fields).expect("a packed message decodes");
    Json::object(vec![
        ("name", text(name)),
        ("salt", word(&salt())),
        ("source", text(bytes_hex(bytes))),
        ("length", count(bytes.len())),
        ("packed_fields", words(&fields)),
        ("decoded_salt", word(&decoded_salt)),
        ("decoded_source", text(bytes_hex(&decoded))),
        (
            "decoded_equals_source",
            flag(decoded == bytes && decoded_salt == salt()),
        ),
    ])
}

fn refusal(name: &str, stage: &str, input: Json, reason: Reason) -> Json {
    let mut pairs = vec![
        ("name".to_string(), text(name)),
        ("stage".to_string(), text(stage)),
        ("input".to_string(), input),
    ];
    pairs.extend(reason_pairs(&reason));
    Json::Object(pairs)
}

fn refused_decode(name: &str, input: [U256; 5]) -> Json {
    let reason = decode(&input).expect_err("a refused packing");
    refusal(
        name,
        "decode",
        Json::object(vec![("fields", words(&input))]),
        decode_reason(&reason),
    )
}

fn refused_field(name: &str, bytes: &[u8]) -> Json {
    let reason = decode_field(bytes).expect_err("a refused word");
    refusal(
        name,
        "decode_field",
        Json::object(vec![("bytes", text(bytes_hex(bytes)))]),
        field_reason(&reason),
    )
}

fn refused_body(name: &str, bytes: &[u8]) -> Json {
    let reason = decode_body(bytes).expect_err("a refused body");
    refusal(
        name,
        "decode_body",
        Json::object(vec![("bytes", text(bytes_hex(bytes)))]),
        body_reason(&reason),
    )
}

fn refused_point(name: &str, bytes: &[u8]) -> Json {
    let reason = decode_point(bytes).expect_err("a refused point");
    refusal(
        name,
        "decode_point",
        Json::object(vec![("bytes", text(bytes_hex(bytes)))]),
        point_reason(&reason),
    )
}

fn pair(x: &U256, y: &U256) -> Vec<u8> {
    [x.to_be_bytes(), y.to_be_bytes()].concat()
}

fn honest_body_bytes() -> Vec<u8> {
    verifiable_encryption::reference::byte_format::encode_words(&honest().body)
}

fn byte_format_cases() -> Json {
    let lengths = [0usize, 1, 30, 31, 32, 62, 63, 92, 93];
    let mut accepted: Vec<Json> = lengths
        .iter()
        .map(|n| accepted_case(&format!("length {n}"), &counting_bytes(*n)))
        .collect();
    accepted.push(accepted_case("final zero byte after one byte", &[0x41, 0]));
    accepted.push(accepted_case("several final zero bytes", &[1, 2, 0, 0, 0]));
    accepted.push(accepted_case("93 zero bytes", &[0; 93]));
    accepted.push(accepted_case(
        "31 bytes of 0xff and one more byte",
        &[[0xff; 31].to_vec(), vec![0x42]].concat(),
    ));

    // Two messages that differ only by a final zero byte: different fields and hashes.
    let short = message_record(&[0x41]);
    let long = message_record(&[0x41, 0]);
    let differing = Json::object(vec![
        (
            "name",
            text("two messages that differ only by a final zero byte"),
        ),
        ("first", short),
        ("second", long),
    ]);

    let zero_slot_limit = U256::power_of_256(31);
    let mut refused = vec![
        {
            let reason = encode(&salt(), &[0; 94]).expect_err("94 bytes");
            refusal(
                "94 bytes",
                "encode",
                Json::object(vec![
                    ("salt", word(&salt())),
                    ("source", text(bytes_hex(&[0; 94]))),
                ]),
                encode_reason(&reason),
            )
        },
        {
            let reason = encode(&modulus(), &[]).expect_err("salt at the modulus");
            refusal(
                "salt at the modulus, as the encoder sees it",
                "encode",
                Json::object(vec![("salt", word(&modulus())), ("source", text(""))]),
                encode_reason(&reason),
            )
        },
    ];
    let n = U256::from_u64;
    refused.push(refused_decode(
        "length of 94",
        [n(0), n(94), n(0), n(0), n(0)],
    ));
    refused.push(refused_decode(
        "salt at the modulus, as the decoder sees it",
        [modulus(), n(0), n(0), n(0), n(0)],
    ));
    refused.push(refused_decode(
        "first slot of 256^31",
        [n(0), n(93), zero_slot_limit, n(0), n(0)],
    ));
    refused.push(refused_decode(
        "second slot of 256^31",
        [n(0), n(93), n(0), zero_slot_limit, n(0)],
    ));
    refused.push(refused_decode(
        "third slot of 256^31",
        [n(0), n(93), n(0), n(0), zero_slot_limit],
    ));
    refused.push(refused_decode(
        "nonzero byte after a message of one byte",
        [n(0), n(1), n(1), n(0), n(0)],
    ));
    refused.push(refused_decode(
        "nonzero byte after a message of 31 bytes",
        [n(0), n(31), n(0), n(1), n(0)],
    ));
    refused.push(refused_decode(
        "nonzero byte after a message of 92 bytes",
        [n(0), n(92), n(0), n(0), n(1)],
    ));

    refused.push(refused_field(
        "field word equal to the modulus",
        &modulus().to_be_bytes(),
    ));
    refused.push(refused_field(
        "field word one above the modulus",
        &modulus_plus(1).to_be_bytes(),
    ));
    refused.push(refused_field(
        "a valid value plus the modulus",
        &plus_modulus(&n(5)).to_be_bytes(),
    ));
    refused.push(refused_field("field word of 31 bytes", &[0; 31]));
    refused.push(refused_field("field word of 33 bytes", &[0; 33]));

    let body = honest_body_bytes();
    refused.push(refused_body(
        "body with an extra field",
        &[body.clone(), vec![0; 32]].concat(),
    ));
    refused.push(refused_body("body of four fields", &body[..128]));
    refused.push(refused_body(
        "body whose last field equals the modulus",
        &[body[..128].to_vec(), modulus().to_be_bytes().to_vec()].concat(),
    ));
    refused.push(refused_body(
        "body whose first field is a valid value plus the modulus",
        &[
            plus_modulus(&n(5)).to_be_bytes().to_vec(),
            body[32..].to_vec(),
        ]
        .concat(),
    ));

    let g = generator();
    let (gx, gy) = (g.x.to_u256(), g.y.to_u256());
    refused.push(refused_point(
        "x one modulus too large",
        &pair(&plus_modulus(&gx), &gy),
    ));
    refused.push(refused_point(
        "y one modulus too large",
        &pair(&gx, &plus_modulus(&gy)),
    ));
    refused.push(refused_point("the identity", &pair(&n(0), &n(1))));
    refused.push(refused_point("a point off the curve", &pair(&n(0), &n(0))));
    refused.push(refused_point(
        "a point of order two, outside the subgroup",
        &pair(&n(0), &modulus_minus_one()),
    ));
    refused.push(refused_point(
        "a point of the full curve group, outside the subgroup",
        &pair(
            &hex("62edcbb8bf3787c88b0f03ddd60a8187caf55d1b29bf81afe4b3d35df1a7adfe"),
            &n(11),
        ),
    ));
    refused.push(refused_point("63 bytes", &encode_point(&g)[..63]));
    refused.push(refused_point(
        "65 bytes",
        &[encode_point(&g).to_vec(), vec![0]].concat(),
    ));

    // Unmasked fields whose padding is not zero: the key holder refuses to release any bytes.
    let keys = recipient();
    let honest = honest();
    let padded = [salt(), n(1), n(1), n(0), n(0)];
    let plaintext: [Field; 5] =
        padded.map(|v| Field::from_canonical(&v).expect("below the modulus"));
    let shared =
        verifiable_encryption::reference::jubjub::multiply(&ephemeral_scalar(), &keys.public);
    let body = mask(&plaintext, &shared, &honest.ephemeral);
    let held = Ciphertext {
        ephemeral: honest.ephemeral,
        body,
    };
    let outcome: Result<_, DecryptError> = decrypt(&keys.secret, &held);
    let decryption_reason = match outcome {
        Err(DecryptError::Decode(error)) => decode_reason(&error),
        other => panic!("the unmasked padding must be refused, got {other:?}"),
    };
    let FrameError::Decode(frame_error) =
        hash_frame(&padded).expect_err("the hash frame refuses it")
    else {
        panic!("the hash frame must refuse the padding by decoding");
    };
    let mut padding = refusal(
        "unmasked fields with nonzero padding",
        "decrypt",
        Json::object(vec![
            ("plaintext_fields", words(&padded)),
            ("ephemeral_point", point(&honest.ephemeral)),
            ("body", fields(&held.body)),
            ("unmasked_fields", words(&padded)),
        ]),
        decryption_reason,
    );
    if let Json::Object(pairs) = &mut padding {
        pairs.push((
            "hash_frame_refusal".to_string(),
            Json::Object(reason_pairs(&decode_reason(&frame_error))),
        ));
    }
    refused.push(padding);

    Json::object(vec![
        ("accepted", Json::Array(accepted)),
        ("two_messages_differing_by_a_final_zero", differing),
        ("refused", Json::Array(refused)),
    ])
}

/// The packed fields, hash, body and name of a message, for the pair of messages that differ
/// by a final zero byte.
fn message_record(bytes: &[u8]) -> Json {
    let e = encrypt_to_recipient(bytes);
    Json::object(vec![
        ("source", text(bytes_hex(bytes))),
        ("packed_fields", fields(&e.packed)),
        ("plaintext_hash", field(&e.plaintext_hash)),
        ("body", fields(&e.body)),
        ("body_digest", field(&e.body_digest)),
        ("name", text(bytes_hex(&e.name))),
    ])
}

fn equations_json(e: &verifiable_encryption::reference::encryption::Equations) -> Json {
    Json::object(vec![
        ("ephemeral_binding", flag(e.ephemeral_binding)),
        ("masking", flag(e.masking)),
        ("digest_binding", flag(e.digest_binding)),
        ("hash_binding", flag(e.hash_binding)),
    ])
}

fn honest_example() -> Json {
    let keys = recipient();
    let e = honest();
    let ciphertext = Ciphertext {
        ephemeral: e.ephemeral,
        body: e.body,
    };
    let recovered = decrypt(&keys.secret, &ciphertext).expect("the honest ciphertext decrypts");
    Json::object(vec![
        (
            "lean_theorems",
            Json::Array(vec![
                text("encrypt_satisfies_circuit"),
                text("decrypt_encrypt"),
            ]),
        ),
        ("salt", word(&e.salt)),
        ("recipient_secret", word(&keys.secret)),
        ("recipient_public_key", point(&e.recipient_key)),
        ("ephemeral_scalar", word(&e.ephemeral_scalar)),
        ("ephemeral_point", point(&e.ephemeral)),
        ("shared_point", point(&e.shared)),
        ("source", text(bytes_hex(&e.source))),
        ("length", count(e.source.len())),
        ("packed_fields", fields(&e.packed)),
        ("pads", fields(&e.pads)),
        ("body", fields(&e.body)),
        ("body_bytes", text(bytes_hex(&honest_body_bytes()))),
        ("body_digest", field(&e.body_digest)),
        ("plaintext_hash", field(&e.plaintext_hash)),
        ("name_preimage", text(bytes_hex(&e.name_preimage))),
        ("name", text(bytes_hex(&e.name))),
        ("circuit_equations", equations_json(&e.equations)),
        (
            "recovered",
            Json::object(vec![
                ("salt", word(&recovered.salt)),
                ("source", text(bytes_hex(&recovered.bytes))),
                ("length", count(recovered.bytes.len())),
                (
                    "equals_source",
                    flag(recovered.bytes == SOURCE && recovered.salt == salt()),
                ),
            ]),
        ),
    ])
}

fn refutations() -> Json {
    let list: Vec<Json> = refutations::all()
        .iter()
        .map(|r| {
            let decoding = match &r.decoding {
                Ok((salt, bytes)) => Json::object(vec![
                    ("result", text("accepted")),
                    ("salt", word(salt)),
                    ("source", text(bytes_hex(bytes))),
                ]),
                Err(error) => {
                    let mut pairs = vec![("result".to_string(), text("refused"))];
                    pairs.extend(reason_pairs(&decode_reason(error)));
                    Json::Object(pairs)
                }
            };
            Json::object(vec![
                ("lean_theorem", text(r.dropped.theorem())),
                ("dropped_equation", text(format!("{:?}", r.dropped))),
                (
                    "private_witness",
                    Json::object(vec![
                        ("scalar", word(&r.witness.scalar)),
                        ("plaintext_fields", fields(&r.witness.plaintext)),
                    ]),
                ),
                (
                    "claimed_public_inputs",
                    Json::object(vec![
                        ("key", point(&r.statement.key)),
                        ("ephemeral_point", point(&r.statement.ephemeral)),
                        ("body_digest", field(&r.statement.body_digest)),
                        ("plaintext_hash", field(&r.statement.plaintext_hash)),
                    ]),
                ),
                (
                    "ciphertext_held_by_the_verifier",
                    Json::object(vec![
                        ("ephemeral_point", point(&r.held.ephemeral)),
                        ("body", fields(&r.held.body)),
                        ("body_digest", field(&body_digest(&r.held.body))),
                    ]),
                ),
                ("body_the_prover_used", fields(&r.proved_body)),
                ("equations", equations_json(&r.equations)),
                (
                    "key_holder",
                    Json::object(vec![
                        ("unmasked_fields", fields(&r.unmasked)),
                        ("hash_of_unmasked_fields", field(&r.unmasked_hash)),
                        ("claimed_hash", field(&r.statement.plaintext_hash)),
                        ("hash_differs_from_claim", flag(r.hash_mismatch)),
                        ("checked_decoding", decoding),
                    ]),
                ),
            ])
        })
        .collect();
    Json::Array(list)
}

/// The digest of every round constant and every matrix word, 32 big-endian bytes each.
pub fn constants_digest() -> String {
    let mut bytes = Vec::new();
    for row in poseidon::round_constants() {
        for w in row {
            bytes.extend_from_slice(&w.to_be_bytes());
        }
    }
    for row in poseidon::matrix() {
        for w in row {
            bytes.extend_from_slice(&w.to_be_bytes());
        }
    }
    sha256_hex(&bytes)
}

/// The hash of each Lean file the reference implements, read under `checkout`.
pub fn lean_hashes(checkout: &Path) -> Result<Vec<(String, String)>, String> {
    LEAN_FILES
        .iter()
        .map(|path| {
            let bytes = std::fs::read(checkout.join(path)).map_err(|e| format!("{path}: {e}"))?;
            Ok((path.to_string(), sha256_hex(&bytes)))
        })
        .collect()
}

fn pinned(checkout: &Path) -> Result<Json, String> {
    let files = lean_hashes(checkout)?
        .into_iter()
        .map(|(path, hash)| Json::object(vec![("path", text(path)), ("sha256", text(hash))]))
        .collect();
    let g = generator();
    Ok(Json::object(vec![
        ("lean_revision", text(LEAN_REVISION)),
        ("lean_files", Json::Array(files)),
        (
            "parameters",
            Json::object(vec![
                ("modulus", word(&modulus())),
                ("subgroup_order", word(&subgroup_order())),
                (
                    "generator",
                    Json::object(vec![("x", field(&g.x)), ("y", field(&g.y))]),
                ),
                ("curve", text("twisted Edwards, a = -1, d = -10240/10241")),
                (
                    "poseidon",
                    Json::object(vec![
                        ("width", count(3)),
                        ("full_rounds_first", count(4)),
                        ("partial_rounds", count(57)),
                        ("full_rounds_last", count(4)),
                        ("exponent", count(5)),
                        ("round_constants", count(195)),
                        ("constants_sha256", text(constants_digest())),
                    ]),
                ),
            ]),
        ),
    ]))
}

/// The whole corpus, as bytes.
pub fn build(checkout: &Path) -> Result<String, String> {
    let keys = recipient();
    let corpus = Json::object(vec![
        ("format_version", Json::Int(FORMAT_VERSION)),
        (
            "description",
            text("Test vectors of the reference implementation. Every value comes from the test-only inputs below; none of them protects anything."),
        ),
        ("pinned", pinned(checkout)?),
        (
            "encodings",
            Json::object(vec![
                ("field_word", text("32 bytes, big-endian, below the modulus")),
                ("point", text("64 bytes: x then y, each a field word")),
                ("body", text("160 bytes: five field words")),
                ("name_preimage", text("128 bytes: ephemeral x, ephemeral y, body digest, plaintext hash")),
                ("hex", text("lowercase, no prefix; field values are 64 digits")),
            ]),
        ),
        (
            "test_only_inputs",
            Json::object(vec![
                ("warning", text("These secrets are public. They exist only to regenerate this file.")),
                ("recipient_secret", word(&keys.secret)),
                ("ephemeral_scalar", word(&ephemeral_scalar())),
                ("salt", word(&salt())),
                ("source", text(bytes_hex(SOURCE))),
            ]),
        ),
        ("honest_example", honest_example()),
        ("byte_format_cases", byte_format_cases()),
        ("refutations", refutations()),
    ]);
    Ok(corpus.to_pretty_string())
}
