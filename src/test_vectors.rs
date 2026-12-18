//! Known-answer tests for all 17 algorithms: empty input, "abc", and a
//! multi-block input (> 256 bytes) to exercise streaming chunk boundaries.
//!
//! Sources:
//! * MD5 RFC 1321; SHA-1/SHA-2 FIPS 180-4 examples; SHA-3/SHAKE FIPS 202 /
//!   NIST CSRC examples; BLAKE2 RFC 7693; SM3 GB/T 32905-2016 example 1.
//! * "seq300" (bytes `i % 256`, 300 bytes): cross-checked against OpenSSL 3
//!   (via CPython `hashlib`), an independent implementation.
//! * BLAKE3: official `test_vectors.json` (input `i % 251`) and the BLAKE3
//!   reference "abc" digest.
//! * LSH: KISA KS X 3262 examples ("", "abc") and the KISA KAT (384 zero bytes).
//! * Streebog: RFC 6986 section 10 examples M1 (63 bytes) and M2 (72 bytes,
//!   two blocks) plus the empty-message digests.
//! * Ascon-Hash256: NIST SP 800-232 LWC KAT (`Count = 1` and `Count = 301`).
//! * Values marked "regression" have no independent published vector; they pin
//!   the output of the (vector-verified) implementation.

use std::io::{self, Read};

use crate::algorithm::Algorithm::{self, *};
use crate::hasher::{digest_hex, hash_reader};

fn seq(len: usize, modulus: usize) -> Vec<u8> {
    (0..len).map(|i| (i % modulus) as u8).collect()
}

fn rfc6986_m1() -> Vec<u8> {
    b"012345678901234567890123456789012345678901234567890123456789012".to_vec()
}

fn rfc6986_m2() -> Vec<u8> {
    hex::decode(
        "d1e520e2e5f2f0e82c20d1f2f0e8e1eee6e820e2edf3f6e82c20e2e5fef2fa20f120eceef0ff20f1f2\
         f0e5ebe0ece820ede020f5f0e0e1f0fbff20efebfaeafb20c8e3eef0e5e2fb",
    )
    .unwrap()
}

/// (algorithm, message, expected hex digest at default length)
fn vectors() -> Vec<(Algorithm, Vec<u8>, &'static str)> {
    let e = Vec::new;
    let abc = || b"abc".to_vec();
    let s300 = || seq(300, 256);
    vec![
        // SHA-2
        (
            Sha256,
            e(),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
        ),
        (
            Sha256,
            abc(),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
        ),
        (
            Sha256,
            s300(),
            "7728ae2f2c36e2aaafbe79ca14c87ae2f89e7c88c4390ecbbf82dce88706958d",
        ),
        (
            Sha512,
            e(),
            "cf83e1357eefb8bdf1542850d66d8007d620e4050b5715dc83f4a921d36ce9ce47d0d13c5d85f2b0ff8318d2877eec2f63b931bd47417a81a538327af927da3e",
        ),
        (
            Sha512,
            abc(),
            "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f",
        ),
        (
            Sha512,
            s300(),
            "f1dca2eb677b303265b0b9baff0e061202818f35c1470a69bbaa9bb66025e948d90e565e69642506c6213aef3cf9e929357a59da263deb34d1236dbdcda279b3",
        ),
        // SHA-3
        (
            Sha3_256,
            e(),
            "a7ffc6f8bf1ed76651c14756a061d662f580ff4de43b49fa82d80a4b80f8434a",
        ),
        (
            Sha3_256,
            abc(),
            "3a985da74fe225b2045c172d6bd390bd855f086e3e9d525b46bfe24511431532",
        ),
        (
            Sha3_256,
            s300(),
            "815c06bbeb8520ce61add33a5f47bc558bf00e6361a5640c972d5d4634c58101",
        ),
        (
            Sha3_512,
            e(),
            "a69f73cca23a9ac5c8b567dc185a756e97c982164fe25859e0d1dcc1475c80a615b2123af1f5f94c11e3e9402c3ac558f500199d95b6d3e301758586281dcd26",
        ),
        (
            Sha3_512,
            abc(),
            "b751850b1a57168a5693cd924b6b096e08f621827444f70d884f5d0240d2712e10e116e9192af3c91a7ec57647e3934057340b4cf408d5a56592f8274eec53f0",
        ),
        (
            Sha3_512,
            s300(),
            "fa288fe9f54b8301e3012051fb1b275fd3f278a281ef149bb878fd322a647d3f51dc24908905550ed4883870c94f8d297f0690f8661b14d8222e9a46eebcbdf6",
        ),
        (
            Shake128,
            e(),
            "7f9c2ba4e88f827d616045507605853ed73b8093f6efbc88eb1a6eacfa66ef26",
        ),
        (
            Shake128,
            abc(),
            "5881092dd818bf5cf8a3ddb793fbcba74097d5c526a6d35f97b83351940f2cc8",
        ),
        (
            Shake128,
            s300(),
            "acbf138b9ceb3b4f0b2a78bf886f2f2b286af964f200f8784af97e6db5885558",
        ),
        (
            Shake256,
            e(),
            "46b9dd2b0ba88d13233b3feb743eeb243fcd52ea62b81b82b50c27646ed5762fd75dc4ddd8c0f200cb05019d67b592f6fc821c49479ab48640292eacb3b7c4be",
        ),
        (
            Shake256,
            abc(),
            "483366601360a8771c6863080cc4114d8db44530f8f1e1ee4f94ea37e78b5739d5a15bef186a5386c75744c0527e1faa9f8726e462a12a4feb06bd8801e751e4",
        ),
        (
            Shake256,
            s300(),
            "bced6f4208dce0e6bc155ae057d0589bbfa798b46c7866d107e8d14aee3a46e9a292d82d60f77802cadfa9a46c8142a7268863fbb6f64007d6e9fd44334f0ece",
        ),
        // BLAKE2
        (
            Blake2b,
            e(),
            "786a02f742015903c6c6fd852552d272912f4740e15847618a86e217f71f5419d25e1031afee585313896444934eb04b903a685b1448b755d56f701afe9be2ce",
        ),
        (
            Blake2b,
            abc(),
            "ba80a53f981c4d0d6a2797b69f12f6e94c212f14685ac4b74b12bb6fdbffa2d17d87c5392aab792dc252d5de4533cc9518d38aa8dbf1925ab92386edd4009923",
        ),
        (
            Blake2b,
            s300(),
            "d9cf5983dc6b34c0fa1f0226926855ad3eccd2bcdcd8f8053b9a80664d33b5afcc32fd21c70ea14f4ef50ca97c3203c4d1803159f0e01bb6cb1d1c83db52b63c",
        ),
        (
            Blake2s,
            e(),
            "69217a3079908094e11121d042354a7c1f55b6482ca1a51e1b250dfd1ed0eef9",
        ),
        (
            Blake2s,
            abc(),
            "508c5e8c327c14e2e1a72ba34eeb452f37458b209ed63a294d999b4c86675982",
        ),
        (
            Blake2s,
            s300(),
            "0d273350275ecbbb6d5631973856f57ff39f6d2284b81c3a3e1df16fb5e9711a",
        ),
        // BLAKE3
        (
            Blake3,
            e(),
            "af1349b9f5f9a1a6a0404dea36dcc9499bcb25c9adc112b7cc9a93cae41f3262",
        ),
        (
            Blake3,
            abc(),
            "6437b3ac38465133ffb63b75273a8db548c558465d79db03fd359c6cd5bd9d85",
        ),
        (
            Blake3,
            seq(1025, 251),
            "d00278ae47eb27b34faecf67b4fe263f82d5412916c1ffd97c8cb7fb814b8444",
        ),
        // KISA LSH
        (
            Lsh256,
            e(),
            "f3cd416a03818217726cb47f4e4d2881c9c29fd445c18b66fb19dea1a81007c1",
        ),
        (
            Lsh256,
            abc(),
            "5fbf365daea5446a7053c52b57404d77a07a5f48a1f7c1963a0898ba1b714741",
        ),
        (
            Lsh256,
            vec![0u8; 384],
            "242c96d54d672959339a977fe543cb07a856a50d9f3bce264746a03dda7021e7",
        ),
        (
            Lsh512,
            e(),
            "118a2ff2a99e3b2134125e2baf20ebe3bdd034d5a69b29c22fc4995063340b46697801d7f7fb0070568f78e8ed514215fc70af27d6f27b01aa8a1da72b14ce7c",
        ),
        (
            Lsh512,
            abc(),
            "a3d93cfe60dc1aacdd3bd4bef0a6985381a396c7d49d9fd177795697c3535208b5c57224bef21084d42083e95a4bd8eb33e869812b65031c428819a1e7ce596d",
        ),
        (
            Lsh512,
            vec![0u8; 384],
            "6ef663ada101db2f950f02992945cdb3d82b347d18bd703f174cbaa003da939cbba12bb7ccb18326e577324152d311cb2a74976407c72bc7db91158cd69fbea6",
        ),
        // SM3
        (
            Sm3,
            e(),
            "1ab21d8355cfa17f8e61194831e81a8f22bec8c728fefb747ed035eb5082aa2b",
        ),
        (
            Sm3,
            abc(),
            "66c7f0f462eeedd9d1f2d46bdc10e4e24167c4875cf2f7a2297da02b8f4ba8e0",
        ),
        (
            Sm3,
            b"abcd".repeat(16),
            "debe9ff92275b8a138604889c18e5a4d6fdb70e5387e5765293dcba39c0c5732",
        ),
        (
            Sm3,
            s300(),
            "11f3940f10ce70ef1f7bd8032b0a728b1124e52ce78c048f1090367776feb2e4",
        ),
        // Streebog
        (
            Streebog256,
            e(),
            "3f539a213e97c802cc229d474c6aa32a825a360b2a933a949fd925208d9ce1bb",
        ),
        (
            Streebog256,
            abc(),
            "4e2919cf137ed41ec4fb6270c61826cc4fffb660341e0af3688cd0626d23b481",
        ), // regression
        (
            Streebog256,
            rfc6986_m1(),
            "9d151eefd8590b89daa6ba6cb74af9275dd051026bb149a452fd84e5e57b5500",
        ),
        (
            Streebog256,
            rfc6986_m2(),
            "9dd2fe4e90409e5da87f53976d7405b0c0cac628fc669a741d50063c557e8f50",
        ),
        (
            Streebog256,
            s300(),
            "f8897ff5b09ea753de486f66b925aa2227d6a3695eec8c62602389ea8033ecfb",
        ), // regression
        (
            Streebog512,
            e(),
            "8e945da209aa869f0455928529bcae4679e9873ab707b55315f56ceb98bef0a7362f715528356ee83cda5f2aac4c6ad2ba3a715c1bcd81cb8e9f90bf4c1c1a8a",
        ),
        (
            Streebog512,
            abc(),
            "28156e28317da7c98f4fe2bed6b542d0dab85bb224445fcedaf75d46e26d7eb8d5997f3e0915dd6b7f0aab08d9c8beb0d8c64bae2ab8b3c8c6bc53b3bf0db728",
        ), // regression
        (
            Streebog512,
            rfc6986_m1(),
            "1b54d01a4af5b9d5cc3d86d68d285462b19abc2475222f35c085122be4ba1ffa00ad30f8767b3a82384c6574f024c311e2a481332b08ef7f41797891c1646f48",
        ),
        (
            Streebog512,
            rfc6986_m2(),
            "1e88e62226bfca6f9994f1f2d51569e0daf8475a3b0fe61a5300eee46d961376035fe83549ada2b8620fcd7c496ce5b33f0cb9dddc2b6460143b03dabac9fb28",
        ),
        (
            Streebog512,
            s300(),
            "cfa19f54d8cb77189514d4a1ed0313bca503adb25212c00075c4c2b37154dd1b6f3e1c9d997605b128c484b1082bae2d00590f51298ba3ce5d5b78dd52e10633",
        ), // regression
        // Ascon-Hash256 (NIST SP 800-232)
        (
            AsconHash,
            e(),
            "0b3be5850f2f6b98caf29f8fdea89b64a1fa70aa249b8f839bd53baa304d92b2",
        ),
        (
            AsconHash,
            abc(),
            "45aa03431c3c829b3b066f33e844b0cc4d20a45af92d3dcfdf34f40fc20935cf",
        ), // regression
        (
            AsconHash,
            vec![0x00, 0x01],
            "6115e7c9c4081c2797fc8fe1bc57a836afa1c5381e556dd583860ca2dfb48dd2",
        ),
        (
            AsconHash,
            s300(),
            "e9d5d1bc7eea49bd2d165b3587d004cd2b85d207ba19daff960bf5d175ddc1e2",
        ),
        (
            AsconHash,
            seq(1024, 256),
            "48140032bb7df2e2b5c95d403c9ab69b4bc00453980bf85f15a84cae2b09a0e9",
        ),
        // Legacy
        (Md5, e(), "d41d8cd98f00b204e9800998ecf8427e"),
        (Md5, abc(), "900150983cd24fb0d6963f7d28e17f72"),
        (Md5, s300(), "17b3839204f7b81a93eb2718b1379e6f"),
        (Sha1, e(), "da39a3ee5e6b4b0d3255bfef95601890afd80709"),
        (Sha1, abc(), "a9993e364706816aba3e25717850c26c9cd0d89d"),
        (Sha1, s300(), "bf77ecf143ceb21f1676c34b8d89c8bb3c43cc4e"),
    ]
}

/// A reader that hands out data in small, irregular pieces.
struct Trickle<'a> {
    data: &'a [u8],
    step: usize,
}

impl Read for Trickle<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.step = self.step % 13 + 1;
        let n = self.step.min(buf.len()).min(self.data.len());
        buf[..n].copy_from_slice(&self.data[..n]);
        self.data = &self.data[n..];
        Ok(n)
    }
}

#[test]
fn every_algorithm_has_empty_abc_and_multiblock_vectors() {
    let v = vectors();
    for algo in Algorithm::ALL {
        let msgs: Vec<&Vec<u8>> = v
            .iter()
            .filter(|(a, ..)| *a == algo)
            .map(|(_, m, _)| m)
            .collect();
        assert!(msgs.iter().any(|m| m.is_empty()), "{algo}: no empty vector");
        assert!(
            msgs.iter().any(|m| m.as_slice() == b"abc"),
            "{algo}: no abc vector"
        );
        assert!(
            msgs.iter().any(|m| m.len() > 256),
            "{algo}: no multi-block vector"
        );
    }
}

#[test]
fn one_shot_known_answers() {
    for (algo, msg, expected) in vectors() {
        assert_eq!(
            digest_hex(algo, None, &msg),
            expected,
            "{algo} on {} bytes",
            msg.len()
        );
        assert_eq!(
            hex::decode(expected).unwrap().len(),
            algo.default_output_len()
        );
    }
}

#[test]
fn streaming_known_answers_with_irregular_chunks() {
    for (algo, msg, expected) in vectors() {
        let out = hash_reader(
            Trickle {
                data: &msg,
                step: 0,
            },
            &[algo],
            None,
        )
        .unwrap();
        assert_eq!(out.size, msg.len() as u64);
        assert_eq!(out.digests, vec![(algo, expected.to_string())], "{algo}");
    }
}

#[test]
fn parallel_pipeline_matches_vectors_for_all_algorithms() {
    // Every algorithm at once through the multi-threaded single-pass pipeline.
    let msg = seq(300, 256);
    let out = hash_reader(
        Trickle {
            data: &msg,
            step: 0,
        },
        &Algorithm::ALL,
        None,
    )
    .unwrap();
    assert_eq!(out.size, 300);
    assert_eq!(out.digests.len(), 17);
    for (algo, hex) in out.digests {
        assert_eq!(hex, digest_hex(algo, None, &msg), "{algo}");
    }
}

#[test]
fn large_input_spanning_many_read_chunks() {
    // > 2 read buffers, length not a multiple of any block size.
    let msg = seq(2 * crate::hasher::CHUNK_SIZE + 12_345, 251);
    let out = hash_reader(msg.as_slice(), &Algorithm::ALL, Some(40)).unwrap();
    for (algo, hex) in out.digests {
        let mut h = crate::hasher::new_hasher(algo, Some(40));
        msg.chunks(1000).for_each(|c| h.update(c));
        assert_eq!(hex, h.finalize_hex(), "{algo}");
    }
}

#[test]
fn xof_output_lengths() {
    // BLAKE3 official extended output (131 bytes) for input length 1025.
    assert_eq!(
        digest_hex(Blake3, Some(131), &seq(1025, 251)),
        "d00278ae47eb27b34faecf67b4fe263f82d5412916c1ffd97c8cb7fb814b8444f4c4a22b4b399155358a994e52bf255de60035742ec71bd08ac275a1b51cc6bfe332b0ef84b409108cda080e6269ed4b3e2c3f7d722aa4cdc98d16deb554e5627be8f955c98e1d5f9565a9194cad0c4285f93700062d9595adb992ae68ff12800ab67a"
    );
    // SHAKE128("abc") with 100 bytes of output (OpenSSL cross-check).
    assert_eq!(
        digest_hex(Shake128, Some(100), b"abc"),
        "5881092dd818bf5cf8a3ddb793fbcba74097d5c526a6d35f97b83351940f2cc844c50af32acd3f2cdd066568706f509bc1bdde58295dae3f891a9a0fca5783789a41f8611214ce612394df286a62d1a2252aa94db9c538956c717dc2bed4f232a0294c85"
    );
    assert_eq!(digest_hex(Shake256, Some(16), b"").len(), 32);
    // --xof-len does not affect fixed-length algorithms.
    assert_eq!(digest_hex(Sha256, Some(7), b"").len(), 64);
}

#[test]
fn multi_hasher_push_api_matches_vectors() {
    // Push-style API used by the WebAssembly bindings.
    let msg = seq(300, 256);
    let mut h = crate::hasher::MultiHasher::new(&Algorithm::ALL, None);
    msg.chunks(37).for_each(|c| h.update(c));
    let out = h.finalize();
    assert_eq!(out.size, 300);
    for (algo, hex) in &out.digests {
        assert_eq!(hex, &digest_hex(*algo, None, &msg), "{algo}");
    }
    let json: serde_json::Value =
        serde_json::from_str(&crate::output::render_json_digests(&out)).unwrap();
    assert_eq!(json["size"], 300);
    assert_eq!(json["hashes"].as_object().unwrap().len(), 17);
    let algos: serde_json::Value =
        serde_json::from_str(&crate::output::render_algorithms_json()).unwrap();
    assert_eq!(algos.as_array().unwrap().len(), 17);
}
