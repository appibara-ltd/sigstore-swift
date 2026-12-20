import Crypto
import Foundation
import Sigstore
import Testing
import X509

/// Mirrors sigstore-go `pkg/tlog` `TestVerifySET` (v1.4.2, #724): the SET is
/// verified with the log's key type and `SignatureHashFunc`, not always
/// ECDSA over SHA-256. Go's ML-DSA-44 case is omitted: SigstoreMLDSA is
/// verify-only, so these tests cannot sign with it.
struct VerifySETTests {
    private static let logID = Data("test-rekor-log-id".utf8)
    private static let integratedTime: Int64 = 1_700_000_000
    private static let logIndex: Int64 = 42

    private struct Signer {
        let publicKey: Certificate.PublicKey
        let hash: HashFunc
        let sign: (Data) throws -> Data
    }

    private static func p256() -> Signer {
        let k = P256.Signing.PrivateKey()
        return Signer(publicKey: Certificate.PublicKey(k.publicKey), hash: .sha256) {
            try k.signature(for: SHA256.hash(data: $0)).derRepresentation
        }
    }

    private static func p384() -> Signer {
        let k = P384.Signing.PrivateKey()
        return Signer(publicKey: Certificate.PublicKey(k.publicKey), hash: .sha384) {
            try k.signature(for: SHA384.hash(data: $0)).derRepresentation
        }
    }

    private static func ed25519() -> Signer {
        let k = Curve25519.Signing.PrivateKey()
        return Signer(publicKey: Certificate.PublicKey(k.publicKey), hash: .sha512) {
            try k.signature(for: $0)
        }
    }

    /// A Rekor v1 entry from the provenance fixture, re-signed by `signer`.
    private static func entry(
        signedBy sign: (Data) throws -> Data, integratedTime signedTime: Int64 = integratedTime
    ) throws -> Entry {
        var tle = try #require(try Fixtures.provenanceBundle().tlogEntries().first).transparencyLogEntry
        tle.logID.keyID = logID
        tle.logIndex = logIndex
        tle.integratedTime = integratedTime
        tle.clearInclusionProof()
        // RFC 8785 canonical RekorPayload: sorted keys, no escaping needed.
        let payload =
            "{\"body\":\"\(tle.canonicalizedBody.base64EncodedString())\","
            + "\"integratedTime\":\(signedTime),"
            + "\"logID\":\"\(Hex.encode(logID))\","
            + "\"logIndex\":\(logIndex)}"
        tle.inclusionPromise.signedEntryTimestamp = try sign(Data(payload.utf8))
        return try parseTransparencyLogEntry(tle)
    }

    private static func verifiers(_ key: Certificate.PublicKey, hash: HashFunc) -> [String: TransparencyLog] {
        let t = Date(timeIntervalSince1970: TimeInterval(integratedTime))
        return [
            Hex.encode(logID): TransparencyLog(
                baseURL: "", id: logID,
                validityPeriodStart: t.addingTimeInterval(-3600),
                validityPeriodEnd: t.addingTimeInterval(3600),
                hashFunc: .sha256, publicKey: .x509(key), signatureHashFunc: hash)
        ]
    }

    @Test(arguments: ["ECDSA_P256_SHA_256", "ECDSA_P384_SHA_384", "ED25519"])
    func verifiesWithLogKeyAndHash(_ name: String) throws {
        let s = name == "ECDSA_P256_SHA_256" ? Self.p256() : name == "ECDSA_P384_SHA_384" ? Self.p384() : Self.ed25519()
        let entry = try Self.entry(signedBy: s.sign)
        try verifySET(entry, verifiers: Self.verifiers(s.publicKey, hash: s.hash))
    }

    /// A P-384 SET signed over SHA-256 does not verify against a log whose
    /// signature hash is SHA-384.
    @Test func wrongHashFails() throws {
        let k = P384.Signing.PrivateKey()
        let entry = try Self.entry { try k.signature(for: SHA256.hash(data: $0)).derRepresentation }
        #expect(throws: (any Error).self) {
            try verifySET(entry, verifiers: Self.verifiers(Certificate.PublicKey(k.publicKey), hash: .sha384))
        }
    }

    @Test func otherKeyFails() throws {
        let entry = try Self.entry(signedBy: Self.p384().sign)
        #expect(throws: (any Error).self) {
            try verifySET(entry, verifiers: Self.verifiers(Self.p384().publicKey, hash: .sha384))
        }
    }

    @Test func tamperedPayloadFails() throws {
        let s = Self.p384()
        let entry = try Self.entry(signedBy: s.sign, integratedTime: Self.integratedTime + 1)
        #expect(throws: (any Error).self) {
            try verifySET(entry, verifiers: Self.verifiers(s.publicKey, hash: s.hash))
        }
    }
}

/// Mirrors rekor v1.6.6 `TestSignedNoteVerifyP384` / `P521` (#3124): a
/// Rekor v1 signed note is verified with the verifier's hash.
struct SignedNoteHashTests {
    /// "signed note\n" signed by `sign` as rekor `SignedNote.Sign` would.
    private static func note(
        _ text: String, key: Certificate.PublicKey, sign: (Data) throws -> Data
    ) throws -> SignedNote {
        let hint = Array(SHA256.hash(data: SigstorePublicKey.x509(key).pkixBytes).prefix(4))
        let sig = Data(hint) + (try sign(Data(text.utf8)))
        return try SignedNote(text: text + "\n\u{2014} someone \(sig.base64EncodedString())\n")
    }

    @Test func p384WithSHA384() throws {
        let k = P384.Signing.PrivateKey()
        let pub = Certificate.PublicKey(k.publicKey)
        var sn = try Self.note("signed note\n", key: pub) {
            try k.signature(for: SHA384.hash(data: $0)).derRepresentation
        }
        let verifier = try SignatureVerifier(publicKey: pub, hashFunction: .sha384)
        #expect(sn.verify(verifier))
        sn.note = "modified note\n"
        #expect(!sn.verify(verifier))
    }

    @Test func p521WithSHA512() throws {
        let k = P521.Signing.PrivateKey()
        let pub = Certificate.PublicKey(k.publicKey)
        var sn = try Self.note("signed note\n", key: pub) {
            try k.signature(for: SHA512.hash(data: $0)).derRepresentation
        }
        let verifier = try SignatureVerifier(publicKey: pub, hashFunction: .sha512)
        #expect(sn.verify(verifier))
        sn.note = "modified note\n"
        #expect(!sn.verify(verifier))
    }

    /// A signature over SHA-256 no longer verifies with a SHA-384 verifier.
    @Test func p384WithSHA256Fails() throws {
        let k = P384.Signing.PrivateKey()
        let pub = Certificate.PublicKey(k.publicKey)
        let sn = try Self.note("signed note\n", key: pub) {
            try k.signature(for: SHA256.hash(data: $0)).derRepresentation
        }
        #expect(!sn.verify(try SignatureVerifier(publicKey: pub, hashFunction: .sha384)))
    }
}
