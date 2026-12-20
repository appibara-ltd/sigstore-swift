// Port of sigstore-go pkg/tlog/entry.go (Rekor v1 and Rekor v2 entries).

import Foundation
import SigstoreCommon
import SwiftProtobuf
import SigstoreProtobufSpecs
import SigstoreRoot
import X509

/// Mirrors `tlog.ErrNilValue`.
public struct NilValueError: Error, CustomStringConvertible, Sendable {
    /// The error message, matching Go's `ErrNilValue` text.
    public var description: String { "validation error: nil value in transaction log entry" }
}

/// Key material recorded in a log entry (Go returns `any`: either an
/// `*x509.Certificate` or a `crypto.PublicKey`).
public enum EntryPublicKey: Sendable {
    case certificate(Certificate)
    case publicKey(SigstorePublicKey)
}

/// Decoded Rekor v1 entry bodies sigstore-go accepts (`ValidateEntry`).
public enum RekorV1Entry: Sendable {
    case dsseV001(DSSEV001)
    case hashedRekordV001(HashedRekordV001)
    case intotoV002(IntotoV002)
}

/// Mirrors `tlog.Entry`.
public struct Entry: Sendable {
    /// The entry kind from the body (e.g. `hashedrekord`, `dsse`, `intoto`).
    public let kind: String
    /// The entry API version from the body (e.g. `0.0.1`, `0.0.2`).
    public let version: String
    /// The decoded Rekor v1 body, or `nil` for a Rekor v2 entry.
    public let rekorV1Entry: RekorV1Entry?
    /// Rekor v2 (rekor-tiles) body; only hashedrekord 0.0.2 is accepted.
    public let rekorV2Entry: Dev_Sigstore_Rekor_V2_Entry?
    let signedEntryTimestamp: Data?
    /// The protobuf transparency log entry this entry was built from.
    public let transparencyLogEntry: Dev_Sigstore_Rekor_V1_TransparencyLogEntry

    init(tle: Dev_Sigstore_Rekor_V1_TransparencyLogEntry) throws {
        let body = tle.canonicalizedBody
        if let v2 = unmarshalRekorV2Entry(body) {
            self.kind = v2.kind
            self.version = v2.apiVersion
            self.rekorV1Entry = nil
            self.rekorV2Entry = v2
        } else {
            let parsed = try RekorV1Body.parse(body)
            self.kind = parsed.kind
            self.version = parsed.apiVersion
            self.rekorV1Entry = parsed.entry
            self.rekorV2Entry = nil
        }
        if tle.hasInclusionPromise, !tle.inclusionPromise.signedEntryTimestamp.isEmpty {
            self.signedEntryTimestamp = tle.inclusionPromise.signedEntryTimestamp
        } else {
            self.signedEntryTimestamp = nil
        }
        self.transparencyLogEntry = tle
    }

    /// Unix integrated time, or nil when unset (Go returns the zero `time.Time`).
    public var integratedTime: Date? {
        let t = transparencyLogEntry.integratedTime
        return t == 0 ? nil : Date(timeIntervalSince1970: TimeInterval(t))
    }

    /// Mirrors `Entry.Signature`. Empty on decode failure, as in Go.
    public var signature: Data {
        switch rekorV1Entry {
        case .dsseV001(let e): return Base64.decode(e.signatures[0].signature) ?? Data()
        case .hashedRekordV001(let e): return e.signatureContent
        case .intotoV002(let e):
            // Go: base64.StdEncoding.DecodeString(string(sig)); empty on failure.
            return String(data: e.signatures[0].sig, encoding: .utf8).flatMap(Base64.decode) ?? Data()
        case nil:
            if case .hashedRekordV002(let e) = rekorV2Entry?.spec.spec { return e.signature.content }
            return Data()
        }
    }

    /// Mirrors `Entry.PublicKey`: the PEM certificate or public key in the body.
    public var publicKey: EntryPublicKey? {
        let der: [UInt8]
        switch rekorV1Entry {
        case .dsseV001(let e): guard let d = PEM.firstBlockDER(e.signatures[0].verifierPEM) else { return nil }; der = d
        case .hashedRekordV001(let e): guard let d = PEM.firstBlockDER(e.publicKeyPEM) else { return nil }; der = d
        case .intotoV002(let e): guard let d = PEM.firstBlockDER(e.signatures[0].publicKeyPEM) else { return nil }; der = d
        case nil:
            guard case .hashedRekordV002(let e) = rekorV2Entry?.spec.spec else { return nil }
            switch e.signature.verifier.verifier {
            case .publicKey(let k): der = Array(k.rawBytes)
            case .x509Certificate(let c): der = Array(c.rawBytes)
            case nil: return nil
            }
        }
        if let cert = try? Certificate(derEncoded: der) {
            return .certificate(cert)
        }
        if let key = try? SigstorePublicKey(spki: der) {
            return .publicKey(key)
        }
        return nil
    }

    /// Raw log key ID bytes (Go returns them as a `string`).
    public var logKeyID: Data { transparencyLogEntry.logID.keyID }

    /// The entry's index in the log (Go `Entry.LogIndex`).
    public var logIndex: Int64 { transparencyLogEntry.logIndex }

    /// Base64 of the canonicalized body (Go `Entry.Body`).
    public var body: String { Base64.encode(transparencyLogEntry.canonicalizedBody) }

    /// Whether the entry carries a non-empty signed entry timestamp (inclusion
    /// promise). Mirrors Go `Entry.HasInclusionPromise`.
    public var hasInclusionPromise: Bool { signedEntryTimestamp != nil }

    /// Whether the entry carries an inclusion proof. Mirrors Go
    /// `Entry.HasInclusionProof`.
    public var hasInclusionProof: Bool { transparencyLogEntry.hasInclusionProof }

    /// Whether the body is a Rekor v2 entry (``rekorV2Entry`` is set).
    public var isRekorV2: Bool { rekorV2Entry != nil }

    /// Mirrors `Entry.GetHashedRekordDigest`. For Rekor v2 the algorithm is
    /// the protobuf enum name (e.g. `SHA2_256`), as Go's `String()`.
    public func hashedRekordDigest() -> (digest: [UInt8], algorithm: String)? {
        if case .hashedRekordV001(let e) = rekorV1Entry {
            guard let bytes = Hex.decode(e.dataHashValue) else { return nil }
            return (bytes, e.dataHashAlgorithm)
        }
        if case .hashedRekordV002(let e) = rekorV2Entry?.spec.spec, e.hasData {
            return (Array(e.data.digest), protoName(e.data.algorithm))
        }
        return nil
    }

    /// Mirrors `Entry.GetDssePayloadHash`.
    public func dssePayloadHash() -> [UInt8]? {
        switch rekorV1Entry {
        case .dsseV001(let e):
            guard let v = e.payloadHashValue else { return nil }
            return Hex.decode(v)
        case .intotoV002(let e):
            guard let v = e.payloadHashValue else { return nil }
            return Hex.decode(v)
        default:
            return nil
        }
    }
}

/// Mirrors `ParseTransparencyLogEntry`.
public func parseTransparencyLogEntry(_ tle: Dev_Sigstore_Rekor_V1_TransparencyLogEntry) throws -> Entry {
    if tle.canonicalizedBody.isEmpty || tle.logIndex < 0 || !tle.hasLogID || tle.logID.keyID.isEmpty
        || !tle.hasKindVersion
    {
        throw NilValueError()
    }
    if tle.hasInclusionProof {
        guard tle.inclusionProof.hasCheckpoint else {
            throw SigstoreError("inclusion proof missing required checkpoint")
        }
        guard !tle.inclusionProof.checkpoint.envelope.isEmpty else {
            throw SigstoreError("inclusion proof checkpoint empty")
        }
    }
    let entry: Entry
    do {
        entry = try Entry(tle: tle)
    } catch {
        throw SigstoreError("entry body is not a recognizable Rekor v1 or Rekor v2 type", underlying: error)
    }
    if entry.kind != tle.kindVersion.kind || entry.version != tle.kindVersion.version {
        throw SigstoreError(
            "kind and version mismatch: \(entry.kind)/\(entry.version) != \(tle.kindVersion.kind)/\(tle.kindVersion.version)"
        )
    }
    return entry
}

/// Mirrors `ValidateEntry`. Rekor v1 structural validation happens while
/// decoding the body (see `RekorV1Body`); Rekor v2 hashedrekord 0.0.2 is
/// checked here (`validateHashedRekordV002Entry`).
public func validateEntry(_ entry: Entry) throws {
    if entry.rekorV1Entry != nil { return }
    guard let v2 = entry.rekorV2Entry else {
        throw SigstoreError("unsupported entry type: \(entry.kind)/\(entry.version)")
    }
    switch v2.spec.spec {
    case .hashedRekordV002(let hr):
        try validateHashedRekordV002Entry(hr)
    default:
        throw SigstoreError("unsupported rekor v2 entry type")
    }
}

/// Mirrors `validateHashedRekordV002Entry` and rekor-tiles
/// `types/verifier.Validate`.
func validateHashedRekordV002Entry(_ hr: Dev_Sigstore_Rekor_V2_HashedRekordLogEntryV002) throws {
    guard hr.hasSignature, !hr.signature.content.isEmpty else { throw SigstoreError("missing signature") }
    guard hr.signature.hasVerifier else { throw SigstoreError("missing verifier") }
    guard hr.hasData else { throw SigstoreError("missing digest") }
    switch hr.signature.verifier.verifier {
    case .publicKey(let k):
        guard !k.rawBytes.isEmpty else { throw SigstoreError("missing public key raw bytes") }
    case .x509Certificate(let c):
        guard !c.rawBytes.isEmpty else { throw SigstoreError("missing X.509 certificate raw bytes") }
    case nil:
        throw SigstoreError("missing signature public key or X.509 certificate")
    }
}

/// Mirrors `unmarshalRekorV2Entry`: strict protojson (unknown fields
/// rejected), hashedrekord with apiVersion 0.0.2 only. Returns nil for
/// anything else so the caller falls back to Rekor v1.
func unmarshalRekorV2Entry(_ body: Data) -> Dev_Sigstore_Rekor_V2_Entry? {
    guard let normalized = try? ProtoJSON.normalizeBytesFields(body),
        let entry = try? Dev_Sigstore_Rekor_V2_Entry(jsonUTF8Data: normalized)
    else { return nil }
    guard case .hashedRekordV002 = entry.spec.spec, entry.apiVersion == "0.0.2" else { return nil }
    return entry
}

/// Go's `HashAlgorithm.String()`: the protobuf enum value name.
func protoName(_ alg: Dev_Sigstore_Common_V1_HashAlgorithm) -> String {
    switch alg {
    case .unspecified: return "HASH_ALGORITHM_UNSPECIFIED"
    case .sha2256: return "SHA2_256"
    case .sha2384: return "SHA2_384"
    case .sha2512: return "SHA2_512"
    case .sha3256: return "SHA3_256"
    case .sha3384: return "SHA3_384"
    case .UNRECOGNIZED(let n): return "\(n)"
    }
}

/// Mirrors `tlog.RekorPayload` (the SET signed payload).
struct RekorPayload {
    var body: String
    var integratedTime: Int64
    var logIndex: Int64
    var logID: String

    /// RFC 8785 (JCS) canonical JSON. Keys are sorted; all values are either
    /// integers or base64/hex strings, which need no escaping.
    func canonicalJSON() -> Data {
        var s = "{"
        s += "\"body\":\"\(body)\","
        s += "\"integratedTime\":\(integratedTime),"
        s += "\"logID\":\"\(logID)\","
        s += "\"logIndex\":\(logIndex)"
        s += "}"
        return Data(s.utf8)
    }
}

/// Mirrors `VerifySET`: verifies the inclusion promise (SignedEntryTimestamp).
public func verifySET(_ entry: Entry, verifiers: [String: TransparencyLog]) throws {
    guard entry.rekorV1Entry != nil else {
        throw SigstoreError("can only verify SET for Rekor v1 entry")
    }
    let logIDHex = Hex.encode(entry.logKeyID)
    let payload = RekorPayload(
        body: entry.body,
        integratedTime: entry.transparencyLogEntry.integratedTime,
        logIndex: entry.logIndex,
        logID: logIDHex
    )
    guard let tlog = verifiers[logIDHex] else {
        throw SigstoreError("rekor log public key not found for payload")
    }
    guard let start = tlog.validityPeriodStart else {
        throw SigstoreError("rekor validity period start time not set")
    }
    let integrated = entry.integratedTime ?? Date(timeIntervalSince1970: 0)
    if start > integrated || (tlog.validityPeriodEnd.map { $0 < integrated } ?? false) {
        throw SigstoreError("rekor log public key not valid at payload integrated time")
    }
    // Go (v1.4.2, #724): signature.LoadVerifier(key, SignatureHashFunc), so
    // the SET is verified with the log's own key type and hash.
    let verifier: SignatureVerifier
    do {
        verifier = try SignatureVerifier(publicKey: tlog.publicKey, hashFunction: tlog.signatureHashFunc)
    } catch {
        throw SigstoreError("loading verifier", underlying: error)
    }
    guard let set = entry.signedEntryTimestamp,
        verifier.verify(signature: set, message: payload.canonicalJSON())
    else {
        throw SigstoreError("unable to verify SET")
    }
}

/// Mirrors `VerifyInclusion` (Rekor v1): verifies the Merkle inclusion proof
/// and the checkpoint signature, and that the checkpoint root hash matches.
public func verifyInclusion(_ entry: Entry, verifier: SignatureVerifier) throws {
    let tle = entry.transparencyLogEntry
    guard tle.hasInclusionProof else { throw SigstoreError("inclusion proof not provided") }
    let proof = tle.inclusionProof

    // rekor pkg/verify.VerifyInclusion
    guard proof.logIndex >= 0, proof.treeSize >= 0 else {
        throw SigstoreError("invalid inclusion proof index or tree size")
    }
    let leafHash = Merkle.hashLeaf(tle.canonicalizedBody)
    try Merkle.verifyInclusion(
        index: UInt64(proof.logIndex),
        size: UInt64(proof.treeSize),
        leafHash: leafHash,
        proof: proof.hashes.map { Array($0) },
        root: Array(proof.rootHash)
    )

    // rekor pkg/verify.VerifyCheckpointSignature
    let sth: SignedCheckpoint
    do {
        sth = try SignedCheckpoint(text: proof.checkpoint.envelope)
    } catch {
        throw SigstoreError("unmarshalling log entry checkpoint to SignedCheckpoint", underlying: error)
    }
    guard sth.signedNote.verify(verifier) else {
        throw SigstoreError("signature on checkpoint did not verify")
    }
    guard Array(proof.rootHash) == sth.checkpoint.hash else {
        throw SigstoreError(
            "proof root hash does not match signed tree head, expected \(Hex.encode(proof.rootHash)) got \(Hex.encode(sth.checkpoint.hash))"
        )
    }
}

enum PEM {
    /// Decodes the first PEM block (Go `pem.Decode`), returning its DER bytes.
    static func firstBlockDER(_ data: Data) -> [UInt8]? {
        guard let text = String(data: data, encoding: .utf8) else { return nil }
        let lines = text.split(omittingEmptySubsequences: false, whereSeparator: \.isNewline)
        var inBlock = false
        var b64 = ""
        for raw in lines {
            let line = raw.trimmingCharacters(in: .whitespaces)
            if !inBlock {
                if line.hasPrefix("-----BEGIN "), line.hasSuffix("-----") { inBlock = true }
                continue
            }
            if line.hasPrefix("-----END ") { return Base64.decode(b64).map(Array.init) }
            b64 += line
        }
        return nil
    }
}
