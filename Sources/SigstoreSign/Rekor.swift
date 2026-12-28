// Port of sigstore-go v1.4.1 pkg/sign/transparency.go (the Rekor client),
// with the parts of rekor v1.6.1 it calls: the hashedrekord and dsse
// v0.0.1 `CreateFromArtifactProperties` (proposed entries and their
// client-side checks), `tle.GenerateTransparencyLogEntry`, and the
// rekor-tiles v2.4.2 write client.

import Crypto
import Foundation
import SigstoreCommon
import SigstoreProtobufSpecs
import SigstoreTLog
import SwiftProtobuf
import X509
import _CryptoExtras

#if canImport(FoundationNetworking)
import FoundationNetworking
#endif

/// Mirrors `sign.RekorAPIVersions`.
public let rekorAPIVersions: [UInt32] = [1, 2]

/// Mirrors `sign.RekorOptions`.
public struct RekorOptions: Sendable {
    /// URL of the Rekor instance.
    public var baseURL: String
    /// Rekor v1 request timeout in seconds: zero means 30 s, a negative
    /// value no timeout. Rekor v2 requests always time out after 30 s, as
    /// sigstore-go does not pass the option to the rekor-tiles client.
    public var timeout: TimeInterval
    /// Rekor v1 retries on transient failures; zero disables retrying.
    /// Rekor v2 requests are not retried (as in sigstore-go).
    public var retries: UInt
    /// The Rekor API version, 1 or 2; zero means 1.
    public var version: UInt32
    /// Optional User-Agent prefix; "sigstore-swift" is always appended.
    public var userAgent: String
    /// Optional base transport; defaults to ``URLSessionTransport``.
    public var transport: (any HTTPTransport)?

    /// Creates options for the Rekor instance at `baseURL`.
    public init(
        baseURL: String, timeout: TimeInterval = 0, retries: UInt = 0, version: UInt32 = 0, userAgent: String = "",
        transport: (any HTTPTransport)? = nil
    ) {
        self.baseURL = baseURL
        self.timeout = timeout
        self.retries = retries
        self.version = version
        self.userAgent = userAgent
        self.transport = transport
    }
}

/// Mirrors `sign.Rekor`: uploads the bundle's signature to a Rekor v1 or v2
/// log and adds the resulting entry to the bundle.
public struct Rekor: Transparency {
    /// The options the client was created with (`version` 0 becomes 1).
    public let options: RekorOptions

    /// Mirrors `NewRekor`.
    public init(options: RekorOptions) {
        var options = options
        if options.version == 0 { options.version = 1 }
        self.options = options
    }

    /// Mirrors `Rekor.GetTransparencyLogEntry`: uploads a hashedrekord (or,
    /// on Rekor v1, dsse) entry for `bundle`'s content, signed by
    /// `keyOrCertPEM`, and appends the log entry to `bundle`.
    ///
    /// The entry is checked as Rekor's client does (the signature verifies
    /// with the key) but not verified against trusted material.
    public func transparencyLogEntry(keyOrCertPEM: Data, bundle: inout Dev_Sigstore_Bundle_V1_Bundle) async throws {
        let entry: Dev_Sigstore_Rekor_V1_TransparencyLogEntry
        switch options.version {
        case 1: entry = try await rekorV1Entry(keyOrCertPEM: keyOrCertPEM, bundle: bundle)
        case 2: entry = try await rekorV2Entry(keyOrCertPEM: keyOrCertPEM, bundle: bundle)
        default: throw SigstoreError("unknown rekor version: \(options.version)")
        }
        bundle.verificationMaterial.tlogEntries.append(entry)
    }

    // MARK: Rekor v1

    private func rekorV1Entry(keyOrCertPEM: Data, bundle: Dev_Sigstore_Bundle_V1_Bundle) async throws
        -> Dev_Sigstore_Rekor_V1_TransparencyLogEntry
    {
        let proposedEntry: Data
        switch bundle.content {
        case .dsseEnvelope(let envelope)?:
            proposedEntry = try dsseProposedEntry(envelope: envelope, keyPEM: keyOrCertPEM)
        case .messageSignature(let signature)?:
            proposedEntry = try hashedRekordProposedEntry(
                signature: signature.signature, digest: signature.messageDigest.digest, keyPEM: keyOrCertPEM)
        case nil:
            throw SigstoreError("unable to find signature in bundle")
        }

        let transport = HTTPRetryTransport(base: options.transport, maxRetries: Int(clamping: options.retries))
        let base = options.baseURL
        let agent = userAgent(options.userAgent)
        let timeout = effectiveTimeout(options.timeout)

        // rekor's generated client keeps only the scheme and host of the
        // base URL (client.GetRekorClient).
        func endpoint(_ path: String) throws -> URL {
            guard var components = URLComponents(string: base), components.host != nil else {
                throw SigstoreError("invalid Rekor URL: \(base)")
            }
            components.path = path
            components.query = nil
            components.fragment = nil
            guard let url = components.url else { throw SigstoreError("invalid Rekor URL: \(base)") }
            return url
        }
        let createURL = try endpoint("/api/v1/log/entries")
        var create = URLRequest(url: createURL)
        create.httpMethod = "POST"
        create.httpBody = proposedEntry
        create.setValue("application/json", forHTTPHeaderField: "Content-Type")
        create.setValue("application/json", forHTTPHeaderField: "Accept")
        create.setValue(agent, forHTTPHeaderField: "User-Agent")
        let createRequest = create
        let (body, response) = try await withDeadline(timeout) { try await transport.roundTrip(createRequest) }

        let anon: JSONValue
        switch response.statusCode {
        case 201:
            // The created entry is keyed by its UUID, which the ETag carries.
            guard let etag = response.value(forHTTPHeaderField: "ETag"),
                let entry = try JSONValue(parsing: body)[etag]
            else { throw SigstoreError("Rekor response has no entry for its ETag") }
            anon = entry
        case 409:
            // An equivalent entry exists: fetch it from its Location.
            guard let location = response.value(forHTTPHeaderField: "Location"),
                let uuid = location.split(separator: "/").last
            else { throw SigstoreError("Rekor returned 409 without a Location") }
            let getURL = try endpoint("/api/v1/log/entries/" + uuid)
            var get = URLRequest(url: getURL)
            get.setValue("application/json", forHTTPHeaderField: "Accept")
            get.setValue(agent, forHTTPHeaderField: "User-Agent")
            let getRequest = get
            let (getBody, getResponse) = try await withDeadline(timeout) { try await transport.roundTrip(getRequest) }
            guard getResponse.statusCode == 200 else {
                throw SigstoreError(
                    "failed to fetch conflicting entry: Rekor returned \(getResponse.statusCode): \(text(getBody))")
            }
            guard let entry = try JSONValue(parsing: getBody).objectValue?.values.first else {
                throw SigstoreError("failed to fetch conflicting entry: empty response")
            }
            anon = entry
        default:
            throw SigstoreError("Rekor returned \(response.statusCode): \(text(body))")
        }
        return try generateTransparencyLogEntry(anon)
    }

    // MARK: Rekor v2

    private func rekorV2Entry(keyOrCertPEM: Data, bundle: Dev_Sigstore_Bundle_V1_Bundle) async throws
        -> Dev_Sigstore_Rekor_V1_TransparencyLogEntry
    {
        guard let pem = String(bytes: keyOrCertPEM, encoding: .utf8), let block = firstPEMBlockWithType(pem) else {
            throw SigstoreError("failed to decode PEM block")
        }
        let publicKey: SigstorePublicKey
        switch block.type {
        case "PUBLIC KEY": publicKey = try SigstorePublicKey(spki: block.der)
        case "CERTIFICATE": publicKey = .x509(try Certificate(derEncoded: block.der).publicKey)
        default: throw SigstoreError("unknown key type: \(block.type)")
        }
        let (keyDetails, hash) = try defaultAlgorithmDetails(publicKey)

        var verifier = Dev_Sigstore_Rekor_V2_Verifier()
        verifier.keyDetails = keyDetails
        // sigstore-go checks for a single certificate: a certificate chain's
        // leaf goes in as a public key (see PROGRESS.md, Spec questions).
        if case .certificate? = bundle.verificationMaterial.content {
            var cert = Dev_Sigstore_Common_V1_X509Certificate()
            cert.rawBytes = Data(block.der)
            verifier.x509Certificate = cert
        } else {
            var key = Dev_Sigstore_Rekor_V2_PublicKey()
            key.rawBytes = Data(block.der)
            verifier.publicKey = key
        }

        var request = Dev_Sigstore_Rekor_V2_HashedRekordRequestV002()
        request.signature.verifier = verifier
        switch bundle.content {
        case .dsseEnvelope(let envelope)?:
            // Rekor v2 has only hashedrekord entries: a DSSE envelope is
            // uploaded as the digest of its PAE.
            guard let signature = envelope.signatures.first else {
                throw SigstoreError("dsse envelope has no signatures")
            }
            guard let hash else {
                throw SigstoreError(
                    "hashedrekord entries require a prehashing signature algorithm; for ed25519 keys use ed25519ph")
            }
            let pae = DSSEData(data: envelope.payload, payloadType: envelope.payloadType).preAuthEncoding
            request.signature.content = signature.sig
            request.digest = Data(hash.digest(pae))
        case .messageSignature(let signature)?:
            request.signature.content = signature.signature
            request.digest = signature.messageDigest.digest
        case nil:
            throw SigstoreError("unable to find signature in bundle")
        }

        var createEntry = Dev_Sigstore_Rekor_V2_CreateEntryRequest()
        createEntry.hashedRekordRequestV002 = request
        guard var components = URLComponents(string: options.baseURL) else {
            throw SigstoreError("parsing url \(options.baseURL)")
        }
        components.path = joinPath(components.path, "/api/v2/log/entries")
        guard let url = components.url else { throw SigstoreError("parsing url \(options.baseURL)") }
        var post = URLRequest(url: url)
        post.httpMethod = "POST"
        post.httpBody = try createEntry.jsonUTF8Data()
        post.setValue("application/json", forHTTPHeaderField: "Content-Type")
        post.setValue(userAgent(options.userAgent), forHTTPHeaderField: "User-Agent")

        let transport = options.transport ?? URLSessionTransport()
        let finalRequest = post
        let (body, response): (Data, HTTPURLResponse)
        do {
            (body, response) = try await withDeadline(30) { try await transport.roundTrip(finalRequest) }
        } catch {
            throw error.wrapped("adding rekor v2 entry: getting response")
        }
        // rekor-tiles reads at most 10 MiB.
        guard body.count <= 10 << 20 else {
            throw SigstoreError("adding rekor v2 entry: response larger than 10 MiB")
        }
        guard response.statusCode == 201 else {
            throw SigstoreError("adding rekor v2 entry: unexpected response: \(response.statusCode) \(text(body))")
        }
        do {
            return try Dev_Sigstore_Rekor_V1_TransparencyLogEntry(jsonUTF8Data: ProtoJSON.normalizeBytesFields(body))
        } catch {
            throw error.wrapped("adding rekor v2 entry: unmarshaling response body")
        }
    }
}

// MARK: - Rekor v1 proposed entries

/// Mirrors rekor hashedrekord v0.0.1 `CreateFromArtifactProperties` with
/// `PKIFormat` x509, as sigstore-go calls it: the digest's hex is prefixed
/// by its length (`util.PrefixSHA`), and the entry is checked by verifying
/// the signature over the digest (`validate`, Ed25519 as Ed25519ph).
func hashedRekordProposedEntry(signature: Data, digest: Data, keyPEM: Data) throws -> Data {
    let hexDigest = Hex.encode(digest)
    let algorithm: String
    switch hexDigest.count {
    case 96: algorithm = "sha384"
    case 128: algorithm = "sha512"
    default: algorithm = "sha256"  // getDataHashAlgorithm's default
    }
    let hash = try HashFunc(algorithmString: algorithm)
    guard hexDigest.count == hash.size * 2 else { throw SigstoreError("invalid value for hash") }

    let key = try RekorX509PublicKey(pem: keyPEM)
    let verifier: SignatureVerifier
    if case .x509(let k) = key.publicKey {
        verifier = try SignatureVerifier(publicKey: k, useED25519ph: true)
    } else {
        verifier = try SignatureVerifier(publicKey: key.publicKey)
    }
    let digestVerifier = try SignatureVerifier(publicKey: verifier.publicKey, hashFunction: hash)
    let check = verifier.isEd25519ph ? verifier : digestVerifier
    guard (try? check.verify(signature: signature, digest: Array(digest))) == true else {
        throw SigstoreError("verifying signature: invalid signature when validating hashedrekord entry")
    }

    let spec: JSONValue = .object([
        "data": .object(["hash": .object(["algorithm": .string(algorithm), "value": .string(hexDigest)])]),
        "signature": .object([
            "content": .string(signature.base64EncodedString()),
            "publicKey": .object(["content": .string(keyPEM.base64EncodedString())]),
        ]),
    ])
    return proposedEntry(kind: "hashedrekord", spec: spec)
}

/// Mirrors rekor dsse v0.0.1 `CreateFromArtifactProperties`: the envelope
/// as Go's `json.Marshal` writes the protobuf struct, checked by verifying
/// every signature with the key (`verifyEnvelope`, SHA-256 as rekor loads
/// the verifier), and the key's canonical PEM as the verifier.
func dsseProposedEntry(envelope: Io_Intoto_Envelope, keyPEM: Data) throws -> Data {
    // encoding/json on the generated struct: omitempty fields in declaration
    // order, bytes as standard base64.
    var envelopeJSON = "{"
    var fields: [String] = []
    if !envelope.payload.isEmpty { fields.append("\"payload\":\(goJSONString(envelope.payload.base64EncodedString()))") }
    if !envelope.payloadType.isEmpty { fields.append("\"payloadType\":\(goJSONString(envelope.payloadType))") }
    if !envelope.signatures.isEmpty {
        let signatures = envelope.signatures.map { s -> String in
            var parts: [String] = []
            if !s.sig.isEmpty { parts.append("\"sig\":\(goJSONString(s.sig.base64EncodedString()))") }
            if !s.keyid.isEmpty { parts.append("\"keyid\":\(goJSONString(s.keyid))") }
            return "{" + parts.joined(separator: ",") + "}"
        }
        fields.append("\"signatures\":[" + signatures.joined(separator: ",") + "]")
    }
    envelopeJSON += fields.joined(separator: ",") + "}"

    let key = try RekorX509PublicKey(pem: keyPEM)
    guard !envelope.signatures.isEmpty else {
        throw SigstoreError("could not verify envelope: no signatures")
    }
    let verifier = try SignatureVerifier(publicKey: key.publicKey, hashFunction: .sha256)
    let pae = DSSEData(data: envelope.payload, payloadType: envelope.payloadType).preAuthEncoding
    for signature in envelope.signatures where !verifier.verify(signature: signature.sig, message: pae) {
        throw SigstoreError("all signatures must have a key that verifies it")
    }

    let spec: JSONValue = .object([
        "proposedContent": .object([
            "envelope": .string(envelopeJSON),
            "verifiers": .array([.string(Data(key.canonicalPEM.utf8).base64EncodedString())]),
        ])
    ])
    return proposedEntry(kind: "dsse", spec: spec)
}

private func proposedEntry(kind: String, spec: JSONValue) -> Data {
    JSONValue.object(["apiVersion": .string("0.0.1"), "kind": .string(kind), "spec": spec]).serialized()
}

/// Mirrors rekor pki/x509 `NewPublicKey` for one PEM block: a PUBLIC KEY or
/// a CERTIFICATE, with its canonical PEM (`CanonicalValue`).
struct RekorX509PublicKey {
    let publicKey: SigstorePublicKey
    let canonicalPEM: String

    init(pem: Data) throws {
        guard let text = String(bytes: pem, encoding: .utf8),
            let block = firstPEMBlockWithType(text.trimmingCharacters(in: .whitespacesAndNewlines))
        else { throw SigstoreError("invalid public key: failure decoding PEM") }
        switch block.type {
        case "PUBLIC KEY":
            publicKey = try SigstorePublicKey(spki: block.der)
            canonicalPEM = pemBlock(type: "PUBLIC KEY", der: publicKey.pkixBytes)
        case "CERTIFICATE":
            let cert = try Certificate(derEncoded: block.der)
            publicKey = .x509(cert.publicKey)
            canonicalPEM = pemBlock(type: "CERTIFICATE", der: block.der)
        default:
            throw SigstoreError("invalid public key: unsupported PEM type \(block.type)")
        }
    }
}

// MARK: - Rekor v1 responses

/// Mirrors rekor `tle.GenerateTransparencyLogEntry` over a `LogEntryAnon`
/// in JSON. A missing required field (a nil pointer in Go) is an error.
func generateTransparencyLogEntry(_ anon: JSONValue) throws -> Dev_Sigstore_Rekor_V1_TransparencyLogEntry {
    func required(_ value: JSONValue?, _ name: String) throws -> JSONValue {
        guard let value, value != .null else { throw SigstoreError("Rekor log entry has no \(name)") }
        return value
    }
    func string(_ value: JSONValue?, _ name: String) throws -> String {
        guard let s = try required(value, name).stringValue else { throw SigstoreError("Rekor log entry: \(name) is not a string") }
        return s
    }
    func int64(_ value: JSONValue?, _ name: String) throws -> Int64 {
        guard let n = try required(value, name).int64Value else { throw SigstoreError("Rekor log entry: \(name) is not an integer") }
        return n
    }
    func hex(_ s: String, _ name: String) throws -> Data {
        guard let bytes = Hex.decode(s) else { throw SigstoreError("decoding \(name) string: invalid hex") }
        return Data(bytes)
    }

    guard anon.objectValue != nil else { throw SigstoreError("Rekor log entry is not an object") }
    let logID = try hex(try string(anon["logID"], "logID"), "logID")
    let verification = try required(anon["verification"], "verification")
    let proof = try required(verification["inclusionProof"], "inclusionProof")
    let rootHash = try hex(try string(proof["rootHash"], "rootHash"), "inclusion proof root hash")
    let hashes = try (proof["hashes"]?.arrayValue ?? []).map { value -> Data in
        guard let s = value.stringValue else { throw SigstoreError("Rekor log entry: hash is not a string") }
        return try hex(s, "inclusion proof hash")
    }
    guard let body = Base64.decode(try string(anon["body"], "body")) else {
        throw SigstoreError("base64 decoding body")
    }
    var signedEntryTimestamp = Data()
    if let set = verification["signedEntryTimestamp"], set != .null {
        guard let s = set.stringValue, let decoded = Base64.decode(s) else {
            throw SigstoreError("Rekor log entry: invalid signedEntryTimestamp")
        }
        signedEntryTimestamp = decoded
    }

    var tle = Dev_Sigstore_Rekor_V1_TransparencyLogEntry()
    tle.logIndex = try int64(anon["logIndex"], "logIndex")
    tle.logID.keyID = logID
    tle.integratedTime = try int64(anon["integratedTime"], "integratedTime")
    tle.inclusionPromise.signedEntryTimestamp = signedEntryTimestamp
    tle.inclusionProof.logIndex = try int64(proof["logIndex"], "inclusion proof logIndex")
    tle.inclusionProof.rootHash = rootHash
    tle.inclusionProof.treeSize = try int64(proof["treeSize"], "inclusion proof treeSize")
    tle.inclusionProof.hashes = hashes
    tle.inclusionProof.checkpoint.envelope = try string(proof["checkpoint"], "inclusion proof checkpoint")
    tle.canonicalizedBody = body

    // Kind and version come from the body, which must be an entry rekor
    // knows (types.UnmarshalEntry); the verifier's parser checks it.
    let parsedBody = try JSONValue(parsing: body)
    tle.kindVersion.kind = try string(parsedBody["kind"], "kind")
    tle.kindVersion.version = try string(parsedBody["apiVersion"], "apiVersion")
    _ = try parseTransparencyLogEntry(tle)
    return tle
}

// MARK: - Helpers

/// The type and bytes of the first PEM block in `text` (Go `pem.Decode`).
func firstPEMBlockWithType(_ text: String) -> (type: String, der: [UInt8])? {
    let lines = text.split(omittingEmptySubsequences: false, whereSeparator: \.isNewline)
    guard let begin = lines.firstIndex(where: { $0.hasPrefix("-----BEGIN ") && $0.hasSuffix("-----") }) else {
        return nil
    }
    let type = String(lines[begin].dropFirst("-----BEGIN ".count).dropLast("-----".count))
    guard let der = firstPEMBlock(lines[begin...].joined(separator: "\n")) else { return nil }
    return (type, der)
}

/// sigstore `signature.GetDefaultAlgorithmDetails` with `WithED25519ph`:
/// the algorithm a public key signs with by default, and its hash (`nil`
/// for ML-DSA).
func defaultAlgorithmDetails(_ key: SigstorePublicKey) throws -> (Dev_Sigstore_Common_V1_PublicKeyDetails, HashFunc?) {
    switch key {
    case .mlDSA(let k):
        switch k.parameterSet {
        case .mlDSA44: return (.mlDsa44, nil)
        case .mlDSA65: return (.mlDsa65, nil)
        case .mlDSA87: return (.mlDsa87, nil)
        }
    case .x509(let k):
        if P256.Signing.PublicKey(k) != nil { return (.pkixEcdsaP256Sha256, .sha256) }
        if P384.Signing.PublicKey(k) != nil { return (.pkixEcdsaP384Sha384, .sha384) }
        if P521.Signing.PublicKey(k) != nil { return (.pkixEcdsaP521Sha512, .sha512) }
        if Curve25519.Signing.PublicKey(k) != nil { return (.pkixEd25519Ph, .sha512) }
        let verifier = try SignatureVerifier(publicKey: k)
        guard case .rsaPKCS1v15(let rsa) = verifier.key else {
            throw SigstoreError("getting algorithm details: unsupported public key type")
        }
        switch rsa.keySizeInBits {
        case 2048: return (.pkixRsaPkcs1V152048Sha256, .sha256)
        case 3072: return (.pkixRsaPkcs1V153072Sha256, .sha256)
        case 4096: return (.pkixRsaPkcs1V154096Sha256, .sha256)
        default: throw SigstoreError("getting algorithm details: unsupported RSA key size \(rsa.keySizeInBits)")
        }
    }
}

/// Go's `path.Join(base, add)` for URL paths.
func joinPath(_ base: String, _ add: String) -> String {
    let parts = (base + "/" + add).split(separator: "/").filter { $0 != "." }
    return "/" + parts.joined(separator: "/")
}

/// A response body as text for error messages.
private func text(_ body: Data) -> String {
    String(bytes: body, encoding: .utf8) ?? "<\(body.count) bytes>"
}

/// A JSON string literal as Go's encoding/json writes it (HTML-safe:
/// `<`, `>`, `&`, U+2028 and U+2029 escaped).
func goJSONString(_ s: String) -> String {
    var out = "\""
    for scalar in s.unicodeScalars {
        switch scalar {
        case "\"": out += "\\\""
        case "\\": out += "\\\\"
        case "\n": out += "\\n"
        case "\r": out += "\\r"
        case "\t": out += "\\t"
        case "<", ">", "&", "\u{2028}", "\u{2029}":
            out += "\\u" + Hex.encode(UInt16(scalar.value))
        default:
            if scalar.value < 0x20 {
                out += "\\u" + Hex.encode(UInt16(scalar.value))
            } else {
                out.unicodeScalars.append(scalar)
            }
        }
    }
    return out + "\""
}
