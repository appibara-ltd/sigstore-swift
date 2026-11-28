import Crypto
import Foundation
import Sigstore
import SwiftASN1
import SwiftProtobuf
import Testing
import X509

#if canImport(FoundationNetworking)
import FoundationNetworking
#endif

/// sigstore-go pkg/sign transparency_test.go, against fake Rekor v1 and v2
/// logs (a one-entry tree with a signed checkpoint and, for v1, a SET), so
/// the uploaded entries verify through `bundle`.
@Suite("Signing: Rekor")
struct RekorClientTests {
    static let baseURL = "https://rekor.example.com"
    static let uuid = "24296fb24b8ad77a" + String(repeating: "0", count: 64)

    /// A fake Rekor log holding one entry per request.
    struct FakeRekorLog: Sendable {
        let key = P256.Signing.PrivateKey()
        let origin: String

        init(origin: String = "rekor.example.com - 1193050959916656506") {
            self.origin = origin
        }

        var publicKey: Certificate.PublicKey { Certificate.PublicKey(key.publicKey) }
        var logID: Data { Data(SHA256.hash(data: publicKey.pkixBytes)) }

        /// A checkpoint for a one-leaf tree, signed with a key hash `keyHash`.
        func checkpoint(rootHash: [UInt8], keyHash: UInt32) throws -> String {
            let text = "\(origin)\n1\n\(Data(rootHash).base64EncodedString())\n"
            let signature = try key.signature(for: Data(text.utf8)).derRepresentation
            let blob = withUnsafeBytes(of: keyHash.bigEndian) { Data($0) } + signature
            // Rekor v1 origins are "<host> - <tree ID>"; the signer is the host.
            let name = origin.components(separatedBy: " - ").first ?? origin
            return text + "\n\u{2014} \(name) \(blob.base64EncodedString())\n"
        }

        /// Rekor v1's key hash: the first 4 bytes of SHA-256(PKIX).
        var v1KeyHash: UInt32 {
            SHA256.hash(data: publicKey.pkixBytes).prefix(4).reduce(UInt32(0)) { $0 << 8 | UInt32($1) }
        }

        /// The canonicalized body rekor stores for a proposed v1 entry.
        func canonicalBody(_ proposed: JSONValue) throws -> Data {
            guard proposed["kind"]?.stringValue == "dsse" else { return proposed.serialized() }
            let content = proposed["spec"]?["proposedContent"]
            let envelopeText = try #require(content?["envelope"]?.stringValue)
            let envelope = try JSONValue(parsing: Data(envelopeText.utf8))
            guard let payloadText = envelope["payload"]?.stringValue, let payload = Base64.decode(payloadText) else {
                throw SigstoreError("envelope without payload")
            }
            let verifier = try #require(content?["verifiers"]?.arrayValue?.first)
            let signatures = (envelope["signatures"]?.arrayValue ?? []).map {
                JSONValue.object(["signature": $0["sig"] ?? .null, "verifier": verifier])
            }
            func sha256(_ d: Data) -> JSONValue {
                .object(["algorithm": .string("sha256"), "value": .string(Hex.encode(SHA256.hash(data: d)))])
            }
            return JSONValue.object([
                "apiVersion": .string("0.0.1"), "kind": .string("dsse"),
                "spec": .object([
                    "envelopeHash": sha256(Data(envelopeText.utf8)), "payloadHash": sha256(payload),
                    "signatures": .array(signatures),
                ]),
            ]).serialized()
        }

        /// A v1 `LogEntryAnon` for `body`.
        func v1Entry(body: Data) throws -> JSONValue {
            let rootHash = Merkle.hashLeaf(body)
            let integratedTime = Int64(Date().timeIntervalSince1970)
            let set = """
                {"body":"\(body.base64EncodedString())","integratedTime":\(integratedTime),\
                "logID":"\(Hex.encode(logID))","logIndex":0}
                """
            let signedEntryTimestamp = try key.signature(for: Data(set.utf8)).derRepresentation
            return .object([
                "body": .string(body.base64EncodedString()),
                "integratedTime": .number(String(integratedTime)),
                "logID": .string(Hex.encode(logID)),
                "logIndex": .number("0"),
                "verification": .object([
                    "inclusionProof": .object([
                        "checkpoint": .string(try checkpoint(rootHash: rootHash, keyHash: v1KeyHash)),
                        "hashes": .array([]),
                        "logIndex": .number("0"),
                        "rootHash": .string(Hex.encode(rootHash)),
                        "treeSize": .number("1"),
                    ]),
                    "signedEntryTimestamp": .string(signedEntryTimestamp.base64EncodedString()),
                ]),
            ])
        }

        /// A Rekor v1 server: 201 with the entry under its ETag, or with
        /// `conflict`, 409 and the entry at its Location.
        func v1Server(conflict: Bool = false) -> TimestampingTests.FakeTransport {
            let stored = LockedData()
            return TimestampingTests.FakeTransport { request, _ in
                if request.httpMethod == "GET" {
                    guard request.url?.path == "/api/v1/log/entries/\(RekorClientTests.uuid)",
                        let body = stored.value
                    else { return (Data("not found".utf8), 404, [:]) }
                    return (JSONValue.object([RekorClientTests.uuid: try v1Entry(body: body)]).serialized(), 200, [:])
                }
                guard request.url?.path == "/api/v1/log/entries" else { return (Data(), 404, [:]) }
                let body = try canonicalBody(try JSONValue(parsing: request.httpBody ?? Data()))
                stored.value = body
                if conflict {
                    return (
                        Data(#"{"code":409,"message":"an equivalent entry already exists"}"#.utf8), 409,
                        ["Location": "/api/v1/log/entries/\(RekorClientTests.uuid)"]
                    )
                }
                return (
                    JSONValue.object([RekorClientTests.uuid: try v1Entry(body: body)]).serialized(), 201,
                    ["ETag": RekorClientTests.uuid]
                )
            }
        }

        /// A Rekor v2 server: 201 with a TransparencyLogEntry for the
        /// hashedrekord request.
        func v2Server() -> TimestampingTests.FakeTransport {
            TimestampingTests.FakeTransport { request, _ in
                guard request.url?.path == "/api/v2/log/entries" else { return (Data(), 404, [:]) }
                let create = try Dev_Sigstore_Rekor_V2_CreateEntryRequest(
                    jsonUTF8Data: request.httpBody ?? Data())
                let hashedRekord = create.hashedRekordRequestV002
                var logEntry = Dev_Sigstore_Rekor_V2_HashedRekordLogEntryV002()
                logEntry.data.algorithm =
                    switch hashedRekord.signature.verifier.keyDetails {
                    case .pkixEcdsaP384Sha384: .sha2384
                    case .pkixEcdsaP521Sha512, .pkixEd25519Ph: .sha2512
                    default: .sha2256
                    }
                logEntry.data.digest = hashedRekord.digest
                logEntry.signature = hashedRekord.signature
                var entry = Dev_Sigstore_Rekor_V2_Entry()
                entry.kind = "hashedrekord"
                entry.apiVersion = "0.0.2"
                entry.spec.hashedRekordV002 = logEntry
                // rekor-tiles logs the JCS-canonicalized protojson entry.
                let body = try JSONCanonicalizer.transform(try entry.jsonUTF8Data())

                let rootHash = Merkle.hashLeaf(body)
                let noteVerifier = try NoteVerifier(
                    origin: origin, verifier: SignatureVerifier(publicKey: publicKey, hashFunction: .sha256))
                var tle = Dev_Sigstore_Rekor_V1_TransparencyLogEntry()
                tle.logIndex = 0
                tle.logID.keyID = logID
                tle.kindVersion.kind = "hashedrekord"
                tle.kindVersion.version = "0.0.2"
                tle.canonicalizedBody = body
                tle.inclusionProof.logIndex = 0
                tle.inclusionProof.treeSize = 1
                tle.inclusionProof.rootHash = Data(rootHash)
                tle.inclusionProof.checkpoint.envelope = try checkpoint(
                    rootHash: rootHash, keyHash: noteVerifier.keyHash)
                return (try tle.jsonUTF8Data(), 201, [:])
            }
        }

        func transparencyLog(baseURL: String) -> TransparencyLog {
            TransparencyLog(
                baseURL: baseURL, id: logID, validityPeriodStart: Date(timeIntervalSince1970: 1_600_000_000),
                validityPeriodEnd: nil, hashFunc: .sha256, publicKey: .x509(publicKey), signatureHashFunc: .sha256)
        }

        func trustedRoot(baseURL: String = RekorClientTests.baseURL) throws -> TrustedRoot {
            try TrustedRoot(
                mediaType: trustedRootMediaType01, certificateAuthorities: [], certificateTransparencyLogs: [:],
                timestampAuthorities: [], transparencyLogs: [Hex.encode(logID): transparencyLog(baseURL: baseURL)])
        }
    }

    final class LockedData: @unchecked Sendable {
        private let lock = NSLock()
        private var _value: Data?
        var value: Data? {
            get { lock.withLock { _value } }
            set { lock.withLock { _value = newValue } }
        }
    }

    static func keyMaterial(_ keypair: EphemeralKeypair) -> TrustedPublicKeyMaterial {
        let publicKey = keypair.publicKey
        let hash: HashFunc? =
            switch keypair.hashAlgorithm {
            case .sha2384: .sha384
            case .sha2512: .sha512
            case .sha2256: .sha256
            default: nil
            }
        return TrustedPublicKeyMaterial(publicKeyVerifier: { _ in
            ExpiringKey(
                verifier: try SignatureVerifier(publicKey: publicKey, hashFunction: hash), validityPeriodStart: nil,
                validityPeriodEnd: nil)
        })
    }

    static func rekor(_ transport: any HTTPTransport, version: UInt32 = 1, retries: UInt = 0) -> Rekor {
        Rekor(options: RekorOptions(baseURL: baseURL, retries: retries, version: version, transport: transport))
    }

    static let statement: Data = {
        let digest = String(repeating: "ab", count: 32)
        return Data(
            """
            {"_type":"https://in-toto.io/Statement/v1",\
            "subject":[{"name":"a","digest":{"sha256":"\(digest)"}}],\
            "predicateType":"https://example.com/p","predicate":{}}
            """.utf8)
    }()

    // MARK: Rekor v1

    @Test(arguments: [
        Dev_Sigstore_Common_V1_PublicKeyDetails.pkixEcdsaP256Sha256, .pkixEcdsaP384Sha384, .pkixRsaPkcs1V152048Sha256,
    ])
    func hashedRekordV1RoundTrips(algorithm: Dev_Sigstore_Common_V1_PublicKeyDetails) async throws {
        let log = FakeRekorLog()
        let transport = log.v1Server()
        let keypair = try EphemeralKeypair(options: EphemeralKeypairOptions(algorithm: algorithm))
        let signed = try await bundle(
            PlainData(data: Data("qwerty".utf8)), keypair: keypair,
            options: BundleOptions(
                transparencyLogs: [Self.rekor(transport)],
                trustedRoot: TrustedMaterialCollection([try log.trustedRoot(), Self.keyMaterial(keypair)])))

        let entry = try #require(signed.verificationMaterial.tlogEntries.first)
        #expect(signed.verificationMaterial.tlogEntries.count == 1)
        #expect(entry.kindVersion.kind == "hashedrekord" && entry.kindVersion.version == "0.0.1")
        #expect(entry.logID.keyID == log.logID)
        #expect(!entry.inclusionPromise.signedEntryTimestamp.isEmpty)

        let request = try #require(transport.requests.first)
        #expect(request.url?.absoluteString == "https://rekor.example.com/api/v1/log/entries")
        #expect(request.httpMethod == "POST")
        #expect(request.value(forHTTPHeaderField: "Content-Type") == "application/json")
        #expect(request.value(forHTTPHeaderField: "User-Agent") == "sigstore-swift")
        let proposed = try JSONValue(parsing: try #require(request.httpBody))
        #expect(proposed["kind"]?.stringValue == "hashedrekord")
        #expect(proposed["apiVersion"]?.stringValue == "0.0.1")
        #expect(
            proposed["spec"]?["data"]?["hash"]?["value"]?.stringValue == Hex.encode(signed.messageSignature.messageDigest.digest))
        #expect(
            proposed["spec"]?["signature"]?["publicKey"]?["content"]?.stringValue
                == Data(try keypair.publicKeyPem().utf8).base64EncodedString())
    }

    @Test func dsseV1RoundTrips() async throws {
        let log = FakeRekorLog()
        let transport = log.v1Server()
        let keypair = try EphemeralKeypair()
        let signed = try await bundle(
            DSSEData(data: Self.statement, payloadType: "application/vnd.in-toto+json"), keypair: keypair,
            options: BundleOptions(
                transparencyLogs: [Self.rekor(transport)],
                trustedRoot: TrustedMaterialCollection([try log.trustedRoot(), Self.keyMaterial(keypair)])))
        #expect(signed.verificationMaterial.tlogEntries.first?.kindVersion.kind == "dsse")

        let proposed = try JSONValue(parsing: try #require(transport.requests.first?.httpBody))
        #expect(proposed["kind"]?.stringValue == "dsse")
        let content = proposed["spec"]?["proposedContent"]
        // The envelope is sent as Go's encoding/json writes it.
        let sig = signed.dsseEnvelope.signatures[0].sig.base64EncodedString()
        #expect(
            content?["envelope"]?.stringValue
                == #"{"payload":"\#(Self.statement.base64EncodedString())","payloadType":"application/vnd.in-toto+json","signatures":[{"sig":"\#(sig)"}]}"#
        )
        #expect(
            content?["verifiers"]?.arrayValue?.compactMap(\.stringValue)
                == [Data(try keypair.publicKeyPem().utf8).base64EncodedString()])
    }

    @Test func conflictFetchesTheExistingEntry() async throws {
        let log = FakeRekorLog()
        let transport = log.v1Server(conflict: true)
        let keypair = try EphemeralKeypair()
        let signed = try await bundle(
            PlainData(data: Data("qwerty".utf8)), keypair: keypair,
            options: BundleOptions(
                transparencyLogs: [Self.rekor(transport)],
                trustedRoot: TrustedMaterialCollection([try log.trustedRoot(), Self.keyMaterial(keypair)])))
        #expect(signed.verificationMaterial.tlogEntries.count == 1)
        #expect(transport.requests.map(\.httpMethod) == ["POST", "GET"])
        #expect(transport.requests.last?.url?.path == "/api/v1/log/entries/\(Self.uuid)")
    }

    @Test func baseURLPathIsIgnoredForV1() async throws {
        // rekor's generated client keeps only the scheme and host.
        let transport = FakeRekorLog().v1Server()
        let keypair = try EphemeralKeypair()
        var b = try await bundle(PlainData(data: Data("qwerty".utf8)), keypair: keypair)
        let rekor = Rekor(options: RekorOptions(baseURL: "https://rekor.example.com/prefix", transport: transport))
        try await rekor.transparencyLogEntry(keyOrCertPEM: Data(try keypair.publicKeyPem().utf8), bundle: &b)
        #expect(transport.requests.first?.url?.absoluteString == "https://rekor.example.com/api/v1/log/entries")
    }

    @Test func untrustedLogFailsVerification() async throws {
        let log = FakeRekorLog()
        let other = FakeRekorLog()
        let keypair = try EphemeralKeypair()
        await #expect(throws: (any Error).self) {
            try await bundle(
                PlainData(data: Data("qwerty".utf8)), keypair: keypair,
                options: BundleOptions(
                    transparencyLogs: [Self.rekor(log.v1Server())],
                    trustedRoot: TrustedMaterialCollection([try other.trustedRoot(), Self.keyMaterial(keypair)])))
        }
    }

    // MARK: Rekor v1 failures

    @Test func invalidSignatureIsRejectedBeforeUpload() async throws {
        // rekor's hashedrekord validate: the signature must verify over the digest.
        let transport = FakeRekorLog().v1Server()
        var b = try await bundle(PlainData(data: Data("qwerty".utf8)), keypair: try EphemeralKeypair())
        let pem = Data(try EphemeralKeypair().publicKeyPem().utf8)  // another key
        await #expect(throws: (any Error).self) {
            try await Self.rekor(transport).transparencyLogEntry(keyOrCertPEM: pem, bundle: &b)
        }
        #expect(transport.requests.isEmpty)
    }

    @Test func ed25519MessageSignatureIsRejected() async throws {
        // The message itself is not a valid hashedrekord digest.
        let transport = FakeRekorLog().v1Server()
        let keypair = try EphemeralKeypair(options: EphemeralKeypairOptions(algorithm: .pkixEd25519))
        await #expect(throws: (any Error).self) {
            try await bundle(
                PlainData(data: Data("qwerty".utf8)), keypair: keypair,
                options: BundleOptions(transparencyLogs: [Self.rekor(transport)]))
        }
        #expect(transport.requests.isEmpty)
    }

    @Test func p384DSSEIsRejectedLikeRekor() async throws {
        // rekor's verifyEnvelope loads the key with SHA-256, so a P-384
        // signature (SHA-384) does not verify there either.
        let transport = FakeRekorLog().v1Server()
        let keypair = try EphemeralKeypair(options: EphemeralKeypairOptions(algorithm: .pkixEcdsaP384Sha384))
        await #expect(throws: (any Error).self) {
            try await bundle(
                DSSEData(data: Self.statement, payloadType: "application/vnd.in-toto+json"), keypair: keypair,
                options: BundleOptions(transparencyLogs: [Self.rekor(transport)]))
        }
        #expect(transport.requests.isEmpty)
    }

    @Test(arguments: [
        (500, [String: String](), "{}"),
        (400, [:], #"{"code":400}"#),
        (201, [:], "{}"),  // no ETag
        (201, ["ETag": "other"], "{}"),  // no entry under the ETag
        (409, [:], "{}"),  // no Location
    ])
    func badV1ResponsesFail(status: Int, headers: [String: String], body: String) async throws {
        let transport = TimestampingTests.FakeTransport { _, _ in (Data(body.utf8), status, headers) }
        let keypair = try EphemeralKeypair()
        var b = try await bundle(PlainData(data: Data("qwerty".utf8)), keypair: keypair)
        let keypairPEM = Data(try keypair.publicKeyPem().utf8)
        await #expect(throws: (any Error).self) {
            try await Self.rekor(transport).transparencyLogEntry(keyOrCertPEM: keypairPEM, bundle: &b)
        }
    }

    @Test(arguments: [
        "logID", "logIndex", "integratedTime", "body", "verification",
    ])
    func logEntryMissingFieldFails(field: String) async throws {
        let log = FakeRekorLog()
        let keypair = try EphemeralKeypair()
        let inner = log.v1Server()
        let transport = TimestampingTests.FakeTransport { request, _ in
            let (body, response) = try await inner.roundTrip(request)
            guard case .object(var outer) = try JSONValue(parsing: body), case .object(var entry)? = outer[Self.uuid]
            else { return (body, response.statusCode, [:]) }
            entry[field] = nil
            outer[Self.uuid] = .object(entry)
            return (JSONValue.object(outer).serialized(), response.statusCode, ["ETag": Self.uuid])
        }
        var b = try await bundle(PlainData(data: Data("qwerty".utf8)), keypair: keypair)
        await #expect(throws: (any Error).self) {
            try await Self.rekor(transport).transparencyLogEntry(
                keyOrCertPEM: Data(try keypair.publicKeyPem().utf8), bundle: &b)
        }
    }

    @Test func transientFailureIsRetried() async throws {
        let inner = FakeRekorLog().v1Server()
        let transport = TimestampingTests.FakeTransport { request, attempt in
            if attempt == 1 { return (Data(), 503, [:]) }
            let (body, response) = try await inner.roundTrip(request)
            return (body, response.statusCode, ["ETag": Self.uuid])
        }
        let keypair = try EphemeralKeypair()
        var b = try await bundle(PlainData(data: Data("qwerty".utf8)), keypair: keypair)
        try await Self.rekor(transport, retries: 1).transparencyLogEntry(
            keyOrCertPEM: Data(try keypair.publicKeyPem().utf8), bundle: &b)
        #expect(transport.requests.count == 2)
        #expect(b.verificationMaterial.tlogEntries.count == 1)
    }

    // MARK: Rekor v2

    @Test(arguments: [Dev_Sigstore_Common_V1_PublicKeyDetails.pkixEcdsaP256Sha256, .pkixEcdsaP384Sha384])
    func hashedRekordV2Request(algorithm: Dev_Sigstore_Common_V1_PublicKeyDetails) async throws {
        let log = FakeRekorLog(origin: "rekor.example.com")
        let transport = log.v2Server()
        let keypair = try EphemeralKeypair(options: EphemeralKeypairOptions(algorithm: algorithm))
        let signed = try await bundle(
            PlainData(data: Data("qwerty".utf8)), keypair: keypair,
            options: BundleOptions(transparencyLogs: [Self.rekor(transport, version: 2)]))
        let entry = try #require(signed.verificationMaterial.tlogEntries.first)
        #expect(entry.kindVersion.kind == "hashedrekord" && entry.kindVersion.version == "0.0.2")

        let request = try #require(transport.requests.first)
        #expect(request.url?.absoluteString == "https://rekor.example.com/api/v2/log/entries")
        #expect(request.value(forHTTPHeaderField: "User-Agent") == "sigstore-swift")
        let create = try Dev_Sigstore_Rekor_V2_CreateEntryRequest(jsonUTF8Data: try #require(request.httpBody))
        let hashedRekord = create.hashedRekordRequestV002
        #expect(hashedRekord.digest == signed.messageSignature.messageDigest.digest)
        #expect(hashedRekord.signature.content == signed.messageSignature.signature)
        #expect(hashedRekord.signature.verifier.keyDetails == algorithm)
        #expect(Array(hashedRekord.signature.verifier.publicKey.rawBytes) == keypair.publicKey.pkixBytes)
    }

    @Test func hashedRekordV2RoundTrips() async throws {
        let log = FakeRekorLog(origin: "rekor.example.com")
        let keypair = try EphemeralKeypair()
        let signed = try await bundle(
            PlainData(data: Data("qwerty".utf8)), keypair: keypair,
            options: BundleOptions(
                transparencyLogs: [Self.rekor(log.v2Server(), version: 2)],
                trustedRoot: TrustedMaterialCollection([try log.trustedRoot(), Self.keyMaterial(keypair)])))
        #expect(signed.verificationMaterial.tlogEntries.count == 1)

        // A log the trusted root does not know fails.
        await #expect(throws: (any Error).self) {
            try await bundle(
                PlainData(data: Data("qwerty".utf8)), keypair: keypair,
                options: BundleOptions(
                    transparencyLogs: [Self.rekor(FakeRekorLog(origin: "rekor.example.com").v2Server(), version: 2)],
                    trustedRoot: TrustedMaterialCollection([try log.trustedRoot(), Self.keyMaterial(keypair)])))
        }
    }

    @Test func dsseV2UploadsTheDigestOfThePAE() async throws {
        let log = FakeRekorLog(origin: "rekor.example.com")
        let transport = log.v2Server()
        let keypair = try EphemeralKeypair()
        let content = DSSEData(data: Self.statement, payloadType: "application/vnd.in-toto+json")
        let signed = try await bundle(
            content, keypair: keypair, options: BundleOptions(transparencyLogs: [Self.rekor(transport, version: 2)]))
        let create = try Dev_Sigstore_Rekor_V2_CreateEntryRequest(
            jsonUTF8Data: try #require(transport.requests.first?.httpBody))
        #expect(create.hashedRekordRequestV002.digest == Data(SHA256.hash(data: content.preAuthEncoding)))
        #expect(create.hashedRekordRequestV002.signature.content == signed.dsseEnvelope.signatures[0].sig)
    }

    @Test func certificateGoesInAsX509Certificate() async throws {
        let ca = try FulcioClientTests.FakeFulcioCA()
        let transport = FakeRekorLog(origin: "rekor.example.com").v2Server()
        let signed = try await bundle(
            PlainData(data: Data("qwerty".utf8)), keypair: try EphemeralKeypair(),
            options: BundleOptions(
                certificateProvider: FulcioClientTests.client(FulcioClientTests.fulcio(ca)),
                certificateProviderOptions: CertificateProviderOptions(idToken: FulcioClientTests.subjectToken),
                transparencyLogs: [Self.rekor(transport, version: 2)]))
        let create = try Dev_Sigstore_Rekor_V2_CreateEntryRequest(
            jsonUTF8Data: try #require(transport.requests.first?.httpBody))
        #expect(create.hashedRekordRequestV002.signature.verifier.x509Certificate.rawBytes
            == signed.verificationMaterial.certificate.rawBytes)
    }

    @Test(arguments: [(200, "{}"), (500, "error"), (409, "exists"), (201, "not json"), (201, #"{"unknownField":1}"#)])
    func badV2ResponsesFail(status: Int, body: String) async throws {
        let transport = TimestampingTests.FakeTransport { _, _ in (Data(body.utf8), status, [:]) }
        let keypair = try EphemeralKeypair()
        var b = try await bundle(PlainData(data: Data("qwerty".utf8)), keypair: keypair)
        await #expect(throws: (any Error).self) {
            try await Self.rekor(transport, version: 2).transparencyLogEntry(
                keyOrCertPEM: Data(try keypair.publicKeyPem().utf8), bundle: &b)
        }
        #expect(transport.requests.count == 1)  // v2 requests are not retried
    }

    @Test func unknownVersionFails() async throws {
        let transport = FakeRekorLog().v1Server()
        let keypair = try EphemeralKeypair()
        var b = try await bundle(PlainData(data: Data("qwerty".utf8)), keypair: keypair)
        await #expect(throws: (any Error).self) {
            try await Self.rekor(transport, version: 3).transparencyLogEntry(
                keyOrCertPEM: Data(try keypair.publicKeyPem().utf8), bundle: &b)
        }
        #expect(transport.requests.isEmpty)
    }

    @Test func unknownPEMTypeFailsForV2() async throws {
        let transport = FakeRekorLog().v2Server()
        let keypair = try EphemeralKeypair()
        var b = try await bundle(PlainData(data: Data("qwerty".utf8)), keypair: keypair)
        let pem = Data("-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----\n".utf8)
        await #expect(throws: (any Error).self) {
            try await Self.rekor(transport, version: 2).transparencyLogEntry(keyOrCertPEM: pem, bundle: &b)
        }
        #expect(transport.requests.isEmpty)
    }
}
