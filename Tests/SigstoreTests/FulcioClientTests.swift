import Crypto
import Foundation
import Sigstore
import SwiftASN1
import Testing
import X509

#if canImport(FoundationNetworking)
import FoundationNetworking
#endif

/// sigstore-go pkg/sign certificate_test.go, against a fake Fulcio that
/// checks the proof of possession before issuing a certificate.
@Suite("Signing: Fulcio")
struct FulcioClientTests {
    static let baseURL = "https://fulcio.example.com"

    /// A throwaway Fulcio CA (a P-256 root issuing leaves directly).
    struct FakeFulcioCA: Sendable {
        let rootKey = P256.Signing.PrivateKey()
        let root: Certificate
        let rootName: DistinguishedName

        init() throws {
            rootName = try DistinguishedName { CommonName("sigstore-swift test Fulcio") }
            let now = Date()
            root = try Certificate(
                version: .v3, serialNumber: .init(bytes: [0x01]), publicKey: .init(rootKey.publicKey),
                notValidBefore: now - 3600, notValidAfter: now + 3600, issuer: rootName, subject: rootName,
                signatureAlgorithm: .ecdsaWithSHA256,
                extensions: try Certificate.Extensions {
                    Critical(BasicConstraints.isCertificateAuthority(maxPathLength: nil))
                    KeyUsage(keyCertSign: true)
                },
                issuerPrivateKey: .init(rootKey))
        }

        static let oidcIssuer = "https://issuer.example.com"

        func issue(for publicKey: Certificate.PublicKey, email: String) throws -> Certificate {
            let now = Date()
            var issuerValue = DER.Serializer()
            try issuerValue.serialize(ASN1UTF8String(Self.oidcIssuer))
            let issuerExtension = Certificate.Extension(
                oid: [1, 3, 6, 1, 4, 1, 57264, 1, 8], critical: false, value: ArraySlice(issuerValue.serializedBytes))
            return try Certificate(
                version: .v3, serialNumber: Certificate.SerialNumber(), publicKey: publicKey,
                notValidBefore: now - 60, notValidAfter: now + 600, issuer: rootName,
                subject: DistinguishedName(),
                signatureAlgorithm: .ecdsaWithSHA256,
                extensions: try Certificate.Extensions {
                    Critical(BasicConstraints.notCertificateAuthority)
                    Critical(KeyUsage(digitalSignature: true))
                    try ExtendedKeyUsage([.codeSigning])
                    Critical(SubjectAlternativeNames([.rfc822Name(email)]))
                    issuerExtension
                },
                issuerPrivateKey: .init(rootKey))
        }

        func trustedRoot() throws -> TrustedRoot {
            try TrustedRoot(
                mediaType: trustedRootMediaType01,
                certificateAuthorities: [FulcioCertificateAuthority(root: root)],
                certificateTransparencyLogs: [:], timestampAuthorities: [], transparencyLogs: [:])
        }
    }

    static func pem(_ cert: Certificate) throws -> String {
        try cert.serializeAsPEM().pemString + "\n"
    }

    static func token(_ claims: String) -> String {
        let payload = Data(claims.utf8).base64EncodedString()
            .replacingOccurrences(of: "+", with: "-").replacingOccurrences(of: "/", with: "_")
            .replacingOccurrences(of: "=", with: "")
        return "header.\(payload).signature"
    }

    /// sigstore-go's test token: `{"sub":"subject"}` plus a newline.
    static let subjectToken = "idtoken.eyJzdWIiOiJzdWJqZWN0In0K.stuff"

    /// A Fulcio that verifies the proof of possession over `subject` with
    /// the requested key, then answers with `[leaf, root]`.
    static func fulcio(
        _ ca: FakeFulcioCA, subject: String = "subject", detached: Bool = false
    ) -> TimestampingTests.FakeTransport {
        TimestampingTests.FakeTransport { request, _ in
            let body = try JSONValue(parsing: request.httpBody ?? Data())
            let keyRequest = body["publicKeyRequest"]
            guard let keyPEM = keyRequest?["publicKey"]?["content"]?.stringValue,
                let proof = keyRequest?["proofOfPossession"]?.stringValue.flatMap({ Data(base64Encoded: $0) })
            else { return (Data("bad request".utf8), 400, [:]) }
            let publicKey = try Certificate.PublicKey(pemEncoded: keyPEM)
            let verifier = try SignatureVerifier(publicKey: publicKey)
            guard verifier.verify(signature: proof, message: Data(subject.utf8)) else {
                return (Data("bad proof of possession".utf8), 400, [:])
            }
            let leaf = try ca.issue(for: publicKey, email: "signer@example.com")
            let chain = #"{"chain":{"certificates":[\#(try jsonString(Self.pem(leaf))),\#(try jsonString(Self.pem(ca.root)))]}}"#
            let field = detached ? "signedCertificateDetachedSct" : "signedCertificateEmbeddedSct"
            return (Data(#"{"\#(field)":\#(chain)}"#.utf8), 200, [:])
        }
    }

    static func jsonString(_ s: String) throws -> String {
        String(decoding: try JSONEncoder().encode(s), as: UTF8.self)
    }

    static func client(_ transport: any HTTPTransport, retries: UInt = 0) -> Fulcio {
        Fulcio(options: FulcioOptions(baseURL: baseURL, retries: retries, transport: transport))
    }

    // MARK: Requests

    @Test func requestsACertificate() async throws {
        let ca = try FakeFulcioCA()
        let transport = Self.fulcio(ca)
        let keypair = try EphemeralKeypair()
        let der = try await Self.client(transport).certificate(
            keypair: keypair, options: CertificateProviderOptions(idToken: Self.subjectToken))

        let cert = try Certificate(derEncoded: Array(der))
        #expect(cert.publicKey.pkixBytes == keypair.publicKey.pkixBytes)
        #expect(cert.issuer == ca.root.subject)

        let request = try #require(transport.requests.first)
        #expect(transport.requests.count == 1)
        #expect(request.url?.absoluteString == "https://fulcio.example.com/api/v2/signingCert")
        #expect(request.httpMethod == "POST")
        #expect(request.value(forHTTPHeaderField: "Authorization") == "Bearer \(Self.subjectToken)")
        #expect(request.value(forHTTPHeaderField: "Content-Type") == "application/json")
        #expect(request.value(forHTTPHeaderField: "User-Agent") == "sigstore-swift")
        let body = try JSONValue(parsing: try #require(request.httpBody))
        #expect(body["publicKeyRequest"]?["publicKey"]?["algorithm"]?.stringValue == "ECDSA")
        #expect(body["publicKeyRequest"]?["publicKey"]?["content"]?.stringValue == (try keypair.publicKeyPem()))
    }

    @Test(arguments: [
        Dev_Sigstore_Common_V1_PublicKeyDetails.pkixEcdsaP384Sha384, .pkixRsaPkcs1V152048Sha256, .pkixEd25519,
    ])
    func proofOfPossessionForOtherKeyTypes(algorithm: Dev_Sigstore_Common_V1_PublicKeyDetails) async throws {
        let ca = try FakeFulcioCA()
        let keypair = try EphemeralKeypair(options: EphemeralKeypairOptions(algorithm: algorithm))
        _ = try await Self.client(Self.fulcio(ca)).certificate(
            keypair: keypair, options: CertificateProviderOptions(idToken: Self.subjectToken))
    }

    @Test func detachedSCTChainIsAccepted() async throws {
        let ca = try FakeFulcioCA()
        _ = try await Self.client(Self.fulcio(ca, detached: true)).certificate(
            keypair: try EphemeralKeypair(), options: CertificateProviderOptions(idToken: Self.subjectToken))
    }

    @Test func verifiedEmailIsTheSubject() async throws {
        let ca = try FakeFulcioCA()
        for verified in ["true", #""true""#, #""True""#] {
            let token = Self.token(#"{"sub":"123","email":"me@example.com","email_verified":\#(verified)}"#)
            _ = try await Self.client(Self.fulcio(ca, subject: "me@example.com")).certificate(
                keypair: try EphemeralKeypair(), options: CertificateProviderOptions(idToken: token))
        }
    }

    // MARK: Token failures

    @Test(arguments: [
        "",  // no token
        "idtoken.notbase64.stuff",  // sigstore-go's malformed token
        "nodots",
        "header.eyJzdWIiOiJzdWJqZWN0In0=.sig",  // padded: RawURLEncoding rejects it
        token("not json"),
        token("[]"),
        token("null"),
        token("{}"),
        token(#"{"sub":""}"#),
        token(#"{"sub":1}"#),
        token(#"{"email":"me@example.com"}"#),
        token(#"{"email":"me@example.com","email_verified":false}"#),
        token(#"{"email":"me@example.com","email_verified":"yes"}"#),
        token(#"{"email":"me@example.com","email_verified":1}"#),
        token(#"{"sub":"subject","email_verified":null}"#),
    ])
    func unusableTokenFails(token: String) async throws {
        let transport = Self.fulcio(try FakeFulcioCA())
        await #expect(throws: (any Error).self) {
            try await Self.client(transport).certificate(
                keypair: try EphemeralKeypair(), options: CertificateProviderOptions(idToken: token))
        }
        #expect(transport.requests.isEmpty)
    }

    @Test func missingProviderOptionsFail() async throws {
        let transport = Self.fulcio(try FakeFulcioCA())
        await #expect(throws: (any Error).self) {
            try await Self.client(transport).certificate(keypair: try EphemeralKeypair(), options: nil)
        }
        #expect(transport.requests.isEmpty)
    }

    /// A keypair claiming Ed25519ph, which Fulcio cannot verify.
    private struct Ed25519phKeypair: Keypair {
        let base: EphemeralKeypair
        var hashAlgorithm: Dev_Sigstore_Common_V1_HashAlgorithm { .sha2512 }
        var signingAlgorithm: Dev_Sigstore_Common_V1_PublicKeyDetails { .pkixEd25519Ph }
        var hint: Data { base.hint }
        var keyAlgorithm: String { "ED25519" }
        var publicKey: SigstorePublicKey { base.publicKey }
        func publicKeyPem() throws -> String { try base.publicKeyPem() }
        func signData(_ data: Data) async throws -> (signature: Data, digest: Data) { try await base.signData(data) }
    }

    @Test func ed25519phIsRejected() async throws {
        let transport = Self.fulcio(try FakeFulcioCA())
        let keypair = Ed25519phKeypair(
            base: try EphemeralKeypair(options: EphemeralKeypairOptions(algorithm: .pkixEd25519)))
        await #expect(throws: (any Error).self) {
            try await Self.client(transport).certificate(
                keypair: keypair, options: CertificateProviderOptions(idToken: Self.subjectToken))
        }
        #expect(transport.requests.isEmpty)
    }

    // MARK: Response failures

    @Test(arguments: [
        (201, #"{}"#),
        (400, "bad"),
        (500, "internal error"),
        (200, ""),
        (200, "not json"),
        (200, "[]"),
        (200, "{}"),
        (200, #"{"signedCertificateEmbeddedSct":{"chain":{"certificates":[]}}}"#),
        (200, #"{"signedCertificateEmbeddedSct":{"chain":{"certificates":"x"}}}"#),
        (200, #"{"signedCertificateEmbeddedSct":{"chain":{"certificates":[1]}}}"#),
        (200, #"{"signedCertificateEmbeddedSct":{"chain":{"certificates":["not PEM"]}}}"#),
        (200, #"{"signedCertificateEmbeddedSct":[]}"#),
    ])
    func badResponseFails(status: Int, body: String) async throws {
        let transport = TimestampingTests.FakeTransport { _, _ in (Data(body.utf8), status, [:]) }
        await #expect(throws: (any Error).self) {
            try await Self.client(transport).certificate(
                keypair: try EphemeralKeypair(), options: CertificateProviderOptions(idToken: Self.subjectToken))
        }
    }

    @Test func errorBodyIsReported() async throws {
        let transport = TimestampingTests.FakeTransport { _, _ in (Data("internal error".utf8), 500, [:]) }
        do {
            _ = try await Self.client(transport).certificate(
                keypair: try EphemeralKeypair(), options: CertificateProviderOptions(idToken: Self.subjectToken))
            Issue.record("expected an error")
        } catch {
            #expect("\(error)".contains("Fulcio returned 500: internal error"))
        }
        #expect(transport.requests.count == 1)  // zero retries means one attempt
    }

    @Test func oversizedResponseFails() async throws {
        let ca = try FakeFulcioCA()
        let inner = Self.fulcio(ca)
        let transport = TimestampingTests.FakeTransport { request, _ in
            var (body, response) = try await inner.roundTrip(request)
            body.append(Data(repeating: 0x20, count: 1 << 20))
            return (body, response.statusCode, [:])
        }
        await #expect(throws: (any Error).self) {
            try await Self.client(transport).certificate(
                keypair: try EphemeralKeypair(), options: CertificateProviderOptions(idToken: Self.subjectToken))
        }
    }

    @Test func transientFailureIsRetried() async throws {
        let ca = try FakeFulcioCA()
        let inner = Self.fulcio(ca)
        let transport = TimestampingTests.FakeTransport { request, attempt in
            if attempt == 1 { return (Data("internal error".utf8), 500, [:]) }
            let (body, response) = try await inner.roundTrip(request)
            return (body, response.statusCode, [:])
        }
        _ = try await Self.client(transport, retries: 1).certificate(
            keypair: try EphemeralKeypair(), options: CertificateProviderOptions(idToken: Self.subjectToken))
        #expect(transport.requests.count == 2)
    }

    // MARK: Bundles

    @Test func bundleWithFulcioCertificateVerifies() async throws {
        let ca = try FakeFulcioCA()
        let keypair = try EphemeralKeypair()
        let content = PlainData(data: Data("qwerty".utf8))
        let signed = try await bundle(
            content, keypair: keypair,
            options: BundleOptions(
                certificateProvider: Self.client(Self.fulcio(ca)),
                certificateProviderOptions: CertificateProviderOptions(idToken: Self.subjectToken),
                trustedRoot: try ca.trustedRoot()))
        let cert = try Certificate(derEncoded: Array(signed.verificationMaterial.certificate.rawBytes))
        #expect(cert.publicKey.pkixBytes == keypair.publicKey.pkixBytes)

        // The identity in the certificate can be pinned.
        let verifier = try Verifier(trustedMaterial: try ca.trustedRoot(), options: [.withCurrentTime()])
        _ = try await verifier.verify(
            try Bundle(signed),
            policy: PolicyBuilder(
                .withArtifact(content.data),
                .withCertificateIdentity(
                    try CertificateIdentity(issuer: FakeFulcioCA.oidcIssuer, sanValue: "signer@example.com"))))
        await #expect(throws: (any Error).self) {
            try await verifier.verify(
                try Bundle(signed),
                policy: PolicyBuilder(
                    .withArtifact(content.data),
                    .withCertificateIdentity(
                        try CertificateIdentity(issuer: FakeFulcioCA.oidcIssuer, sanValue: "other@example.com"))))
        }
    }

    @Test func bundleWithCertificateFromUntrustedCAFails() async throws {
        let ca = try FakeFulcioCA()
        let other = try FakeFulcioCA()
        await #expect(throws: (any Error).self) {
            try await bundle(
                PlainData(data: Data("qwerty".utf8)), keypair: try EphemeralKeypair(),
                options: BundleOptions(
                    certificateProvider: Self.client(Self.fulcio(ca)),
                    certificateProviderOptions: CertificateProviderOptions(idToken: Self.subjectToken),
                    trustedRoot: try other.trustedRoot()))
        }
    }
}
