import Crypto
import Foundation
import Sigstore
import SwiftASN1
import Testing
import X509

/// ML-DSA-65/87 keys in X.509 certificates (swift-certificates >= 1.22,
/// verified by swift-crypto). swift-certificates has no ML-DSA-44.
@Suite("ML-DSA certificates")
struct MLDSACertificateTests {
    private static let start = Date(timeIntervalSince1970: 1_600_000_000)
    private static let end = Date(timeIntervalSince1970: 1_900_000_000)
    private static let message = Data("sigstore-swift ML-DSA certificate message".utf8)

    private static func critical(_ e: some CertificateExtensionConvertible) throws -> Certificate.Extension {
        var ext = try e.makeCertificateExtension()
        ext.critical = true
        return ext
    }

    /// root → intermediate → leaf (code signing), every key of `kind`.
    private static func chain(_ kind: TSAKey.Kind) throws -> (root: Certificate, intermediate: Certificate,
        leaf: Certificate, leafKey: TSAKey)
    {
        let rootKey = try TSAKey(kind), intermediateKey = try TSAKey(kind), leafKey = try TSAKey(kind)
        let rootName = try DistinguishedName { CommonName("ML-DSA test root") }
        let intermediateName = try DistinguishedName { CommonName("ML-DSA test intermediate") }
        let root = try Certificate(
            version: .v3, serialNumber: .init(bytes: [0x01]), publicKey: rootKey.publicKey,
            notValidBefore: start, notValidAfter: end, issuer: rootName, subject: rootName,
            signatureAlgorithm: rootKey.signatureAlgorithm,
            extensions: try Certificate.Extensions {
                Critical(BasicConstraints.isCertificateAuthority(maxPathLength: nil))
                KeyUsage(keyCertSign: true)
            },
            issuerPrivateKey: rootKey.certificateKey)
        let intermediate = try Certificate(
            version: .v3, serialNumber: .init(bytes: [0x02]), publicKey: intermediateKey.publicKey,
            notValidBefore: start, notValidAfter: end, issuer: rootName, subject: intermediateName,
            signatureAlgorithm: rootKey.signatureAlgorithm,
            extensions: try Certificate.Extensions([
                try critical(BasicConstraints.isCertificateAuthority(maxPathLength: 0)),
                try KeyUsage(keyCertSign: true).makeCertificateExtension(),
                try ExtendedKeyUsage([.codeSigning]).makeCertificateExtension(),
            ]),
            issuerPrivateKey: rootKey.certificateKey)
        let leaf = try Certificate(
            version: .v3, serialNumber: .init(bytes: [0x03]), publicKey: leafKey.publicKey,
            notValidBefore: start, notValidAfter: end, issuer: intermediateName,
            subject: try DistinguishedName { CommonName("ML-DSA test signer") },
            signatureAlgorithm: intermediateKey.signatureAlgorithm,
            extensions: try Certificate.Extensions([
                try critical(BasicConstraints.notCertificateAuthority),
                try KeyUsage(digitalSignature: true).makeCertificateExtension(),
                try ExtendedKeyUsage([.codeSigning]).makeCertificateExtension(),
            ]),
            issuerPrivateKey: intermediateKey.certificateKey)
        return (root, intermediate, leaf, leafKey)
    }

    @Test(arguments: [TSAKey.Kind.mlDSA65, .mlDSA87])
    func certificateKeyVerifiesPureMLDSA(_ kind: TSAKey.Kind) throws {
        let c = try Self.chain(kind)
        // Round-trips through DER: the parsed key is an ML-DSA key.
        let leaf = try Certificate(derEncoded: try c.leaf.serializeAsPEM().derBytes)
        let verifier = try SignatureVerifier(publicKey: leaf.publicKey)
        #expect(verifier.isMLDSA)
        let sig = try c.leafKey.sign(Array(Self.message))
        #expect(verifier.verify(signature: sig, message: Self.message))
        #expect(!verifier.verify(signature: sig, message: Self.message + Data([0])))
        var tampered = sig
        tampered[0] ^= 1
        #expect(!verifier.verify(signature: tampered, message: Self.message))
        // sigstore MLDSAVerifier: no WithDigest.
        #expect(throws: (any Error).self) { try verifier.verify(signature: sig, digest: Array(SHA256.hash(data: Self.message))) }
    }

    /// An ML-DSA-65 signature does not verify under an ML-DSA-87 key.
    @Test func otherParameterSetFails() throws {
        let k65 = try Self.chain(.mlDSA65), k87 = try Self.chain(.mlDSA87)
        let verifier = try SignatureVerifier(publicKey: k87.leaf.publicKey)
        #expect(!verifier.verify(signature: try k65.leafKey.sign(Array(Self.message)), message: Self.message))
    }

    /// swift-certificates validates ML-DSA-signed CA chains.
    @Test(arguments: [TSAKey.Kind.mlDSA65, .mlDSA87])
    func mlDSAFulcioChainVerifies(_ kind: TSAKey.Kind) async throws {
        let c = try Self.chain(kind)
        let chains = try await FulcioCertificateAuthority(root: c.root, intermediates: [c.intermediate])
            .verify(c.leaf, observerTimestamp: Date(timeIntervalSince1970: 1_750_000_000))
        #expect(chains.first?.count == 3)
    }

    @Test func mlDSAFulcioChainUnderOtherRootFails() async throws {
        let c = try Self.chain(.mlDSA65), other = try Self.chain(.mlDSA65)
        await #expect(throws: (any Error).self) {
            _ = try await FulcioCertificateAuthority(root: other.root, intermediates: [c.intermediate])
                .verify(c.leaf, observerTimestamp: Date(timeIntervalSince1970: 1_750_000_000))
        }
    }

    /// sigstore-go v1.4.2 `getSignatureVerifier` (#715): ML-DSA keys are not
    /// supported for v0.x bundles, even with a valid signature.
    @Test func mlDSALeafInV03BundleIsRejected() throws {
        let c = try Self.chain(.mlDSA65)
        let sig = try c.leafKey.sign(Array(Self.message))
        let json: [String: Any] = [
            "mediaType": "application/vnd.dev.sigstore.bundle.v0.3+json",
            "verificationMaterial": [
                "certificate": ["rawBytes": Data(try c.leaf.serializeAsPEM().derBytes).base64EncodedString()],
                "tlogEntries": [] as [Any],
            ],
            "messageSignature": [
                "messageDigest": [
                    "algorithm": "SHA2_256", "digest": Data(SHA256.hash(data: Self.message)).base64EncodedString(),
                ],
                "signature": Data(sig).base64EncodedString(),
            ],
        ]
        let bundle = try Fixtures.bundle(from: json)
        let root = try TrustedRoot(
            mediaType: trustedRootMediaType01, certificateAuthorities: [], certificateTransparencyLogs: [:],
            timestampAuthorities: [], transparencyLogs: [:])
        #expect {
            try verifySignatureWithArtifacts(
                bundle.signatureContent(), bundle.verificationContent(), trustedMaterial: root,
                artifacts: [Self.message])
        } throws: { "\($0)".contains("ML-DSA keys are not supported for v1 bundles") }
    }
}
