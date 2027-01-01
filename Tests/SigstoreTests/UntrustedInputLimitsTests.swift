import Crypto
import Foundation
import Testing
import X509

@testable import SigstoreBundle
@testable import SigstoreCommon
@testable import SigstoreRoot
@testable import SigstoreTLog
@testable import SigstoreVerify

/// Input that used to stall or crash the process must be rejected, and
/// ordinary input close to the limits must still be accepted.
@Suite("Limits on untrusted input")
struct UntrustedInputLimitsTests {
    private func message(_ body: () async throws -> Void) async -> String {
        do {
            try await body()
            return "no error"
        } catch {
            return "\(error)"
        }
    }

    // MARK: BER

    /// X.690 §8.1.3.2: the length covers the whole contents.
    @Test(arguments: [
        [0x30, 0x02, 0x04, 0x02, 0xAA, 0xBB],
        [0x30, 0x02, 0x30, 0x80, 0x02, 0x01, 0x01, 0x00, 0x00],
        [0x30, 0x80, 0x30, 0x02, 0x04, 0x01, 0xAA, 0x00, 0x00],
    ] as [[UInt8]])
    func berChildMayNotOutgrowItsParent(_ input: [UInt8]) async {
        #expect(await message { _ = try ber2der(input) }.contains("extends past the end of its parent"))
    }

    @Test func berChildMayEndWithItsParent() throws {
        let der: [UInt8] = [0x30, 0x06, 0x30, 0x04, 0x04, 0x02, 0xAA, 0xBB]
        #expect(try ber2der(der) == der)
        // An indefinite-length child that exactly fills a definite-length parent.
        #expect(try ber2der([0x30, 0x07, 0x30, 0x80, 0x02, 0x01, 0x01, 0x00, 0x00]) == [0x30, 0x05, 0x30, 0x03, 0x02, 0x01, 0x01])
    }

    // MARK: Combining marks

    /// "a" followed by `count` marks of alternating combining classes.
    private func marks(_ count: Int) -> String {
        var scalars = "a".unicodeScalars
        for i in 0..<count { scalars.append(i % 2 == 0 ? "\u{0301}" : "\u{0316}") }
        return String(scalars)
    }

    @Test func combiningMarkRunLimit() throws {
        let limit = String.maxCombiningSequence
        let longest = marks(limit)
        #expect(longest.unicodeScalars.count == limit + 1)
        #expect(try JSONValue(parsing: Data("{\"\(longest)\":1}".utf8))[longest] == .number("1"))
        // The run is what counts, not the number of marks in the string.
        #expect(throws: Never.self) { try JSONValue(parsing: Data("[\"\(longest + longest)\"]".utf8)) }
        for json in ["{\"\(marks(limit + 1))\":1}", "[\"\(marks(limit + 1))\"]"] {
            #expect(throws: (any Error).self) { try JSONValue(parsing: Data(json.utf8)) }
        }
        // Escaped, and with characters that only decompose to marks.
        for mark in ["\\u0301", "\u{0F73}", "\u{0F75}", "\u{0F81}", "\u{0344}"] {
            let key = "a" + String(repeating: mark, count: limit + 1)
            #expect(throws: (any Error).self) { try JSONValue(parsing: Data("{\"\(key)\":1}".utf8)) }
        }
    }

    @Test func untrustedDocumentsRejectLongCombiningMarkRuns() async {
        let json = Data("{\"\(marks(20_000))\":1}".utf8)
        let expected = "too many consecutive combining marks"
        #expect(await message { _ = try SigstoreBundle.Bundle(json: json) }.contains(expected))
        #expect(await message { _ = try TrustedRoot(json: json) }.contains(expected))
        #expect(await message { _ = try Statement(json: json) }.contains(expected))
        #expect(await message { _ = try Statement.lite(json: json) }.contains(expected))
        #expect(await message { _ = try RekorV1Body.parse(json) }.contains("not a JSON object"))
    }

    // MARK: Certificate paths

    /// Certificates with one name and one key, which therefore all issue each
    /// other, plus a leaf they issued.
    private struct PKI {
        let start = Date(timeIntervalSince1970: 1_600_000_000)
        let end = Date(timeIntervalSince1970: 1_900_000_000)
        let now = Date(timeIntervalSince1970: 1_700_000_000)
        let rootKey = Certificate.PrivateKey(P256.Signing.PrivateKey())
        let caKey = Certificate.PrivateKey(P256.Signing.PrivateKey())

        func name(_ cn: String) throws -> DistinguishedName { try DistinguishedName { CommonName(cn) } }

        func issue(
            _ subject: String, _ key: Certificate.PrivateKey, by issuer: String, _ issuerKey: Certificate.PrivateKey,
            serial: Int, isCA: Bool = true
        ) throws -> Certificate {
            try Certificate(
                version: .v3, serialNumber: .init(serial), publicKey: key.publicKey,
                notValidBefore: start, notValidAfter: end, issuer: name(issuer), subject: name(subject),
                signatureAlgorithm: .ecdsaWithSHA256,
                extensions: try Certificate.Extensions {
                    if isCA {
                        Critical(BasicConstraints.isCertificateAuthority(maxPathLength: nil))
                        KeyUsage(keyCertSign: true)
                    } else {
                        try ExtendedKeyUsage([.codeSigning])
                    }
                    SubjectAlternativeNames([.dnsName("\(serial).example")])
                },
                issuerPrivateKey: issuerKey)
        }

        func root() throws -> Certificate { try issue("root", rootKey, by: "root", rootKey, serial: 1) }
        func intermediate() throws -> Certificate { try issue("ca", caKey, by: "root", rootKey, serial: 2) }
        func leaf() throws -> Certificate {
            try issue("leaf", .init(P256.Signing.PrivateKey()), by: "ca", caKey, serial: 3, isCA: false)
        }
        func crossSigned(_ count: Int) throws -> [Certificate] {
            try (0..<count).map { try issue("ca", caKey, by: "ca", caKey, serial: 100 + $0) }
        }
    }

    @Test func certificatePathSearchIsBounded() async throws {
        let pki = PKI()
        // 12 certificates have more than 10^8 paths.
        let authority = FulcioCertificateAuthority(root: try pki.root(), intermediates: try pki.crossSigned(12))
        let error = await message { _ = try await authority.verify(pki.leaf(), observerTimestamp: pki.now) }
        #expect(error.contains("signature check attempts limit reached"), "\(error)")
    }

    @Test func tooManyCandidateIssuersFail() async throws {
        let pki = PKI()
        let authority = FulcioCertificateAuthority(
            root: try pki.root(), intermediates: try pki.crossSigned(maxChainSignatureChecks + 1))
        let error = await message { _ = try await authority.verify(pki.leaf(), observerTimestamp: pki.now) }
        #expect(error.contains("signature check attempts limit reached"), "\(error)")
    }

    @Test func ordinaryIntermediatesStillVerify() async throws {
        let pki = PKI()
        let intermediate = try pki.intermediate()
        let unrelated = try (0..<150).map { try pki.issue("other \($0)", pki.caKey, by: "root", pki.rootKey, serial: 500 + $0) }
        for intermediates in [
            [intermediate],
            Array(repeating: intermediate, count: 200),  // exact duplicates count once
            unrelated + [intermediate],  // other names are never tried
            try pki.crossSigned(2) + [intermediate],
        ] {
            let authority = FulcioCertificateAuthority(root: try pki.root(), intermediates: intermediates)
            let chains = try await authority.verify(pki.leaf(), observerTimestamp: pki.now)
            #expect(chains.first?.last == authority.root)
        }
        // Without the real intermediate there is an ordinary failure.
        let authority = FulcioCertificateAuthority(root: try pki.root(), intermediates: unrelated)
        let error = await message { _ = try await authority.verify(pki.leaf(), observerTimestamp: pki.now) }
        #expect(error.contains("certificate verification failed"), "\(error)")
    }

    // MARK: Validation time

    @Test(arguments: [253_402_300_799.5, 253_402_300_800, 1e18, -62_135_596_801, -.infinity, .infinity, .nan])
    func validationTimeOutOfRangeFails(_ seconds: Double) async throws {
        let pki = PKI()
        let authority = FulcioCertificateAuthority(root: try pki.root(), intermediates: [try pki.intermediate()])
        let error = await message {
            _ = try await authority.verify(pki.leaf(), observerTimestamp: Date(timeIntervalSince1970: seconds))
        }
        #expect(error.contains("validation time is out of range"), "\(error)")
    }

    /// The extremes that are in range reach the validator and do not trap.
    @Test(arguments: [253_402_300_799.0, -62_135_596_800])
    func extremeValidationTimesAreOrdinaryFailures(_ seconds: Double) async throws {
        let pki = PKI()
        let authority = FulcioCertificateAuthority(root: try pki.root(), intermediates: [try pki.intermediate()])
        let error = await message {
            _ = try await authority.verify(pki.leaf(), observerTimestamp: Date(timeIntervalSince1970: seconds))
        }
        #expect(error.contains("certificate verification failed"), "\(error)")
    }

    /// The same two limits on the timestamp authority path, where the
    /// certificates and the time come from the token itself.
    @Test func timestampVerificationUsesTheSameLimits() async throws {
        let tsa = try TestTSA()
        let pki = PKI()
        let artifact = Array("signature bytes".utf8)
        let response = Array(try tsa.response(for: artifact))
        func verify(intermediates: [Certificate], time: Date?) async throws {
            var opts = TSAVerification.VerifyOpts(intermediates: intermediates, roots: [tsa.root])
            opts.currentTime = time
            _ = try await TSAVerification.verifyTimestampResponse(response, artifact: artifact, opts: opts)
        }
        try await verify(intermediates: [tsa.intermediate], time: nil)
        let late = await message {
            try await verify(intermediates: [tsa.intermediate], time: Date(timeIntervalSince1970: 253_402_300_800))
        }
        #expect(late.contains("validation time is out of range"), "\(late)")

        let imposters = try (0..<12).map {
            try pki.issue(
                "sigstore-swift test TSA intermediate", tsa.intermediateKey.certificateKey,
                by: "sigstore-swift test TSA intermediate", tsa.intermediateKey.certificateKey, serial: 100 + $0)
        }
        // The genuine intermediate must not be in the token, or a valid chain exists.
        let bare = Array(try tsa.response(for: artifact, .init(embedCertificates: false)))
        let bomb = await message {
            let opts = TSAVerification.VerifyOpts(
                tsaCertificate: tsa.leaf, intermediates: imposters, roots: [tsa.root])
            _ = try await TSAVerification.verifyTimestampResponse(bare, artifact: artifact, opts: opts)
        }
        #expect(bomb.contains("signature check attempts limit reached"), "\(bomb)")
    }
}
