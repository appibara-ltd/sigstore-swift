import Foundation
import Testing

@testable import SigstoreBundle
@testable import SigstoreFulcio
@testable import SigstoreRoot
@testable import SigstoreVerify

/// Identity values must match exactly what sigstore-go matches: the same bytes,
/// and regular expressions with the meaning they have in Go.
@Suite("Identity matching")
struct IdentityMatchingTests {
    private func summary(san: String = "san", issuer: String = "issuer") -> Summary {
        var extensions = Extensions()
        extensions.issuer = issuer
        return Summary(certificateIssuer: "CN=ca", subjectAlternativeName: san, extensions: extensions)
    }

    /// Pairs that Swift's `==` considers equal and Go's does not.
    private static let equivalent = [
        ("https://github.com/K", "https://github.com/\u{212A}"),
        ("a;b", "a\u{037E}b"),
        ("caf\u{E9}", "cafe\u{301}"),
    ]

    @Test(arguments: equivalent)
    func canonicallyEquivalentValuesAreDifferent(_ expected: String, _ actual: String) throws {
        #expect(expected == actual)
        for (a, b) in [(expected, actual), (actual, expected)] {
            #expect(throws: ValueMismatchError.self) {
                try SubjectAlternativeNameMatcher(a).verify(summary(san: b))
            }
            #expect(throws: ValueMismatchError.self) { try IssuerMatcher(a).verify(summary(issuer: b)) }
            var left = Extensions()
            left.sourceRepositoryURI = a
            var right = Extensions()
            right.sourceRepositoryURI = b
            #expect(throws: CompareExtensionsError.self) { try compareExtensions(expected: left, actual: right) }
            #expect(throws: Never.self) { try compareExtensions(expected: left, actual: left) }
        }
        #expect(throws: Never.self) { try SubjectAlternativeNameMatcher(actual).verify(summary(san: actual)) }
        #expect(throws: Never.self) { try IssuerMatcher(actual).verify(summary(issuer: actual)) }
        #expect(try Pattern(expected) != Pattern(actual))
    }

    @Test func mediaTypesAreComparedAsBytes() throws {
        for version in ["0.1", "0.2", "0.3"] {
            let mediaType = "application/vnd.dev.sigstore.bundle+json;version=\(version)"
            #expect(try getBundleVersion(mediaType) == "v\(version)")
            let lookalike = mediaType.replacingOccurrences(of: ";", with: "\u{037E}")
            #expect(throws: (any Error).self) { try getBundleVersion(lookalike) }
        }
        let trustedRoot = "{\"mediaType\":\"application/vnd.dev.sigstore.trustedroot+json\u{037E}version=0.1\"}"
        #expect(throws: (any Error).self) { try TrustedRoot(json: Data(trustedRoot.utf8)) }
    }

    // MARK: Regular expressions

    private struct Vector: Decodable {
        let pattern: String
        let valid: Bool
        let matches: [String]?
        let mismatches: [String]?
    }

    /// What Go's regexp package does (scripts/regexp-vectors).
    @Test func patternsBehaveAsInGo() throws {
        let vectors = try JSONDecoder().decode([Vector].self, from: Fixtures.file("regexp.json"))
        var unsupported = 0
        for vector in vectors {
            let pattern: GoRegexp
            do {
                pattern = try GoRegexp(vector.pattern)
            } catch {
                if "\(error)".contains("not supported") {
                    unsupported += 1
                    continue
                }
                #expect(!vector.valid, "rejects \(vector.pattern.debugDescription): \(error)")
                continue
            }
            #expect(vector.valid, "accepts \(vector.pattern.debugDescription)")
            for input in vector.matches ?? [] {
                #expect(pattern.matches(input), "\(vector.pattern.debugDescription) on \(input.debugDescription)")
            }
            for input in vector.mismatches ?? [] {
                #expect(!pattern.matches(input), "\(vector.pattern.debugDescription) on \(input.debugDescription)")
            }
        }
        #expect(vectors.count > 600)
        #expect(unsupported < 20)
    }

    /// The values NSRegularExpression accepted and Go does not.
    @Test(arguments: [
        ("^https://github\\.com/o/r$", "https://github.com/o/r\n"),
        ("^id-\\d+$", "id-\u{0661}"),
        ("^\\w+$", "\u{0430}dmin"),
        ("^a\\sb$", "a\u{A0}b"),
        ("^[[:alpha:]]+$", "\u{0430}"),
    ])
    func looserMatchesAreRejected(_ pattern: String, _ value: String) throws {
        #expect(throws: ValueRegexMismatchError.self) {
            try SubjectAlternativeNameMatcher(regexp: pattern).verify(summary(san: value))
        }
        #expect(throws: ValueRegexMismatchError.self) {
            try IssuerMatcher(regexp: pattern).verify(summary(issuer: value))
        }
    }

    @Test(arguments: [
        "(?=a)", "(?!a)", "(?<=a)b", "(a)\\1", "a++", "\\Z", "(", "[a", "a{1001}",  // invalid in Go
        "\\p{L}", "[\\P{Greek}]", "(?i)\u{E9}", "(?i)[a-\u{E9}]",  // valid in Go, unsupported here
    ])
    func invalidAndUnsupportedPatternsThrow(_ pattern: String) {
        #expect(throws: (any Error).self) { try Pattern(pattern) }
        #expect(throws: (any Error).self) { try CertificateIdentity(issuer: "x", sanValue: "", sanRegex: pattern) }
        #expect(throws: (any Error).self) {
            try CertificateIdentity(issuer: "", issuerRegex: pattern, sanValue: "x", sanRegex: "")
        }
    }

    /// Exponential with backtracking, so these would never finish.
    @Test(arguments: ["^(a+)+$", "(a|aa)*b", "(a*)*(a*)*b"])
    func matchingTimeIsLinear(_ pattern: String) throws {
        #expect(try !Pattern(pattern).matches(String(repeating: "a", count: 5000) + "!"))
    }

    @Test(arguments: [
        String(repeating: "(", count: 50_000),
        String(repeating: "(?:", count: 2000) + "a" + String(repeating: ")*", count: 2000),
        "a" + String(repeating: "(?i)*", count: 2000),
        String(repeating: "(a{1000})", count: 200),
    ])
    func oversizedPatternsThrow(_ pattern: String) {
        #expect(throws: (any Error).self) { try Pattern(pattern) }
    }

    @Test func emptyPatternMatchesNothing() throws {
        #expect(try !Pattern("").matches(""))
    }
}
