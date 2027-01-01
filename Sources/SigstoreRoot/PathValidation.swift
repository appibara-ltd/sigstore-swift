// Limits around swift-certificates' path validator, which has none of its own
// and is given certificates and times from untrusted input.

import Foundation
import SigstoreCommon
import Synchronization
import X509

/// Mirrors Go crypto/x509 `maxChainSignatureChecks`.
let maxChainSignatureChecks = 100

/// The intermediates for one path validation, with a limit on how many
/// candidate issuers it may try.
///
/// The validator explores every path. Certificates that share a name and a
/// key all issue each other, so n of them have n! paths; Go stops after
/// ``maxChainSignatureChecks`` signature checks. The validator checks at most
/// one signature for each candidate this store returns, so once the limit
/// would be passed the store returns none and the search ends.
struct BoundedIntermediates: CustomCertificateStore {
    private final class Budget: Sendable {
        let remaining = Mutex(maxChainSignatureChecks)
        let exhausted = Mutex(false)
    }

    private var certificates: [DistinguishedName: [Certificate]] = [:]
    private let budget = Budget()

    /// Exact duplicates are dropped, as in Go's `CertPool`.
    init(_ certificates: [Certificate]) {
        append(contentsOf: certificates)
    }

    /// Whether the search was cut short.
    var limitReached: Bool { budget.exhausted.withLock { $0 } }

    subscript(subject: DistinguishedName) -> [Certificate]? {
        get async {
            guard let candidates = certificates[subject] else { return nil }
            let allowed = budget.remaining.withLock { remaining in
                guard candidates.count <= remaining else {
                    remaining = 0
                    return false
                }
                remaining -= candidates.count
                return true
            }
            guard allowed else {
                budget.exhausted.withLock { $0 = true }
                return nil
            }
            return candidates
        }
    }

    func contains(_ certificate: Certificate) async -> Bool {
        certificates[certificate.subject]?.contains(certificate) ?? false
    }

    mutating func append(contentsOf newCertificates: some Sequence<Certificate>) {
        var seen = Set(certificates.values.joined())
        for certificate in newCertificates where seen.insert(certificate).inserted {
            certificates[certificate.subject, default: []].append(certificate)
        }
    }

    static func == (a: Self, b: Self) -> Bool { a.budget === b.budget && a.certificates == b.certificates }

    func hash(into hasher: inout Hasher) { hasher.combine(ObjectIdentifier(budget)) }
}

/// Throws unless `time` is in the years 1 to 9999. `RFC5280Policy` converts
/// its validation time to a GeneralizedTime, rounded to the second, and traps
/// when that has no such encoding.
func checkValidationTime(_ time: Date) throws {
    let seconds = time.timeIntervalSince1970
    // 0001-01-01T00:00:00Z ... 9999-12-31T23:59:59Z
    guard seconds >= -62_135_596_800, seconds <= 253_402_300_799 else {
        throw SigstoreError("x509: validation time is out of range")
    }
}
