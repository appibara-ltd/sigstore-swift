// Signed note / checkpoint parsing and verification. Port of rekor
// pkg/util/signed_note.go and pkg/util/checkpoint.go (Rekor v1 STH format).

import Crypto
import Foundation
import SigstoreCommon

/// A single signature line of a Rekor v1 signed note. Mirrors sumdb
/// `note.Signature` as used by rekor `util.SignedNote`.
public struct NoteSignature: Sendable {
    /// The signer's key name, as written on the signature line.
    public var name: String
    /// Big-endian key hint: first 4 bytes of SHA-256(PKIX public key).
    public var hash: UInt32
    /// The raw signature bytes, with the 4-byte key hint removed.
    public var signature: Data
}

/// A signed note: note text followed by one or more signature lines. Mirrors
/// rekor `util.SignedNote`.
public struct SignedNote: Sendable {
    /// The signed text, including its trailing newline.
    public var note: String
    /// The parsed signatures; never empty after parsing.
    public var signatures: [NoteSignature]

    /// Mirrors `SignedNote.UnmarshalText` (rekor v1.6.6, with #3085's strict
    /// signature lines). Works on the UTF-8 bytes, as Go does: Swift's
    /// `Character` splitting would treat "\r\n" as one character. `text` is
    /// a Swift `String`, so it is always valid UTF-8 (Go's `utf8.Valid`).
    public init(text: String) throws {
        let data = Array(text.utf8)
        let sep: [UInt8] = [0x0A, 0x0A]
        guard let split = lastIndex(of: sep, in: data) else {
            throw SigstoreError("malformed note")
        }
        let noteBytes = data[..<(split + 1)]
        let sigBlock = Array(data[(split + 2)...])
        guard let last = sigBlock.last, last == 0x0A else {
            throw SigstoreError("malformed note")
        }
        // Slices of text's UTF-8 cut at newlines: valid UTF-8.
        // swiftlint:disable:next optional_data_string_conversion
        note = String(decoding: noteBytes, as: UTF8.self)

        var sigs: [NoteSignature] = []
        for line in try scanLines(sigBlock) {
            // strings.CutPrefix(line, "\u2014 ")
            let prefix: [UInt8] = [0xE2, 0x80, 0x94, 0x20]
            guard line.starts(with: prefix) else {
                throw SigstoreError("parsing signature: missing signature prefix")
            }
            let rest = line.dropFirst(prefix.count)
            // strings.Cut(rest, " ")
            guard let space = rest.firstIndex(of: 0x20) else {
                throw SigstoreError("parsing signature: invalid signature line")
            }
            let nameBytes = rest[..<space]
            let sigText = rest[(space + 1)...]
            guard !nameBytes.isEmpty, !sigText.isEmpty else {
                throw SigstoreError("parsing signature: invalid signature line")
            }
            // Cut at ASCII bytes of valid UTF-8: still valid UTF-8.
            // swiftlint:disable:next optional_data_string_conversion
            let name = String(decoding: nameBytes, as: UTF8.self)
            // unicode.IsSpace: the Unicode White_Space property.
            guard !name.unicodeScalars.contains(where: { $0.properties.isWhitespace }) else {
                throw SigstoreError("parsing signature: invalid whitespace in name")
            }
            guard !sigText.contains(0x0D), !sigText.contains(0x0A) else {
                throw SigstoreError("parsing signature: invalid whitespace in signature")
            }
            // swiftlint:disable:next optional_data_string_conversion
            guard let sigBytes = Base64.decode(String(decoding: sigText, as: UTF8.self)) else {
                throw SigstoreError("decoding signature")
            }
            guard sigBytes.count >= 5 else {
                throw SigstoreError("signature is too small")
            }
            let hint = sigBytes.prefix(4).reduce(UInt32(0)) { $0 << 8 | UInt32($1) }
            sigs.append(NoteSignature(name: name, hash: hint, signature: Data(sigBytes.dropFirst(4))))
        }
        guard !sigs.isEmpty else {
            throw SigstoreError("no signatures found in input")
        }
        signatures = sigs
    }

    /// Mirrors `SignedNote.Verify`: every signature must carry the verifier's
    /// key hint and verify over the note text with the verifier's configured
    /// hash (rekor v1.6.6, #3124: no longer always SHA-256). Only RSA, ECDSA
    /// and Ed25519 keys are accepted.
    public func verify(_ verifier: SignatureVerifier) -> Bool {
        guard !signatures.isEmpty else { return false }
        switch verifier.key {
        case .rsaPKCS1v15, .ecdsaP256, .ecdsaP384, .ecdsaP521, .ed25519, .ed25519ph: break
        case .mlDSA, .x509MLDSA: return false
        }
        let msg = Data(note.utf8)
        let pkHash = SHA256.hash(data: verifier.publicKey.pkixBytes).prefix(4)
            .reduce(UInt32(0)) { $0 << 8 | UInt32($1) }
        for sig in signatures {
            guard sig.hash == pkHash else { return false }
            guard verifier.verify(signature: sig.signature, message: msg) else { return false }
        }
        return true
    }
}

/// The body of a Rekor v1 checkpoint (signed tree head). Mirrors rekor
/// `util.Checkpoint`.
public struct Checkpoint: Sendable {
    /// The log origin string (first line); never empty after parsing.
    public var origin: String
    /// The tree size the checkpoint commits to.
    public var size: UInt64
    /// The Merkle root hash, base64-decoded.
    public var hash: [UInt8]
    /// Any extension lines after the root hash, up to the first empty line.
    public var otherContent: [String]

    /// Mirrors `Checkpoint.UnmarshalCheckpoint` (rekor v1.6.6, with #3084's
    /// size bound), on the UTF-8 bytes as Go does.
    public init(text: String) throws {
        var rem = ArraySlice(text.utf8)
        func cutLine() -> ArraySlice<UInt8>? {  // bytes.Cut(rem, "\n")
            guard let nl = rem.firstIndex(of: 0x0A) else { return nil }
            defer { rem = rem[(nl + 1)...] }
            return rem[..<nl]
        }
        guard let originBytes = cutLine(), let sizeBytes = cutLine(), let hashBytes = cutLine() else {
            throw SigstoreError("invalid checkpoint - too few newlines")
        }
        guard !originBytes.isEmpty else {
            throw SigstoreError("invalid checkpoint - empty ecosystem")
        }
        // A uint64 in base 10 has at most 20 digits. strconv.ParseUint(s, 10,
        // 64) takes ASCII digits only (no sign, unlike Swift's UInt64(_:)).
        guard (1...20).contains(sizeBytes.count) else {
            throw SigstoreError("invalid checkpoint - size invalid")
        }
        var size: UInt64 = 0
        for byte in sizeBytes {
            guard (0x30...0x39).contains(byte) else { throw SigstoreError("invalid checkpoint - size invalid") }
            let (times10, overflow1) = size.multipliedReportingOverflow(by: 10)
            let (sum, overflow2) = times10.addingReportingOverflow(UInt64(byte - 0x30))
            guard !overflow1, !overflow2 else { throw SigstoreError("invalid checkpoint - size invalid") }
            size = sum
        }
        // Cut at newlines of valid UTF-8: still valid UTF-8.
        // swiftlint:disable:next optional_data_string_conversion
        guard let h = Base64.decode(String(decoding: hashBytes, as: UTF8.self)) else {
            throw SigstoreError("invalid checkpoint - invalid hash")
        }
        // swiftlint:disable:next optional_data_string_conversion
        origin = String(decoding: originBytes, as: UTF8.self)
        self.size = size
        hash = Array(h)
        var other: [String] = []
        while !rem.isEmpty {
            let line: ArraySlice<UInt8>
            if let l = cutLine() {
                line = l
            } else {  // last line without a newline
                line = rem
                rem = []
            }
            if line.isEmpty { break }
            // swiftlint:disable:next optional_data_string_conversion
            other.append(String(decoding: line, as: UTF8.self))
        }
        otherContent = other
    }
}

/// Mirrors rekor `util.SignedCheckpoint`.
public struct SignedCheckpoint: Sendable {
    /// The checkpoint parsed from the signed note's text.
    public var checkpoint: Checkpoint
    /// The signed note that carries the checkpoint and its signatures.
    public var signedNote: SignedNote

    /// Parses a signed checkpoint: the signed note, then the checkpoint in its
    /// text. Signatures are not verified here; call `signedNote.verify(_:)`.
    ///
    /// - Throws: When the note or the checkpoint body is malformed.
    public init(text: String) throws {
        let note: SignedNote
        do {
            note = try SignedNote(text: text)
        } catch {
            throw SigstoreError("unmarshalling signed note", underlying: error)
        }
        do {
            checkpoint = try Checkpoint(text: note.note)
        } catch {
            throw SigstoreError("unmarshalling checkpoint", underlying: error)
        }
        signedNote = note
    }
}

/// `bufio.Scanner` with `ScanLines` over `data`: lines split at "\n" with
/// one trailing "\r" dropped, a final unterminated line kept, and lines
/// longer than `bufio.MaxScanTokenSize` (64 KiB, newline included) rejected.
private func scanLines(_ data: [UInt8]) throws -> [ArraySlice<UInt8>] {
    let maxTokenSize = 64 * 1024
    var lines: [ArraySlice<UInt8>] = []
    var rem = data[...]
    while !rem.isEmpty {
        let nl = rem.firstIndex(of: 0x0A)
        var line = rem[..<(nl ?? rem.endIndex)]
        guard line.count + (nl == nil ? 0 : 1) <= maxTokenSize else {
            throw SigstoreError("reading signed note: token too long")
        }
        if line.last == 0x0D { line = line.dropLast() }
        lines.append(line)
        rem = nl.map { rem[($0 + 1)...] } ?? []
    }
    return lines
}

private func lastIndex(of needle: [UInt8], in haystack: [UInt8]) -> Int? {
    guard haystack.count >= needle.count else { return nil }
    var i = haystack.count - needle.count
    while i >= 0 {
        if Array(haystack[i..<(i + needle.count)]) == needle { return i }
        i -= 1
    }
    return nil
}
