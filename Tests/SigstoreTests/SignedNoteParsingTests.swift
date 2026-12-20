import Foundation
import Sigstore
import Testing

/// rekor v1.6.6 `SignedNote.UnmarshalText` / `Checkpoint.UnmarshalCheckpoint`
/// strictness: rekor #3085 (signature lines) and #3084 (size line), from
/// rekor `pkg/util/checkpoint_test.go`, plus byte-level splitting cases.
struct SignedNoteParsingTests {
    private static let body = "Banana Checkpoint v1\n9944\ndGhlIHZpZXcgZnJvbSB0aGUgdHJlZSB0b3BzIGlzIGdyZWF0IQ==\n\n"
    private static let sig =
        "pOhM+S/mYjEYtQsOF4lL8o/dR+nbjoz5Cvg/n486KIismpVq0s4wxBaakmryI7zThjWAqRUyECPL3WSEcVDEBQ=="

    @Test func validSignatureLineParses() throws {
        let sc = try SignedCheckpoint(text: Self.body + "\u{2014} name \(Self.sig)\n")
        #expect(sc.signedNote.signatures.map(\.name) == ["name"])
        #expect(sc.checkpoint.size == 9944)
    }

    /// bufio.Scanner drops one trailing "\r" from each line.
    @Test func crlfSignatureLineParses() throws {
        let sn = try SignedNote(text: Self.body + "\u{2014} name \(Self.sig)\r\n")
        #expect(sn.signatures.map(\.name) == ["name"])
    }

    @Test(arguments: [
        ("missing space after em-dash", "\u{2014}name \(sig)\n"),
        ("non-space whitespace in signature line", "\u{2014}\tname\t\(sig)\n"),
        ("trailing garbage on signature line", "\u{2014} name \(sig) extra\n"),
        ("double space between name and signature", "\u{2014} name  \(sig)\n"),
        ("Unicode whitespace in name", "\u{2014} na\u{00A0}me \(sig)\n"),
        ("tab in name", "\u{2014} na\tme \(sig)\n"),
        ("empty name", "\u{2014}  \(sig)\n"),
        ("empty signature", "\u{2014} name \n"),
        ("carriage return inside signature", "\u{2014} name pOhM\r\(sig)\n"),
        ("combining mark after prefix space", "\u{2014} \u{0301}name\u{2003}\(sig)\n"),
        ("line over 64 KiB", "\u{2014} \(String(repeating: "a", count: 64 * 1024)) \(sig)\n"),
    ])
    func malformedSignatureLineFails(_ desc: String, _ lines: String) {
        #expect(throws: (any Error).self, Comment(rawValue: desc)) { try SignedNote(text: Self.body + lines) }
    }

    @Test(arguments: [
        ("size over 20 digits", "Log\n\(String(repeating: "1", count: 21))\nYmFuYW5hcw==\n"),
        ("size with plus sign", "Log\n+5\nYmFuYW5hcw==\n"),
        ("size with minus sign", "Log\n-5\nYmFuYW5hcw==\n"),
        ("empty size", "Log\n\nYmFuYW5hcw==\n"),
        ("size overflowing uint64", "Log\n18446744073709551616\nYmFuYW5hcw==\n"),
        ("CRLF is not a line break of its own", "Log\r\n5\r\nYmFuYW5hcw==\r\n"),
        ("too few newlines", "Log\n5\nYmFuYW5hcw=="),
        ("empty origin", "\n5\nYmFuYW5hcw==\n"),
    ])
    func malformedCheckpointFails(_ desc: String, _ text: String) {
        #expect(throws: (any Error).self, Comment(rawValue: desc)) { try Checkpoint(text: text) }
    }

    @Test func checkpointFieldsAndExtensions() throws {
        let c = try Checkpoint(text: "Log\n18446744073709551615\nYmFuYW5hcw==\next1\next2\n\nignored\n")
        #expect(c.origin == "Log")
        #expect(c.size == UInt64.max)
        #expect(c.hash == Array("bananas".utf8))
        #expect(c.otherContent == ["ext1", "ext2"])
        // A last extension line without a newline is kept, as in Go.
        #expect(try Checkpoint(text: "Log\n1\nYmFuYW5hcw==\next").otherContent == ["ext"])
    }

    /// rekor `TestUnmarshalCheckpointLargeInvalidSize`: a 1 MiB size line is
    /// rejected without quoting it into the error.
    @Test func largeInvalidSizeLine() {
        let text = "Log Checkpoint v0\n" + String(repeating: "\u{FFFD}", count: 1 << 18)
            + "\nYmFuYW5hcw==\n\n\u{2014} name \(Self.sig)\n"
        #expect {
            try SignedCheckpoint(text: text)
        } throws: { "\($0)".utf8.count <= 256 }
    }
}
