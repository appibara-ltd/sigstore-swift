import Foundation
import Testing

@testable import SigstoreCommon
@testable import SigstoreSign
@testable import SigstoreVerify

/// Fixed-width number formatting, written without `String(format:)` (its
/// `CVarArg` is unsafe under strict memory safety).
@Suite struct FormattingTests {
    @Test func hexIsZeroPaddedToTheIntegerWidth() {
        for value: UInt32 in [0, 1, 0xF, 0x10, 0xABC, 0x00AB_CDEF, 0x8000_0000, .max] {
            #expect(Hex.encode(value) == String(format: "%08x", value))
        }
        for value: UInt16 in [0, 0x1F, 0x3C, 0x2028, .max] {
            #expect(Hex.encode(value) == String(format: "%04x", UInt32(value)))
        }
    }

    @Test func canonicalJSONEscapesControlCharacters() throws {
        let out = try JSONCanonicalizer.transform(Data(#"["\u0000\u0001\u001F\b\u2028"]"#.utf8))
        #expect(out == Data("[\"\\u0000\\u0001\\u001f\\b\u{2028}\"]".utf8))
    }

    @Test func canonicalJSONTellsBooleansFromNumbers() throws {
        let out = try JSONCanonicalizer.transform(Data("[true,1,false,0]".utf8))
        #expect(out == Data("[true,1,false,0]".utf8))
    }

    @Test func goJSONStringEscapesLikeEncodingJSON() {
        #expect(goJSONString("\u{1}<>&\u{2028}\u{2029}\u{1F}é") == #""\u0001\u003c\u003e\u0026\u2028\u2029\u001fé""#)
    }

    @Test(arguments: [
        (0.0, "1970-01-01T00:00:00Z"),
        (0.5, "1970-01-01T00:00:00.5Z"),
        (1.0 / 1024, "1970-01-01T00:00:00.000976563Z"),  // leading zeros kept
        (-0.25, "1969-12-31T23:59:59.75Z"),
    ])
    func rfc3339NanoPadsTheFraction(seconds: Double, expected: String) {
        #expect(formatRFC3339Nano(Date(timeIntervalSince1970: seconds)) == expected)
    }
}
