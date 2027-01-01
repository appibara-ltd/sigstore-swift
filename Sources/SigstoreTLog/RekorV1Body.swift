// Decoding of Rekor v1 canonicalized entry bodies.
//
// sigstore-go uses rekor's go-openapi models (`models.UnmarshalProposedEntry`,
// `types.UnmarshalEntry`) and validates required fields with the OpenAPI
// schema. Here we decode only the kinds sigstore-go's `ValidateEntry`
// accepts and enforce the fields its verification path reads.

import Foundation
import SigstoreCommon

/// `dsse` v0.0.1 (rekor pkg/types/dsse/v0.0.1).
public struct DSSEV001: Sendable {
    /// One signature of a `dsse` v0.0.1 entry.
    public struct Signature: Sendable {
        /// Base64 signature string.
        public var signature: String
        /// PEM bytes (the JSON value is base64 of the PEM).
        public var verifierPEM: Data
    }
    /// The envelope signatures; never empty after parsing.
    public var signatures: [Signature]
    /// The payload hash algorithm (`sha256`), if the body records one.
    public var payloadHashAlgorithm: String?
    /// The hex payload hash, if the body records one.
    public var payloadHashValue: String?
    /// The envelope hash algorithm (`sha256`), if the body records one.
    public var envelopeHashAlgorithm: String?
    /// The hex envelope hash, if the body records one.
    public var envelopeHashValue: String?
}

/// `hashedrekord` v0.0.1.
public struct HashedRekordV001: Sendable {
    /// The signature bytes, base64-decoded from `spec.signature.content`.
    public var signatureContent: Data
    /// The PEM certificate or public key, base64-decoded from
    /// `spec.signature.publicKey.content`.
    public var publicKeyPEM: Data
    /// The artifact digest algorithm: `sha256`, `sha384` or `sha512`.
    public var dataHashAlgorithm: String
    /// The hex artifact digest.
    public var dataHashValue: String
}

/// `intoto` v0.0.2.
public struct IntotoV002: Sendable {
    /// One signature of an `intoto` v0.0.2 entry's envelope.
    public struct Signature: Sendable {
        /// The JSON value base64-decoded once. Rekor stores the DSSE
        /// signature's base64 text here, so this is normally base64 again.
        public var sig: Data
        /// The PEM certificate or public key, base64-decoded from JSON.
        public var publicKeyPEM: Data
    }
    /// The envelope signatures; never empty after parsing.
    public var signatures: [Signature]
    /// The payload hash algorithm (`sha256`), if the body records one.
    public var payloadHashAlgorithm: String?
    /// The hex payload hash, if the body records one.
    public var payloadHashValue: String?
}

struct RekorV1Body {
    var apiVersion: String
    var kind: String
    var entry: RekorV1Entry

    struct Malformed: Error, CustomStringConvertible {
        var description: String
    }

    static func parse(_ body: Data) throws -> RekorV1Body {
        guard let obj = try? JSONValue(parsing: body).objectValue else {
            throw Malformed(description: "entry body is not a JSON object")
        }
        guard let kind = obj["kind"]?.stringValue, let apiVersion = obj["apiVersion"]?.stringValue else {
            throw Malformed(description: "entry body missing kind or apiVersion")
        }
        guard let spec = obj["spec"]?.objectValue else {
            throw Malformed(description: "entry body missing spec")
        }
        switch (kind, apiVersion) {
        case ("dsse", "0.0.1"):
            return RekorV1Body(apiVersion: apiVersion, kind: kind, entry: .dsseV001(try parseDSSE(spec)))
        case ("hashedrekord", "0.0.1"):
            return RekorV1Body(
                apiVersion: apiVersion, kind: kind, entry: .hashedRekordV001(try parseHashedRekord(spec)))
        case ("intoto", "0.0.2"):
            return RekorV1Body(apiVersion: apiVersion, kind: kind, entry: .intotoV002(try parseIntoto(spec)))
        default:
            throw Malformed(description: "unsupported entry type: \(kind)/\(apiVersion)")
        }
    }

    private static func hash(_ obj: JSONValue?, allowed: Set<String>) throws -> (String, String)? {
        guard let obj else { return nil }
        guard let h = obj.objectValue, let alg = h["algorithm"]?.stringValue, let value = h["value"]?.stringValue
        else { throw Malformed(description: "malformed hash") }
        guard allowed.contains(alg) else { throw Malformed(description: "unsupported hash algorithm \(alg)") }
        guard Hex.decode(value)?.count == (try HashFunc(algorithmString: alg)).size else {
            throw Malformed(description: "malformed hash value")
        }
        return (alg, value)
    }

    /// The elements of an array that holds only objects; otherwise `nil`.
    private static func objects(_ value: JSONValue?) -> [[String: JSONValue]]? {
        guard let array = value?.arrayValue else { return nil }
        let objects = array.compactMap(\.objectValue)
        return objects.count == array.count ? objects : nil
    }

    private static func base64Field(_ obj: JSONValue?, _ name: String) throws -> Data {
        guard let s = obj?.stringValue, let d = Base64.decode(s) else {
            throw Malformed(description: "\(name) missing or not base64")
        }
        return d
    }

    static func parseDSSE(_ spec: [String: JSONValue]) throws -> DSSEV001 {
        guard let sigs = objects(spec["signatures"]), !sigs.isEmpty else {
            throw Malformed(description: "dsse entry requires at least one signature")
        }
        let signatures = try sigs.map { s -> DSSEV001.Signature in
            guard let sig = s["signature"]?.stringValue else {
                throw Malformed(description: "dsse signature missing")
            }
            return DSSEV001.Signature(signature: sig, verifierPEM: try base64Field(s["verifier"], "dsse verifier"))
        }
        let payloadHash = try hash(spec["payloadHash"], allowed: ["sha256"])
        let envelopeHash = try hash(spec["envelopeHash"], allowed: ["sha256"])
        return DSSEV001(
            signatures: signatures,
            payloadHashAlgorithm: payloadHash?.0,
            payloadHashValue: payloadHash?.1,
            envelopeHashAlgorithm: envelopeHash?.0,
            envelopeHashValue: envelopeHash?.1
        )
    }

    static func parseHashedRekord(_ spec: [String: JSONValue]) throws -> HashedRekordV001 {
        guard let sig = spec["signature"]?.objectValue,
            let pk = sig["publicKey"]?.objectValue,
            let data = spec["data"]?.objectValue
        else { throw Malformed(description: "hashedrekord entry missing signature or data") }
        guard let h = try hash(data["hash"], allowed: ["sha256", "sha384", "sha512"]) else {
            throw Malformed(description: "hashedrekord entry missing data hash")
        }
        return HashedRekordV001(
            signatureContent: try base64Field(sig["content"], "hashedrekord signature content"),
            publicKeyPEM: try base64Field(pk["content"], "hashedrekord public key"),
            dataHashAlgorithm: h.0,
            dataHashValue: h.1
        )
    }

    static func parseIntoto(_ spec: [String: JSONValue]) throws -> IntotoV002 {
        guard let content = spec["content"]?.objectValue,
            let env = content["envelope"]?.objectValue,
            let sigs = objects(env["signatures"]), !sigs.isEmpty
        else { throw Malformed(description: "intoto entry requires an envelope with signatures") }
        let signatures = try sigs.map { s -> IntotoV002.Signature in
            IntotoV002.Signature(
                sig: try base64Field(s["sig"], "intoto sig"),
                publicKeyPEM: try base64Field(s["publicKey"], "intoto publicKey"))
        }
        let payloadHash = try hash(content["payloadHash"], allowed: ["sha256"])
        return IntotoV002(
            signatures: signatures,
            payloadHashAlgorithm: payloadHash?.0,
            payloadHashValue: payloadHash?.1
        )
    }
}
