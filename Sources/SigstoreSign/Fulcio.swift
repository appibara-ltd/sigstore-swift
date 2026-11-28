// Port of sigstore-go v1.4.1 pkg/sign/certificate.go (the Fulcio client),
// with sigstore/sigstore v1.11.4 pkg/oauthflow `SubjectFromUnverifiedToken`.

import Foundation
import SigstoreCommon
import SwiftASN1

#if canImport(FoundationNetworking)
import FoundationNetworking
#endif

/// Mirrors `sign.FulcioAPIVersions`.
public let fulcioAPIVersions: [UInt32] = [1]

/// Mirrors `sign.FulcioOptions`.
public struct FulcioOptions: Sendable {
    /// URL of the Fulcio instance.
    public var baseURL: String
    /// Timeout in seconds for the whole request, retries included: zero
    /// means 30 s, a negative value no timeout.
    public var timeout: TimeInterval
    /// Retries on transient failures (transport errors, HTTP 429, HTTP 5xx
    /// other than 501); zero disables retrying.
    public var retries: UInt
    /// Optional base transport, wrapped by the retrying transport; defaults
    /// to ``URLSessionTransport``.
    public var transport: (any HTTPTransport)?
    /// Optional User-Agent prefix; "sigstore-swift" is always appended.
    public var userAgent: String

    /// Creates options for the Fulcio instance at `baseURL`.
    public init(
        baseURL: String, timeout: TimeInterval = 0, retries: UInt = 0, transport: (any HTTPTransport)? = nil,
        userAgent: String = ""
    ) {
        self.baseURL = baseURL
        self.timeout = timeout
        self.retries = retries
        self.transport = transport
        self.userAgent = userAgent
    }
}

/// Mirrors `sign.Fulcio`: requests code signing certificates from Fulcio's
/// v2 API.
public struct Fulcio: CertificateProvider {
    /// The options the client was created with.
    public let options: FulcioOptions
    private let transport: HTTPRetryTransport

    /// Mirrors `NewFulcio`.
    public init(options: FulcioOptions) {
        self.options = options
        self.transport = HTTPRetryTransport(base: options.transport, maxRetries: Int(clamping: options.retries))
    }

    /// Mirrors `Fulcio.GetCertificate`: proves possession of `keypair` by
    /// signing the OIDC token's subject, requests a certificate for its
    /// public key, and returns the leaf certificate (DER).
    ///
    /// The token is not verified here; Fulcio verifies it.
    ///
    /// - Throws: Without an ID token, for a token whose payload has no
    ///   usable subject, for Ed25519ph keys (Fulcio cannot verify them), a
    ///   transport error, a status other than 200, a body over 1 MiB, or a
    ///   response without a PEM certificate.
    public func certificate(keypair: any Keypair, options providerOptions: CertificateProviderOptions?) async throws
        -> Data
    {
        guard let idToken = providerOptions?.idToken, !idToken.isEmpty else {
            throw SigstoreError("fetching certificate from Fulcio requires IDToken to be set")
        }

        // The token's contents are untrusted; Fulcio verifies the token.
        let parts = idToken.split(separator: ".", omittingEmptySubsequences: false)
        guard parts.count >= 2 else { throw SigstoreError("unable to get subject from identity token") }
        guard let payload = base64RawURLDecode(String(parts[1])) else {
            throw SigstoreError("illegal base64 data in identity token payload")
        }
        let subject = try subjectFromUnverifiedToken(payload)

        if keypair.signingAlgorithm == .pkixEd25519Ph {
            throw SigstoreError("ed25519ph unsupported by Fulcio")
        }

        // Sign the subject as proof of possession.
        let (proof, _) = try await keypair.signData(Data(subject.utf8))
        let body = FulcioCertRequest(
            publicKeyRequest: .init(
                publicKey: .init(algorithm: keypair.keyAlgorithm, content: try keypair.publicKeyPem()),
                proofOfPossession: proof.base64EncodedString()))
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.sortedKeys, .withoutEscapingSlashes]

        guard let url = URL(string: options.baseURL + "/api/v2/signingCert") else {
            throw SigstoreError("invalid Fulcio URL: \(options.baseURL)")
        }
        var request = URLRequest(url: url)
        request.httpMethod = "POST"
        request.httpBody = try encoder.encode(body)
        request.setValue("Bearer " + idToken, forHTTPHeaderField: "Authorization")
        request.setValue("application/json", forHTTPHeaderField: "Content-Type")
        request.setValue(userAgent(options.userAgent), forHTTPHeaderField: "User-Agent")

        let transport = self.transport
        let finalRequest = request
        let (responseBody, response) = try await withDeadline(effectiveTimeout(options.timeout)) {
            try await transport.roundTrip(finalRequest)
        }
        guard responseBody.count <= 1 << 20 else { throw SigstoreError("Fulcio response larger than 1 MiB") }
        guard response.statusCode == 200 else {
            let text = String(bytes: responseBody, encoding: .utf8) ?? "<\(responseBody.count) bytes>"
            throw SigstoreError("Fulcio returned \(response.statusCode): \(text)")
        }
        return try leafCertificate(fromFulcioResponse: responseBody)
    }
}

/// The JSON body of `POST /api/v2/signingCert` (Go `fulcioCertRequest`).
private struct FulcioCertRequest: Encodable {
    struct PublicKey: Encodable {
        let algorithm: String
        let content: String
    }
    struct PublicKeyRequest: Encodable {
        let publicKey: PublicKey
        let proofOfPossession: String
    }
    let publicKeyRequest: PublicKeyRequest
}

/// Mirrors the end of `GetCertificate`: the first certificate of the
/// embedded-SCT chain, else of the detached-SCT chain, decoded from PEM.
func leafCertificate(fromFulcioResponse body: Data) throws -> Data {
    let json = try JSONValue(parsing: body)
    guard json.objectValue != nil || json == .null else {
        throw SigstoreError("json: cannot unmarshal Fulcio response: not an object")
    }
    func certificates(_ field: String) throws -> [String] {
        // Go's encoding/json: absent or null leaves the zero value; any other
        // type is an error.
        var value: JSONValue? = json[field]
        for key in ["chain", "certificates"] {
            guard let v = value, v != .null else { return [] }
            guard v.objectValue != nil else { throw SigstoreError("json: cannot unmarshal \(field) in Fulcio response") }
            value = v[key]
        }
        guard let list = value, list != .null else { return [] }
        guard let array = list.arrayValue else { throw SigstoreError("json: cannot unmarshal \(field) in Fulcio response") }
        return try array.map {
            guard let s = $0.stringValue else { throw SigstoreError("json: cannot unmarshal \(field) in Fulcio response") }
            return s
        }
    }
    let embedded = try certificates("signedCertificateEmbeddedSct")
    let detached = try certificates("signedCertificateDetachedSct")
    guard let pem = embedded.first ?? detached.first else { throw SigstoreError("Fulcio returned no certificates") }
    guard let block = firstPEMBlock(pem) else { throw SigstoreError("unable to parse Fulcio certificate") }
    return Data(block)
}

/// Mirrors Go's `pem.Decode`: the bytes of the first PEM block in `text`,
/// whatever its type.
func firstPEMBlock(_ text: String) -> [UInt8]? {
    var lines = text.split(omittingEmptySubsequences: false, whereSeparator: \.isNewline)[...]
    while let line = lines.first {
        lines = lines.dropFirst()
        guard line.hasPrefix("-----BEGIN "), line.hasSuffix("-----") else { continue }
        let type = line.dropFirst("-----BEGIN ".count).dropLast("-----".count)
        var body = ""
        while let next = lines.first {
            lines = lines.dropFirst()
            if next == "-----END \(type)-----" {
                return Base64.decode(body).map { Array($0) }
            }
            body += next.trimmingCharacters(in: .whitespaces)
        }
        return nil
    }
    return nil
}

/// Mirrors oauthflow `SubjectFromUnverifiedToken`: the verified `email`
/// claim if present, else `sub`.
func subjectFromUnverifiedToken(_ payload: Data) throws -> String {
    let json = try JSONValue(parsing: payload)
    guard let claims = json.objectValue else {
        if json == .null { throw SigstoreError("no subject found in claims") }
        throw SigstoreError("json: cannot unmarshal token claims: not an object")
    }
    func string(_ key: String) throws -> String {
        guard let value = claim(claims, key), value != .null else { return "" }
        guard let s = value.stringValue else { throw SigstoreError("json: cannot unmarshal \(key) claim") }
        return s
    }
    let email = try string("email")
    let subject = try string("sub")
    // oauthflow `stringAsBool`: true/false, or those words quoted (also
    // True/False). Anything else, null included, fails the whole decode.
    let verified: Bool
    switch claim(claims, "email_verified") {
    case nil: verified = false
    case .bool(let b)?: verified = b
    case .string(let s)? where s == "true" || s == "True": verified = true
    case .string(let s)? where s == "false" || s == "False": verified = false
    default: throw SigstoreError("invalid value for boolean")
    }
    if !email.isEmpty {
        guard verified else { throw SigstoreError("not verified by identity provider") }
        return email
    }
    guard !subject.isEmpty else { throw SigstoreError("no subject found in claims") }
    return subject
}

/// Go's encoding/json field matching: the exact key, else a key equal
/// ignoring case.
private func claim(_ claims: [String: JSONValue], _ key: String) -> JSONValue? {
    if let exact = claims[key] { return exact }
    return claims.first { $0.key.lowercased() == key }?.value
}

/// Go's `base64.RawURLEncoding.DecodeString`: URL alphabet, no padding.
func base64RawURLDecode(_ string: String) -> Data? {
    guard !string.contains("="), !string.contains("+"), !string.contains("/") else { return nil }
    var standard = string.replacingOccurrences(of: "-", with: "+").replacingOccurrences(of: "_", with: "/")
    switch standard.count % 4 {
    case 2: standard += "=="
    case 3: standard += "="
    case 1: return nil
    default: break
    }
    return Data(base64Encoded: standard)
}
