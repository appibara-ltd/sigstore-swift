import Crypto
import _CryptoExtras
import Foundation
import SigstoreCryptoExtras
import SigstoreMLDSA
import SwiftASN1
import X509

/// A public key paired with the hash function used to verify signatures.
///
/// Plays the role of `github.com/sigstore/sigstore/pkg/signature.Verifier`
/// (as returned by `signature.LoadVerifier` / `LoadDefaultVerifier`).
public struct SignatureVerifier: Sendable {
    /// The parsed public key, by algorithm.
    public enum Key: Sendable {
        case ecdsaP256(P256.Signing.PublicKey)
        case ecdsaP384(P384.Signing.PublicKey)
        case ecdsaP521(P521.Signing.PublicKey)
        case ed25519(Curve25519.Signing.PublicKey)
        /// Ed25519ph (RFC 8032, SHA-512 prehash, empty context): sigstore
        /// `ED25519phVerifier`, loaded with `options.WithED25519ph()`.
        case ed25519ph(Curve25519.Signing.PublicKey)
        case rsaPKCS1v15(_RSA.Signing.PublicKey)
        /// Pure ML-DSA with an empty context (sigstore `MLDSAVerifier`).
        case mlDSA(MLDSAPublicKey)
        /// An ML-DSA-65/87 key from an X.509 certificate, verified by
        /// swift-certificates (swift-crypto; pure ML-DSA, empty context) with
        /// signature algorithm `.mldsa65` or `.mldsa87`. swift-certificates
        /// has no ML-DSA-44, so such certificates do not parse.
        case x509MLDSA(Certificate.PublicKey, Certificate.SignatureAlgorithm)
    }

    /// The parsed public key.
    public let key: Key
    /// Hash applied to the message for ECDSA/RSA. Ignored for Ed25519 and
    /// ML-DSA (pure).
    public let hashFunction: HashFunc
    /// The public key this verifier was loaded from.
    public let publicKey: SigstorePublicKey

    /// Loads a verifier, using `hashFunction` or the key's default
    /// (sigstore `LoadDefaultVerifier`: P-256→SHA-256, P-384→SHA-384,
    /// P-521→SHA-512, RSA→SHA-256).
    public init(publicKey: SigstorePublicKey, hashFunction: HashFunc? = nil) throws {
        switch publicKey {
        case .x509(let k):
            try self.init(publicKey: k, hashFunction: hashFunction)
        case .mlDSA(let k):
            // The hash is unused for pure ML-DSA (Go: crypto.Hash(0)).
            self.init(key: .mlDSA(k), hashFunction: hashFunction ?? .sha256, publicKey: publicKey)
        }
    }

    /// Mirrors sigstore `LoadDefaultVerifier(pub, options.WithED25519ph())`:
    /// Ed25519 keys load as Ed25519ph; other keys as `init(publicKey:)`.
    public init(publicKey: Certificate.PublicKey, useED25519ph: Bool) throws {
        if useED25519ph, let k = Curve25519.Signing.PublicKey(publicKey) {
            self.init(key: .ed25519ph(k), hashFunction: .sha512, publicKey: .x509(publicKey))
        } else {
            try self.init(publicKey: publicKey)
        }
    }

    private init(key: Key, hashFunction: HashFunc, publicKey: SigstorePublicKey) {
        self.key = key
        self.hashFunction = hashFunction
        self.publicKey = publicKey
    }

    /// Loads a verifier for an X.509 public key (ECDSA P-256/384/521,
    /// Ed25519, RSA PKCS #1 v1.5 or ML-DSA-65/87), using `hashFunction` or
    /// the key's default.
    ///
    /// - Throws: If the key type is unsupported.
    public init(publicKey: Certificate.PublicKey, hashFunction: HashFunc? = nil) throws {
        self.publicKey = .x509(publicKey)
        if let k = P256.Signing.PublicKey(publicKey) {
            key = .ecdsaP256(k)
            self.hashFunction = hashFunction ?? .sha256
        } else if let k = P384.Signing.PublicKey(publicKey) {
            key = .ecdsaP384(k)
            self.hashFunction = hashFunction ?? .sha384
        } else if let k = P521.Signing.PublicKey(publicKey) {
            key = .ecdsaP521(k)
            self.hashFunction = hashFunction ?? .sha512
        } else if let k = Curve25519.Signing.PublicKey(publicKey) {
            key = .ed25519(k)
            self.hashFunction = hashFunction ?? .sha512
        } else if let k = _RSA.Signing.PublicKey(publicKey) {
            key = .rsaPKCS1v15(k)
            self.hashFunction = hashFunction ?? .sha256
        } else if MLDSA65.PublicKey(publicKey) != nil {
            // The hash is unused for pure ML-DSA (Go: crypto.Hash(0)).
            key = .x509MLDSA(publicKey, .mldsa65)
            self.hashFunction = hashFunction ?? .sha256
        } else if MLDSA87.PublicKey(publicKey) != nil {
            key = .x509MLDSA(publicKey, .mldsa87)
            self.hashFunction = hashFunction ?? .sha256
        } else {
            throw SigstoreError("unsupported public key type")
        }
    }

    /// Parses a DER-encoded SubjectPublicKeyInfo (classical or ML-DSA).
    public init<D: DataProtocol>(spki: D, hashFunction: HashFunc? = nil) throws {
        try self.init(publicKey: SigstorePublicKey(spki: spki), hashFunction: hashFunction)
    }

    /// Default signature hash for a key (sigstore-go `getSignatureHashAlgo`).
    public static func defaultHashFunc(for publicKey: Certificate.PublicKey) -> HashFunc {
        if P384.Signing.PublicKey(publicKey) != nil { return .sha384 }
        if P521.Signing.PublicKey(publicKey) != nil { return .sha512 }
        if Curve25519.Signing.PublicKey(publicKey) != nil { return .sha512 }
        return .sha256
    }

    /// Whether the key is a pure Ed25519 key.
    public var isEd25519: Bool {
        if case .ed25519 = key { return true }
        return false
    }

    /// Whether the key is loaded as Ed25519ph.
    public var isEd25519ph: Bool {
        if case .ed25519ph = key { return true }
        return false
    }

    /// Whether the key is an ML-DSA key.
    public var isMLDSA: Bool {
        switch key {
        case .mlDSA, .x509MLDSA: return true
        default: return false
        }
    }

    /// Verifies `signature` over `message`. ECDSA signatures are ASN.1 DER.
    public func verify<S: DataProtocol, M: DataProtocol>(signature: S, message: M) -> Bool {
        switch key {
        case .ed25519(let k):
            return k.isValidSignature(signature, for: message)
        case .ed25519ph(let k):
            return Ed25519ph.isValidSignature(signature, message: message, publicKey: k.rawRepresentation)
        case .ecdsaP256(let k):
            guard let sig = try? P256.Signing.ECDSASignature(derRepresentation: signature) else { return false }
            switch hashFunction {
            case .sha256: return k.isValidSignature(sig, for: SHA256.hash(data: message))
            case .sha384: return k.isValidSignature(sig, for: SHA384.hash(data: message))
            case .sha512: return k.isValidSignature(sig, for: SHA512.hash(data: message))
            }
        case .ecdsaP384(let k):
            guard let sig = try? P384.Signing.ECDSASignature(derRepresentation: signature) else { return false }
            switch hashFunction {
            case .sha256: return k.isValidSignature(sig, for: SHA256.hash(data: message))
            case .sha384: return k.isValidSignature(sig, for: SHA384.hash(data: message))
            case .sha512: return k.isValidSignature(sig, for: SHA512.hash(data: message))
            }
        case .ecdsaP521(let k):
            guard let sig = try? P521.Signing.ECDSASignature(derRepresentation: signature) else { return false }
            switch hashFunction {
            case .sha256: return k.isValidSignature(sig, for: SHA256.hash(data: message))
            case .sha384: return k.isValidSignature(sig, for: SHA384.hash(data: message))
            case .sha512: return k.isValidSignature(sig, for: SHA512.hash(data: message))
            }
        case .rsaPKCS1v15(let k):
            let sig = _RSA.Signing.RSASignature(rawRepresentation: signature)
            switch hashFunction {
            case .sha256: return k.isValidSignature(sig, for: SHA256.hash(data: message), padding: .insecurePKCS1v1_5)
            case .sha384: return k.isValidSignature(sig, for: SHA384.hash(data: message), padding: .insecurePKCS1v1_5)
            case .sha512: return k.isValidSignature(sig, for: SHA512.hash(data: message), padding: .insecurePKCS1v1_5)
            }
        case .mlDSA(let k):
            return k.isValidSignature(signature, for: message)
        case .x509MLDSA(let k, let algorithm):
            return k.isValidSignature(signature, for: message, signatureAlgorithm: algorithm)
        }
    }
}

extension Certificate.PublicKey {
    /// Full DER SubjectPublicKeyInfo (Go `x509.MarshalPKIXPublicKey`).
    /// Note: swift-certificates' `subjectPublicKeyInfoBytes` is only the
    /// subjectPublicKey BIT STRING contents, not the SPKI structure.
    public var pkixBytes: [UInt8] {
        var serializer = DER.Serializer()
        // Serializing an already-parsed key cannot fail.
        // swiftlint:disable:next force_try
        try! serializer.serialize(self)
        return serializer.serializedBytes
    }
}
