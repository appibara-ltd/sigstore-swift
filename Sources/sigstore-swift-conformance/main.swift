// sigstore-conformance client for sigstore-swift.
//
// Implements the CLI protocol
// (https://github.com/sigstore/sigstore-conformance/blob/main/docs/cli_protocol.md).
// Port of sigstore-go v1.4.1 test/conformance/main.go.

import Foundation
import Sigstore
import X509

struct Arguments {
    var command = ""
    var bundlePath: String?
    var certOIDC: String?
    var certSAN: String?
    var keyPath: String?
    var identityToken: String?
    var staging = false
    var trustedRootPath: String?
    var signingConfigPath: String?
    var inToto = false
    var fileOrDigest = ""

    /// Mirrors sigstore-go's `parseArgs`: flags in any order, the artifact is
    /// the last argument.
    init(_ argv: [String]) throws {
        guard argv.count >= 2 else { throw SigstoreError(usage) }
        command = argv[1]
        var i = 2
        func value() throws -> String {
            guard i + 1 < argv.count else { throw SigstoreError("missing value for \(argv[i])") }
            return argv[i + 1]
        }
        while i < argv.count {
            switch argv[i] {
            case "--bundle": bundlePath = try value(); i += 2
            case "--certificate-oidc-issuer": certOIDC = try value(); i += 2
            case "--certificate-identity": certSAN = try value(); i += 2
            case "--key": keyPath = try value(); i += 2
            case "--trusted-root": trustedRootPath = try value(); i += 2
            case "--identity-token": identityToken = try value(); i += 2
            case "--signing-config": signingConfigPath = try value(); i += 2
            case "--staging": staging = true; i += 1
            case "--in-toto": inToto = true; i += 1
            default: i += 1
            }
        }
        fileOrDigest = argv.last ?? ""
    }
}

let usage = """
    Usage:
      sigstore-swift-conformance sign-bundle [--in-toto] [--staging] --identity-token TOKEN --bundle FILE [--signing-config FILE] [--trusted-root FILE] FILE
      sigstore-swift-conformance verify-bundle [--staging] --bundle FILE --certificate-identity IDENTITY --certificate-oidc-issuer URL [--trusted-root FILE] FILE_OR_DIGEST
      sigstore-swift-conformance verify-bundle [--staging] --bundle FILE --key PATH_TO_KEY [--trusted-root FILE] FILE_OR_DIGEST
    """

/// Mirrors sigstore-go's `getTrustedRoot`: a file given with
/// `--trusted-root`, else `trusted_root.json` from the public-good (or, with
/// `--staging`, staging) TUF repository.
func loadTrustedRoot(_ args: Arguments) async throws -> TrustedRoot {
    if let path = args.trustedRootPath {
        return try TrustedRoot(path: path)
    }
    var opts = SigstoreTUF.Options()
    if args.staging {
        opts = opts.withRoot(stagingRoot()).withRepositoryBaseURL(stagingMirror)
    }
    let client = try await Client(options: opts)
    return try TrustedRoot(json: try await client.getTarget(defaultTrustedRootTarget))
}

func verifyBundle(_ args: Arguments) async throws {
    guard let bundlePath = args.bundlePath else { throw SigstoreError("--bundle is required") }
    let b = try SigstoreBundle.Bundle.loadJSONFromPath(bundlePath)

    let artifactPolicy: ArtifactPolicyOption
    if let colon = args.fileOrDigest.firstIndex(of: ":") {
        let alg = String(args.fileOrDigest[..<colon])
        let hexDigest = String(args.fileOrDigest[args.fileOrDigest.index(after: colon)...])
        guard let digest = Hex.decode(hexDigest) else { throw SigstoreError("invalid hex digest") }
        artifactPolicy = .withArtifactDigest(algorithm: alg, digest: Data(digest))
    } else {
        artifactPolicy = .withArtifact(try Data(contentsOf: URL(fileURLWithPath: args.fileOrDigest)))
    }

    var identityPolicies: [PolicyOption] = []
    var verifierConfig: [VerifierOption] = []
    let root = try await loadTrustedRoot(args)
    var tr: any TrustedMaterial = root

    if let keyPath = args.keyPath {
        identityPolicies.append(.withKey())
        let pem = try String(contentsOfFile: keyPath, encoding: .utf8)
        let key = try Certificate.PublicKey(pemEncoded: pem)
        let verifier = try SignatureVerifier(publicKey: key)
        let keyMaterial = TrustedPublicKeyMaterial { _ in
            ExpiringKey(verifier: verifier, validityPeriodStart: nil, validityPeriodEnd: nil)
        }
        tr = TrustedMaterialCollection([keyMaterial, root])
    } else {
        verifierConfig.append(.withSignedCertificateTimestamps(threshold: 1))
        let oidc = args.certOIDC ?? ""
        let san = args.certSAN ?? ""
        if !oidc.isEmpty || !san.isEmpty {
            identityPolicies.append(
                .withCertificateIdentity(try CertificateIdentity(issuer: oidc, sanValue: san)))
        }
    }

    let bundleTimestamps = try b.timestamps()
    if !tr.timestampingAuthorities.isEmpty && !bundleTimestamps.isEmpty {
        verifierConfig.append(.withSignedTimestamps(threshold: 1))
    }
    if !tr.rekorLogs.isEmpty {
        verifierConfig.append(.withTransparencyLog(threshold: 1))
        if b.hasInclusionPromise {
            verifierConfig.append(.withIntegratedTimestamps(threshold: 1))
        }
    }

    let verifier = try Verifier(trustedMaterial: tr, options: verifierConfig)
    _ = try await verifier.verify(b, policy: PolicyBuilder(artifactPolicy, options: identityPolicies))
}

/// Mirrors sigstore-go's `signBundle`: services from `--signing-config`, else
/// the public-good (or staging) instances; an ephemeral key; and the bundle
/// verified against the trusted root before it is returned.
func signBundle(_ args: Arguments) async throws -> Dev_Sigstore_Bundle_V1_Bundle {
    let timeout: TimeInterval = 60
    let instance = args.staging ? "sigstage" : "sigstore"

    var fulcioURL: String
    var rekorVersion: UInt32 = 0
    var rekorURLs: [String] = []
    var tsaURLs: [String] = []
    if let path = args.signingConfigPath {
        let sc = try SigningConfig(path: path)
        let now = Date()
        fulcioURL = try selectService(
            sc.fulcioCertificateAuthorityURLs, supportedAPIVersions: fulcioAPIVersions, currentTime: now
        ).url
        for service in try selectServices(
            sc.rekorLogURLs, config: sc.rekorLogURLsConfig, supportedAPIVersions: rekorAPIVersions, currentTime: now)
        {
            rekorURLs.append(service.url)
            // selectServices selects a single API version.
            rekorVersion = service.majorAPIVersion
        }
        for service in try selectServices(
            sc.timestampAuthorityURLs, config: sc.timestampAuthorityURLsConfig,
            supportedAPIVersions: timestampAuthorityAPIVersions, currentTime: now)
        {
            tsaURLs.append(service.url)
        }
    } else {
        fulcioURL = "https://fulcio.\(instance).dev"
        rekorURLs = ["https://rekor.\(instance).dev"]
        tsaURLs = ["https://timestamp.\(instance).dev/api/v1/timestamp"]
    }

    guard let identityToken = args.identityToken else { throw SigstoreError("--identity-token is required") }
    let options = BundleOptions(
        certificateProvider: Fulcio(options: FulcioOptions(baseURL: fulcioURL, timeout: timeout)),
        certificateProviderOptions: CertificateProviderOptions(idToken: identityToken),
        timestampAuthorities: tsaURLs.map {
            TimestampAuthority(options: TimestampAuthorityOptions(url: $0, timeout: timeout))
        },
        transparencyLogs: rekorURLs.map {
            Rekor(options: RekorOptions(baseURL: $0, timeout: timeout, version: rekorVersion))
        },
        trustedRoot: try await loadTrustedRoot(args))

    let fileBytes = try Data(contentsOf: URL(fileURLWithPath: args.fileOrDigest))
    let content: any Content =
        args.inToto
        ? DSSEData(data: fileBytes, payloadType: "application/vnd.in-toto+json")
        : PlainData(data: fileBytes)
    return try await bundle(content, keypair: try EphemeralKeypair(), options: options)
}

do {
    let args = try Arguments(CommandLine.arguments)
    switch args.command {
    case "verify-bundle":
        try await verifyBundle(args)
    case "sign-bundle":
        guard let bundlePath = args.bundlePath else { throw SigstoreError("--bundle is required") }
        let signed = try await signBundle(args)
        try signed.jsonUTF8Data().write(to: URL(fileURLWithPath: bundlePath))
    default:
        throw SigstoreError("Unsupported command \(args.command)\n\(usage)")
    }
} catch {
    FileHandle.standardError.write(Data("\(error)\n".utf8))
    exit(1)
}
