# sigstore-swift

[![CI](https://github.com/appibara-ltd/sigstore-swift/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/appibara-ltd/sigstore-swift/actions/workflows/ci.yml)
[![OpenSSF Scorecard](https://api.scorecard.dev/projects/github.com/appibara-ltd/sigstore-swift/badge)](https://scorecard.dev/viewer/?uri=github.com/appibara-ltd/sigstore-swift)
[![OpenSSF Best Practices](https://www.bestpractices.dev/projects/17219/badge)](https://www.bestpractices.dev/projects/17219)
[![Swift versions](https://img.shields.io/endpoint?url=https%3A%2F%2Fswiftpackageindex.com%2Fapi%2Fpackages%2Fappibara-ltd%2Fsigstore-swift%2Fbadge%3Ftype%3Dswift-versions)](https://swiftpackageindex.com/appibara-ltd/sigstore-swift)
[![Platforms](https://img.shields.io/endpoint?url=https%3A%2F%2Fswiftpackageindex.com%2Fapi%2Fpackages%2Fappibara-ltd%2Fsigstore-swift%2Fbadge%3Ftype%3Dplatforms)](https://swiftpackageindex.com/appibara-ltd/sigstore-swift)

A Swift library for verifying and creating [Sigstore](https://www.sigstore.dev)
signatures and attestations, such as GitHub artifact attestations. It checks
the signing certificate, transparency log entries and timestamps against
trusted roots fetched securely over TUF, and signs with Fulcio, Rekor and
timestamp authorities. Runs on macOS, Linux and Windows.

It is a port of [sigstore-go](https://github.com/sigstore/sigstore-go), the
Go Sigstore library: verification (`pkg/verify`) and signing (`pkg/sign`). **Early development: not yet security-reviewed; do not rely on it
for production decisions.**

Status and roadmap: [PROGRESS.md](PROGRESS.md).

## Requirements

Swift 6.4. macOS 26 or later, Linux or Windows (tested on the latest macOS,
Linux and Windows).

## Installation

Add the package to your `Package.swift` (releases and notes:
[GitHub Releases](https://github.com/appibara-ltd/sigstore-swift/releases)):

```swift
.package(url: "https://github.com/appibara-ltd/sigstore-swift.git", .upToNextMinor(from: "0.5.1"))
```

and depend on the `Sigstore` product (or a single module, such as
`SigstoreVerify`):

```swift
.product(name: "Sigstore", package: "sigstore-swift")
```

Each GitHub release also carries the tag's source archive and a
Sigstore-signed SLSA provenance attestation for it
(`sigstore-swift-X.Y.Z.tar.gz.intoto.jsonl`), made by the
[release workflow](.github/workflows/release.yml). To check that an archive
was built from this repository:

```bash
gh attestation verify sigstore-swift-X.Y.Z.tar.gz --repo appibara-ltd/sigstore-swift
```

## Verifying a GitHub artifact attestation

```swift
import Foundation
import Sigstore

// Fetches trusted_root.json from the public-good TUF repository
// (cached in ~/.sigstore/root, like sigstore-go).
let trustedRoot = try await fetchTrustedRoot()
let verifier = try Verifier(
    trustedMaterial: trustedRoot,
    options: [
        .withSignedCertificateTimestamps(threshold: 1),
        .withTransparencyLog(threshold: 1),
        .withObserverTimestamps(threshold: 1),
    ])

let bundle = try SigstoreBundle.Bundle(json: bundleJSON)
let identity = try CertificateIdentity(
    issuer: "https://token.actions.githubusercontent.com",
    sanValue: "",
    sanRegex: #"^https://github\.com/OWNER/REPO/\.github/workflows/release\.yml@"#)

let result = try await verifier.verify(
    bundle,
    policy: PolicyBuilder(
        .withArtifactDigest(algorithm: "sha256", digest: artifactSHA256),
        .withCertificateIdentity(identity)))

guard result.statement?.predicateType == "https://slsa.dev/provenance/v1" else {
    throw MyError.unexpectedPredicate
}
```

## Signing

Signing mirrors sigstore-go's `sign.Bundle`: an ephemeral key, a
certificate from Fulcio for an OIDC identity token, an entry in Rekor and
an RFC 3161 timestamp. The services come from the public-good signing
config, fetched over TUF. Getting the identity token (an OIDC flow, or
the ambient token of a CI provider) is up to the caller, as in
sigstore-go.

```swift
import Foundation
import Sigstore

let signingConfig = try await fetchSigningConfig()
let trustedRoot = try await fetchTrustedRoot()
let now = Date()

let fulcio = try selectService(
    signingConfig.fulcioCertificateAuthorityURLs,
    supportedAPIVersions: fulcioAPIVersions, currentTime: now)
let rekors = try selectServices(
    signingConfig.rekorLogURLs, config: signingConfig.rekorLogURLsConfig,
    supportedAPIVersions: rekorAPIVersions, currentTime: now)
let tsas = try selectServices(
    signingConfig.timestampAuthorityURLs, config: signingConfig.timestampAuthorityURLsConfig,
    supportedAPIVersions: timestampAuthorityAPIVersions, currentTime: now)

let options = BundleOptions(
    certificateProvider: Fulcio(options: FulcioOptions(baseURL: fulcio.url)),
    certificateProviderOptions: CertificateProviderOptions(idToken: identityToken),
    timestampAuthorities: tsas.map { TimestampAuthority(options: TimestampAuthorityOptions(url: $0.url)) },
    transparencyLogs: rekors.map {
        Rekor(options: RekorOptions(baseURL: $0.url, version: $0.majorAPIVersion))
    },
    // Verifies the new bundle before returning it.
    trustedRoot: trustedRoot)

let signed = try await bundle(
    PlainData(data: artifact),  // or DSSEData(data: statement, payloadType: "application/vnd.in-toto+json")
    keypair: try EphemeralKeypair(),
    options: options)
let bundleJSON = try SigstoreBundle.Bundle(signed).marshalJSON()
```

## Using it securely

A successful `verify` only means what the policy asked for. Do:

- **Pin the signer's identity.** Pass a `CertificateIdentity` with the
  expected OIDC issuer and an exact SAN, or a SAN regex anchored with `^`
  and with `.` escaped. An unanchored or loose regex such as `OWNER/REPO`
  also matches `OWNER/REPO-fork` or another owner's repository. Patterns
  have Go's `regexp` syntax; `\p{…}` and non-ASCII characters under `(?i)`
  are not supported.
- **Bind the result to your artifact.** Pass the artifact (`withArtifact`)
  or a digest you computed yourself (`withArtifactDigest`), never a digest
  read from the bundle.
- **Get trusted roots from a trusted source:** `fetchTrustedRoot()` (TUF,
  public-good) or a TUF repository you trust. Never take
  `trusted_root.json` from the same place as the bundle.
- **Keep the thresholds** for transparency log entries, timestamps and SCTs
  at 1 or more.
- **Check what was attested,** for example the statement's
  `predicateType`, before acting on it.
- **Treat any thrown error as a failed verification.** Do not fall back to
  using the artifact unverified.

Don't use `withoutIdentitiesUnsafe()` or `withoutArtifactUnsafe()` outside
tests: they verify that a signature is valid, but not who made it or what
it covers.

## Other Sigstore instances

`SigstoreTUF.Options` points the TUF client at another repository. For
example, GitHub's instance (private-repo and release attestations), as `gh`
configures it with its embedded `root.json`:

```swift
let opts = SigstoreTUF.Options()
    .withRoot(githubTUFRoot)  // gh: pkg/cmd/attestation/verification/embed/tuf-repo.github.com/root.json
    .withRepositoryBaseURL("https://tuf-repo.github.com")
let githubTrustedRoot = try await fetchTrustedRootWithOptions(opts)
```

## Conformance

The `sigstore-swift-conformance` executable implements the
[sigstore-conformance](https://github.com/sigstore/sigstore-conformance) CLI
protocol (`sign-bundle` and `verify-bundle`); CI runs the suite against
production and staging. Run the suite locally (needs `uv`):

```bash
scripts/run-conformance.sh
```

## Regenerating protobuf types

```bash
brew install protobuf swift-protobuf
./scripts/generate-protos.sh
```

## Feedback and contributing

- Bugs and feature requests:
  [GitHub issues](https://github.com/appibara-ltd/sigstore-swift/issues).
- Security vulnerabilities: report them privately as described in
  [SECURITY.md](SECURITY.md), not in a public issue.
- Contributions: pull requests are welcome; see
  [CONTRIBUTING.md](CONTRIBUTING.md) for how to build, test and submit a
  change.

## License

Apache-2.0. Portions are ports of sigstore-go, rekor, rekor-tiles,
timestamp-authority, go-tuf, certificate-transparency-go and related Go
libraries (Apache-2.0, BSD and MIT licensed).
