// swift-tools-version: 6.4
import PackageDescription

let package = Package(
    name: "sigstore-swift",
    platforms: [.macOS(.v26)],
    products: [
        .executable(name: "sigstore-swift-conformance", targets: ["sigstore-swift-conformance"]),
        .library(name: "Sigstore", targets: ["Sigstore"]),
        .library(name: "SigstoreBundle", targets: ["SigstoreBundle"]),
        .library(name: "SigstoreRoot", targets: ["SigstoreRoot"]),
        .library(name: "SigstoreTLog", targets: ["SigstoreTLog"]),
        .library(name: "SigstoreTUF", targets: ["SigstoreTUF"]),
        .library(name: "SigstoreVerify", targets: ["SigstoreVerify"]),
        .library(name: "SigstoreSign", targets: ["SigstoreSign"]),
        .library(name: "SigstoreProtobufSpecs", targets: ["SigstoreProtobufSpecs"]),
        .library(name: "SigstoreFulcio", targets: ["SigstoreFulcio"]),
        .library(name: "SigstoreMLDSA", targets: ["SigstoreMLDSA"]),
        .library(name: "SigstoreCryptoExtras", targets: ["SigstoreCryptoExtras"]),
    ],
    dependencies: [
        .package(url: "https://github.com/apple/swift-crypto.git", "5.4.0"..<"6.0.0"),
        .package(url: "https://github.com/apple/swift-certificates.git", from: "1.23.1"),
        .package(url: "https://github.com/apple/swift-asn1.git", from: "1.7.0"),
        .package(url: "https://github.com/apple/swift-protobuf.git", from: "1.41.0"),
    ],
    targets: [
        // Generated from sigstore/protobuf-specs (see scripts/generate-protos.sh).
        .target(
            name: "SigstoreProtobufSpecs",
            dependencies: [.product(name: "SwiftProtobuf", package: "swift-protobuf")],
            exclude: ["Generated/VERSIONS.txt"]
        ),
        // Shared crypto/encoding helpers (not part of the sigstore-go API surface).
        .target(
            name: "SigstoreCommon",
            dependencies: [
                "SigstoreMLDSA",
                "SigstoreCryptoExtras",
                .product(name: "Crypto", package: "swift-crypto"),
                .product(name: "_CryptoExtras", package: "swift-crypto"),
                .product(name: "X509", package: "swift-certificates"),
                .product(name: "SwiftASN1", package: "swift-asn1"),
            ]
        ),
        // Mirrors sigstore-go pkg/fulcio/certificate.
        .target(
            name: "SigstoreFulcio",
            dependencies: [
                .product(name: "X509", package: "swift-certificates"),
                .product(name: "SwiftASN1", package: "swift-asn1"),
            ]
        ),
        // Mirrors sigstore-go pkg/root.
        .target(
            name: "SigstoreRoot",
            dependencies: [
                "SigstoreProtobufSpecs",
                "SigstoreCommon",
                "SigstoreTUF",
                .product(name: "Crypto", package: "swift-crypto"),
                .product(name: "_CryptoExtras", package: "swift-crypto"),
                .product(name: "SwiftASN1", package: "swift-asn1"),
                .product(name: "X509", package: "swift-certificates"),
            ]
        ),
        // Mirrors sigstore-go pkg/tlog.
        .target(
            name: "SigstoreTLog",
            dependencies: [
                "SigstoreProtobufSpecs",
                "SigstoreCommon",
                "SigstoreRoot",
                .product(name: "Crypto", package: "swift-crypto"),
                .product(name: "SwiftProtobuf", package: "swift-protobuf"),
                .product(name: "X509", package: "swift-certificates"),
            ]
        ),
        // Pure-Swift ML-DSA (FIPS 204) signature verification, standing in for
        // Go's crypto/mldsa (swift-crypto exposes no ML-DSA-44).
        .target(name: "SigstoreMLDSA"),
        // Pure-Swift Ed25519ph (RFC 8032) and RSA PKCS#1 v1.5 / PSS verification
        // over a precomputed digest, standing in for Go's crypto/ed25519
        // (Options.Hash) and crypto/rsa, which swift-crypto does not expose.
        .target(
            name: "SigstoreCryptoExtras",
            dependencies: [
                .product(name: "Crypto", package: "swift-crypto"),
                .product(name: "_CryptoExtras", package: "swift-crypto"),
            ]
        ),
        // Mirrors sigstore-go pkg/tuf (with go-tuf v2's metadata/updater).
        .target(
            name: "SigstoreTUF",
            dependencies: [
                "SigstoreCommon",
                "SigstoreCryptoExtras",
                .product(name: "Crypto", package: "swift-crypto"),
                .product(name: "_CryptoExtras", package: "swift-crypto"),
                .product(name: "X509", package: "swift-certificates"),
            ],
            // Compiled in by scripts/embed-tuf-roots.sh (EmbeddedRoots.swift).
            exclude: ["Resources"]
        ),
        // Mirrors sigstore-go pkg/verify.
        .target(
            name: "SigstoreVerify",
            dependencies: [
                "SigstoreProtobufSpecs",
                "SigstoreCommon",
                "SigstoreFulcio",
                "SigstoreRoot",
                "SigstoreTLog",
                .product(name: "Crypto", package: "swift-crypto"),
                .product(name: "X509", package: "swift-certificates"),
                .product(name: "SwiftASN1", package: "swift-asn1"),
                .product(name: "SwiftProtobuf", package: "swift-protobuf"),
            ]
        ),
        // Mirrors sigstore-go pkg/bundle.
        .target(
            name: "SigstoreBundle",
            dependencies: [
                "SigstoreProtobufSpecs",
                "SigstoreCommon",
                "SigstoreTLog",
                "SigstoreVerify",
                .product(name: "X509", package: "swift-certificates"),
                .product(name: "SwiftProtobuf", package: "swift-protobuf"),
            ]
        ),
        // Mirrors sigstore-go pkg/sign.
        .target(
            name: "SigstoreSign",
            dependencies: [
                "SigstoreProtobufSpecs",
                "SigstoreCommon",
                "SigstoreBundle",
                "SigstoreRoot",
                "SigstoreVerify",
                .product(name: "Crypto", package: "swift-crypto"),
                .product(name: "_CryptoExtras", package: "swift-crypto"),
                .product(name: "X509", package: "swift-certificates"),
                .product(name: "SwiftASN1", package: "swift-asn1"),
            ]
        ),
        // Umbrella module.
        .target(
            name: "Sigstore",
            dependencies: [
                "SigstoreProtobufSpecs",
                "SigstoreCommon",
                "SigstoreFulcio",
                "SigstoreMLDSA",
                "SigstoreCryptoExtras",
                "SigstoreBundle",
                "SigstoreRoot",
                "SigstoreTLog",
                "SigstoreTUF",
                "SigstoreVerify",
                "SigstoreSign",
            ]
        ),
        // sigstore-conformance client. Not a library product.
        .executableTarget(
            name: "sigstore-swift-conformance",
            dependencies: [
                "Sigstore",
                .product(name: "X509", package: "swift-certificates"),
            ]
        ),
        .testTarget(
            name: "SigstoreCryptoExtrasTests",
            dependencies: ["SigstoreCryptoExtras", .product(name: "Crypto", package: "swift-crypto")],
            exclude: ["Vectors"]
        ),
        .testTarget(
            name: "SigstoreMLDSATests",
            dependencies: ["SigstoreMLDSA"],
            exclude: ["Vectors"]
        ),
        .testTarget(
            name: "SigstoreTests",
            dependencies: [
                "Sigstore",
                .product(name: "Crypto", package: "swift-crypto"),
                .product(name: "SwiftASN1", package: "swift-asn1"),
                .product(name: "X509", package: "swift-certificates"),
            ],
            exclude: ["Fixtures"]
        ),
    ]
)

// Strict memory safety (SE-0458) in the library and client targets: every use
// of an unsafe construct must be marked `unsafe`, or the build fails. Not in
// the generated protobuf code or the tests.
for target in package.targets where target.type != .test && target.name != "SigstoreProtobufSpecs" {
    target.swiftSettings = (target.swiftSettings ?? []) + [
        .strictMemorySafety(),
        .treatWarning("StrictMemorySafety", as: .error),
    ]
}
