//===----------------------------------------------------------------------===//
//
// Browser-impersonation TLS profiles.
//
// `swift-nio-ssl-impersonate` extends `apple/swift-nio-ssl` with the
// lexiforest BoringSSL patches that allow a TLS ClientHello to be
// emitted byte-for-byte compatible with a specific Chrome version.
// This file exposes the public factory(ies) on top of `TLSConfiguration`.
//
//===----------------------------------------------------------------------===//

/// Identifies a browser-impersonation profile recognised by the
/// patched BoringSSL inside this fork. Setting this on a
/// `TLSConfiguration` causes the `NIOSSLContext` constructor to apply
/// the matching cipher / extension / key-share / ALPS configuration.
public enum ChromeImpersonationProfile: Sendable, Hashable {
    /// Chrome 145 on macOS Tahoe shape: cipher list + extension order
    /// + permutation, X25519MLKEM768 post-quantum key share, ALPS new
    /// codepoint, GREASE, single-key-share offer.
    case chrome145
    /// Chrome 159 on macOS: the chrome145 shape plus the trust_anchors
    /// extension (51764), ML-DSA signature algorithms (0x0904-0x0906), ALPS
    /// for `h2` only, and two real key shares (X25519MLKEM768 and X25519).
    case chrome159
}

extension TLSConfiguration {
    /// Returns a `TLSConfiguration` that produces a TLS ClientHello
    /// shaped like Chrome 145 on macOS. Cipher order, extension order
    /// (with permutation), supported groups including X25519MLKEM768,
    /// signature algorithms, and ALPN (`h2`) are all set to match.
    ///
    /// The returned configuration:
    /// - sets `chromeImpersonation = .chrome145` so the SSL_CTX
    ///   constructor calls the patched BoringSSL setters
    /// - emits ALPN `h2` only — H2-only client
    /// - sets minimum TLS 1.2 / maximum TLS 1.3 to match Chrome
    public static func chrome145Impersonation() -> TLSConfiguration {
        return makeChromeImpersonation(profile: .chrome145)
    }

    /// Returns a `TLSConfiguration` that produces a TLS ClientHello shaped
    /// like Chrome 159 on macOS (JA4 `t13d1517h2_8daaf6152771_cb7bf5808d99`).
    public static func chrome159Impersonation() -> TLSConfiguration {
        return makeChromeImpersonation(profile: .chrome159)
    }

    /// Alias for the newest Chrome profile this fork supports (currently
    /// ``chrome159Impersonation()``). Callers that want to track "current
    /// Chrome" without a code change on every fork bump should use this.
    public static func chromeCurrentImpersonation() -> TLSConfiguration {
        return chrome159Impersonation()
    }

    private static func makeChromeImpersonation(profile: ChromeImpersonationProfile) -> TLSConfiguration {
        var config = TLSConfiguration.makeClientConfiguration()
        config.minimumTLSVersion = .tlsv12
        config.maximumTLSVersion = .tlsv13
        // Chrome 142+ ALPN extension advertises both h2 and http/1.1
        // (per lexiforest chrome_142.yaml); some servers fingerprint on
        // single-protocol ALPN as a non-Chrome signal.
        config.applicationProtocols = ["h2", "http/1.1"]

        // Chrome 145's cipher list, exact order:
        // Chrome 142+ cipher list, exact order. The leading GREASE
        // marker is auto-injected by BoringSSL when grease_enabled=1
        // (set by applyChromeImpersonation below).
        config.cipherSuiteValues = [
            .TLS_AES_128_GCM_SHA256,                       // 4865
            .TLS_AES_256_GCM_SHA384,                       // 4866
            .TLS_CHACHA20_POLY1305_SHA256,                 // 4867
            .TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,      // 49195
            .TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,        // 49199
            .TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,      // 49196
            .TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,        // 49200
            .TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256,// 52393
            .TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256,  // 52392
            .TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA,           // 49171
            .TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA,           // 49172
            .TLS_RSA_WITH_AES_128_GCM_SHA256,              // 156
            .TLS_RSA_WITH_AES_256_GCM_SHA384,              // 157
            .TLS_RSA_WITH_AES_128_CBC_SHA,                 // 47
            .TLS_RSA_WITH_AES_256_CBC_SHA,                 // 53
        ]

        // Chrome 142+ supported_groups, exact order. GREASE marker is
        // auto-injected at index 0 by BoringSSL when grease_enabled=1.
        config.curves = [
            .x25519_MLKEM768,  // 4588
            .x25519,           // 29
            .secp256r1,        // 23
            .secp384r1,        // 24
        ]

        // Chrome 142+ signature_algorithms, exact order. Affects both
        // the offered list (signing) and the accepted list (verify).
        var chromeSigAlgs: [SignatureAlgorithm] = []
        if profile == .chrome159 {
            // Chrome 159 advertises ML-DSA-44/65/87 first (after GREASE).
            chromeSigAlgs += [
                SignatureAlgorithm(rawValue: 0x0904),  // ML-DSA-44
                SignatureAlgorithm(rawValue: 0x0905),  // ML-DSA-65
                SignatureAlgorithm(rawValue: 0x0906),  // ML-DSA-87
            ]
        }
        chromeSigAlgs += [
            .ecdsaSecp256R1Sha256,  // 1027
            .rsaPssRsaeSha256,      // 2052
            .rsaPkcs1Sha256,        // 1025
            .ecdsaSecp384R1Sha384,  // 1283
            .rsaPssRsaeSha384,      // 2053
            .rsaPkcs1Sha384,        // 1281
            .rsaPssRsaeSha512,      // 2054
            .rsaPkcs1Sha512,        // 1537
        ]
        config.verifySignatureAlgorithms = chromeSigAlgs
        config.signingSignatureAlgorithms = chromeSigAlgs

        config.certificateVerification = .fullVerification
        config.renegotiationSupport = .none

        // Gates the patched-BoringSSL setters in `SSLContext.init`
        // (see applyChromeImpersonation): permute_extensions and
        // grease_enabled. Other Chrome-specific shape (ALPS,
        // compress_certificate, ECH) requires per-SSL plumbing
        // through NIOSSL and is deliberately deferred — defeating
        // simple TLS-fingerprint checks does not require it.
        config.chromeImpersonation = profile

        return config
    }
}

// MARK: - Chrome 159 trust_anchors (51764)

/// Trust anchor IDs Chrome 159 requests in its trust_anchors extension, as
/// dotted relative OIDs, in Chrome's order (captured from Chrome 159.0.8154.108
/// on macOS via tls.peet.ws).
private let chrome159TrustAnchorIDStrings: [String] = [
    "44947.2.1",
    "44947.2.6",
    "44947.2.13",
    "44947.2.14",
    "44947.2.15",
    "44947.2.18",
    "44947.2.19",
    "44947.2.20",
    "52580.200109.1.7",
    "52580.200109.1.8",
    "52580.200109.1.9",
    "52580.200109.1.10",
    "52580.200109.1.11",
    "52580.200109.1.12",
    "52580.200109.1.13",
    "52580.200109.1.18",
    "52580.200109.1.19",
    "11129.9.1",
    "11129.9.4",
    "11129.9.5",
    "11129.9.6",
    "11129.9.7",
    "11129.9.8",
    "11129.9.10",
    "11129.9.11",
    "11129.9.12",
    "11129.9.13",
    "11129.9.15",
]

/// The same list in BoringSSL wire format: a series of 8-bit length-prefixed
/// binary trust anchor IDs (each ID is the base-128 encoding of its arcs).
internal let chrome159TrustAnchorIDs: [UInt8] = {
    var out: [UInt8] = []
    for id in chrome159TrustAnchorIDStrings {
        var body: [UInt8] = []
        for arc in id.split(separator: ".").map({ UInt64($0)! }) {
            var groups: [UInt8] = [UInt8(arc & 0x7f)]
            var rest = arc >> 7
            while rest > 0 {
                groups.append(UInt8(rest & 0x7f) | 0x80)
                rest >>= 7
            }
            body.append(contentsOf: groups.reversed())
        }
        out.append(UInt8(body.count))
        out.append(contentsOf: body)
    }
    return out
}()
