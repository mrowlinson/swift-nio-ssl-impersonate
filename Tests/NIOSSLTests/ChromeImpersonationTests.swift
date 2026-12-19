//===----------------------------------------------------------------------===//
//
// Tests for the browser-impersonation profiles (fork addition).
//
//===----------------------------------------------------------------------===//

import XCTest

@testable import NIOSSL

final class ChromeImpersonationTests: XCTestCase {
    func testChrome159TrustAnchorWireFormat() {
        let wire = chrome159TrustAnchorIDs
        var ids: [[UInt8]] = []
        var index = 0
        while index < wire.count {
            let length = Int(wire[index])
            XCTAssertGreaterThan(length, 0)
            ids.append(Array(wire[(index + 1)..<(index + 1 + length)]))
            index += 1 + length
        }
        XCTAssertEqual(index, wire.count)
        XCTAssertEqual(ids.count, 28)
        // 44947.2.1: 44947 = 0x82 0xDF 0x13 in base-128, then 2, 1.
        XCTAssertEqual(ids[0], [0x82, 0xDF, 0x13, 0x02, 0x01])
        // 11129.9.15
        XCTAssertEqual(ids[27], [0xD6, 0x79, 0x09, 0x0F])
    }

    func testProfilesDifferAndBuildContexts() throws {
        let c145 = TLSConfiguration.chrome145Impersonation()
        let c159 = TLSConfiguration.chrome159Impersonation()
        XCTAssertEqual(c145.chromeImpersonation, .chrome145)
        XCTAssertEqual(c159.chromeImpersonation, .chrome159)
        XCTAssertEqual(TLSConfiguration.chromeCurrentImpersonation().chromeImpersonation, .chrome159)
        XCTAssertFalse(c145.bestEffortEquals(c159))
        XCTAssertEqual(c159.verifySignatureAlgorithms?.prefix(3).map { $0.rawValue }, [0x0904, 0x0905, 0x0906])
        XCTAssertNoThrow(try NIOSSLContext(configuration: c145))
        XCTAssertNoThrow(try NIOSSLContext(configuration: c159))
    }
}
