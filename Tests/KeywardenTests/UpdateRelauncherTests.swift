import XCTest
@testable import Keywarden

/// When a running Keywarden moves to the copy an update put on disk.
final class UpdateRelauncherTests: XCTestCase {
    @MainActor
    func testRelaunchesOnlyForAVerifiedOtherBuild() {
        let decide = UpdateRelauncher.decide
        XCTAssertEqual(decide("24", "25", true, .locked), .now)
        XCTAssertEqual(decide("24", "25", true, .loggedOut), .now)
        XCTAssertEqual(decide("24", "25", true, .loading), .now)
        // An unlocked vault isn't locked out from under the user; the relaunch waits.
        XCTAssertEqual(decide("24", "25", true, .unlocked), .whenLocked)
        // A bundle still being copied fails its signature check.
        XCTAssertEqual(decide("24", "25", false, .locked), .none)
        XCTAssertEqual(decide("25", "25", true, .locked), .none)
        XCTAssertEqual(decide("24", nil, true, .locked), .none)
        XCTAssertEqual(decide(nil, "25", true, .locked), .none)
    }

    @MainActor
    func testReadsTheBuildOnDisk() throws {
        let bundle = FileManager.default.temporaryDirectory.appendingPathComponent("Relaunch-\(UUID().uuidString).app")
        defer { try? FileManager.default.removeItem(at: bundle) }
        XCTAssertNil(UpdateRelauncher.diskVersion(of: bundle))
        let contents = bundle.appendingPathComponent("Contents")
        try FileManager.default.createDirectory(at: contents, withIntermediateDirectories: true)
        let plist = try PropertyListSerialization.data(fromPropertyList: ["CFBundleVersion": "25"], format: .xml, options: 0)
        try plist.write(to: contents.appendingPathComponent("Info.plist"))
        XCTAssertEqual(UpdateRelauncher.diskVersion(of: bundle), "25")
    }
}
