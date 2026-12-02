// SyncPolicyTests.swift — XCTest over the Phase 35 sync policy
// (interval/backoff math + notification planning), pure DtnModels, no
// native library needed — exactly like DtnModelsTests.
import XCTest
@testable import DtnModels

final class SyncPolicyTests: XCTestCase {
    private func inbound(_ id: Int64, peer: String = "dtn://bob", body: String = "hi") -> Message {
        Message(id: id, peer: peer, direction: .inbound, body: body, createdAt: 1, bundleKey: nil)
    }

    private func outbound(_ id: Int64, peer: String = "dtn://bob") -> Message {
        Message(id: id, peer: peer, direction: .outbound, body: "me", createdAt: 1, bundleKey: nil)
    }

    // MARK: interval math

    func testHealthyForegroundUsesTheForegroundCadence() {
        XCTAssertEqual(SyncPolicy().nextIntervalSeconds(foreground: true, consecutiveFailures: 0), 30)
    }

    func testHealthyBackgroundUsesTheBackgroundCadence() {
        XCTAssertEqual(SyncPolicy().nextIntervalSeconds(foreground: false, consecutiveFailures: 0), 300)
    }

    func testBackoffDoublesFromTheInitialDelayAndCaps() {
        let p = SyncPolicy()
        XCTAssertEqual(p.nextIntervalSeconds(foreground: false, consecutiveFailures: 1), 60)
        XCTAssertEqual(p.nextIntervalSeconds(foreground: false, consecutiveFailures: 2), 120)
        XCTAssertEqual(p.nextIntervalSeconds(foreground: false, consecutiveFailures: 3), 240)
        XCTAssertEqual(p.nextIntervalSeconds(foreground: false, consecutiveFailures: 4), 480)
        XCTAssertEqual(p.nextIntervalSeconds(foreground: false, consecutiveFailures: 5), 960)
        XCTAssertEqual(p.nextIntervalSeconds(foreground: false, consecutiveFailures: 6), 1800)
        XCTAssertEqual(p.nextIntervalSeconds(foreground: false, consecutiveFailures: 20), 1800)
    }

    func testBackoffNeverFallsBelowTheBaseCadence() {
        let p = SyncPolicy(backgroundIntervalSeconds: 600, initialBackoffSeconds: 60)
        XCTAssertEqual(p.nextIntervalSeconds(foreground: false, consecutiveFailures: 1), 600)
        XCTAssertEqual(p.nextIntervalSeconds(foreground: false, consecutiveFailures: 2), 600)
    }

    // MARK: notification planning

    func testForegroundedAppsNeverNotify() {
        XCTAssertNil(SyncPlanner.plan(lastNotifiedMessageId: nil, appInForeground: true,
                                      newInbound: [inbound(1)]))
    }

    func testOutboundOnlyPollsNeverNotify() {
        XCTAssertNil(SyncPlanner.plan(lastNotifiedMessageId: nil, appInForeground: false,
                                      newInbound: [outbound(1), outbound(2)]))
    }

    func testMessagesAtOrBelowTheWatermarkNeverReNotify() {
        let polled = [inbound(5), inbound(7), inbound(9)]
        XCTAssertNil(SyncPlanner.plan(lastNotifiedMessageId: 9, appInForeground: false, newInbound: polled))
        XCTAssertNil(SyncPlanner.plan(lastNotifiedMessageId: 10, appInForeground: false, newInbound: polled))
        let partial = SyncPlanner.plan(lastNotifiedMessageId: 7, appInForeground: false, newInbound: polled)
        XCTAssertEqual(partial?.latestMessageId, 9)
    }

    func testABatchBecomesOneSummaryWithTheNewestIdAsWatermark() {
        let plan = SyncPlanner.plan(lastNotifiedMessageId: nil, appInForeground: false,
                                    newInbound: [inbound(5, peer: "dtn://alice"),
                                                 inbound(7, peer: "dtn://bob"),
                                                 inbound(7, peer: "dtn://bob")])
        XCTAssertNotNil(plan)
        XCTAssertEqual(plan?.latestMessageId, 7)
        XCTAssertEqual(plan?.newCount, 3)
        XCTAssertEqual(plan?.senderCount, 2)
        XCTAssertEqual(plan?.title, "DTN-Link")
        XCTAssertEqual(plan?.text, "3 new messages from 2 contacts")
    }

    func testPreviewCollapsesWhitespaceAndCapsAtEightyChars() {
        let long = (1...100).map { "word\($0)" }.joined(separator: " ")
        let p = SyncPlanner.preview(long)
        XCTAssertNotNil(p)
        XCTAssertTrue(p?.hasSuffix("…") == true)
        XCTAssertLessThanOrEqual(p!.count, SyncPlanner.previewMaxChars + 1)
        XCTAssertEqual(SyncPlanner.preview("a \n\tb \n c"), "a b c")
    }

    func testBlankBodiesProduceNoPreview() {
        XCTAssertNil(SyncPlanner.preview(""))
        XCTAssertNil(SyncPlanner.preview("   \n\t "))
    }

    // MARK: watermark advancement

    func testWatermarkAdvancesToTheNewestInboundIdEvenWithoutANotification() {
        XCTAssertEqual(SyncPlanner.nextWatermark(current: nil,
                                                 polled: [inbound(9), outbound(10)]), 9)
        XCTAssertEqual(SyncPlanner.nextWatermark(current: 5, polled: [inbound(9)]), 9)
        // outbound messages never move the watermark
        XCTAssertNil(SyncPlanner.nextWatermark(current: nil, polled: [outbound(10)]))
        // an empty poll keeps the current watermark
        XCTAssertEqual(SyncPlanner.nextWatermark(current: 5, polled: []), 5)
        XCTAssertNil(SyncPlanner.nextWatermark(current: nil, polled: []))
        // the watermark never moves backwards
        XCTAssertEqual(SyncPlanner.nextWatermark(current: 9, polled: [inbound(3)]), 9)
    }
}
