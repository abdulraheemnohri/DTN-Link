// SyncPolicy.swift — background sync + notification policy for the iOS
// shell (Phase 35). Pure Foundation, no UIKit/FFI imports, mirrored 1:1
// with the Android shell's SyncPolicy.kt and covered by XCTest.
import Foundation

public struct SyncPolicy: Equatable {
    /// Poll cadence while the user is looking at the app.
    public let foregroundIntervalSeconds: Int
    /// Poll cadence while the app is backgrounded (BGAppRefreshTask).
    public let backgroundIntervalSeconds: Int
    /// First retry delay after a failed sync.
    public let initialBackoffSeconds: Int
    /// Ceiling for the exponential failure backoff.
    public let maxBackoffSeconds: Int

    public init(foregroundIntervalSeconds: Int = 30,
                backgroundIntervalSeconds: Int = 300,
                initialBackoffSeconds: Int = 60,
                maxBackoffSeconds: Int = 1800) {
        precondition(foregroundIntervalSeconds > 0, "foreground interval must be positive")
        precondition(backgroundIntervalSeconds > 0, "background interval must be positive")
        precondition(initialBackoffSeconds > 0, "initial backoff must be positive")
        precondition(maxBackoffSeconds >= initialBackoffSeconds, "backoff cap below the initial backoff")
        self.foregroundIntervalSeconds = foregroundIntervalSeconds
        self.backgroundIntervalSeconds = backgroundIntervalSeconds
        self.initialBackoffSeconds = initialBackoffSeconds
        self.maxBackoffSeconds = maxBackoffSeconds
    }

    /// Seconds until the next sync: the foreground/background cadence,
    /// or the exponential backoff (initial * 2^(failures-1), capped)
    /// when the last consecutiveFailures syncs failed. The backoff is
    /// never allowed to fall below the base cadence.
    public func nextIntervalSeconds(foreground: Bool, consecutiveFailures: Int) -> Int {
        let base = foreground ? foregroundIntervalSeconds : backgroundIntervalSeconds
        guard consecutiveFailures > 0 else { return base }
        var backoff = initialBackoffSeconds
        var steps = consecutiveFailures - 1
        while steps > 0 && backoff < maxBackoffSeconds {
            backoff *= 2
            steps -= 1
        }
        return max(base, min(backoff, maxBackoffSeconds))
    }
}

/// One notification worth posting, with its rendered content.
public struct SyncNotificationContent: Equatable {
    /// Highest inbound message id covered; the new dedupe watermark.
    public let latestMessageId: Int64
    public let newCount: Int
    public let senderCount: Int
    public let title: String
    public let text: String
    /// Single-line preview of the newest message body, or nil.
    public let preview: String?
}

/// Turns a poll result into at most one notification. The rules are
/// deliberate and test-pinned:
///  - a foregrounded app never notifies (the user is already looking);
///  - outbound messages never notify;
///  - only messages newer than the last notified id notify (dedupe);
///  - a batch of messages becomes one summary notification.
public enum SyncPlanner {
    public static let title = "DTN-Link"
    public static let previewMaxChars = 80

    public static func plan(lastNotifiedMessageId: Int64?,
                            appInForeground: Bool,
                            newInbound: [Message]) -> SyncNotificationContent? {
        if appInForeground { return nil }
        let floor = lastNotifiedMessageId ?? Int64.min
        let candidates = newInbound.filter { $0.direction == .inbound && $0.id > floor }
        guard let latest = candidates.max(by: { $0.id < $1.id }) else { return nil }
        let senders = Set(candidates.map(\.peer))
        let n = candidates.count
        let c = senders.count
        return SyncNotificationContent(
            latestMessageId: latest.id,
            newCount: n,
            senderCount: c,
            title: title,
            text: "\(n) new message\(n == 1 ? "" : "s") from \(c) contact\(c == 1 ? "" : "s")",
            preview: preview(latest.body))
    }

    /// The next watermark: the newest inbound id of a poll, even when
    /// nothing notified (a foreground poll must not suppress later
    /// background alerts for the messages it drained).
    public static func nextWatermark(current: Int64?, polled: [Message]) -> Int64? {
        let newest = polled.filter { $0.direction == .inbound }.map(\.id).max()
        switch (current, newest) {
        case (nil, nil): return nil
        case (nil, let n?): return n
        case (let cur?, nil): return cur
        case (let cur?, let n?): return max(cur, n)
        }
    }

    /// Collapse whitespace runs and cap the preview at 80 chars.
    public static func preview(_ body: String) -> String? {
        let collapsed = body.split(whereSeparator: { $0.isWhitespace }).joined(separator: " ")
        if collapsed.isEmpty { return nil }
        if collapsed.count <= previewMaxChars { return collapsed }
        let cut = collapsed.prefix(previewMaxChars).trimmingCharacters(in: .whitespaces)
        return cut + "…"
    }
}
