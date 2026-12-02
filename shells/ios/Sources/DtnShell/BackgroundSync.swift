// BackgroundSync.swift — Phase 35 background refresh + notifications
// for the iOS shell: a BGAppRefreshTask that polls the real FFI inbox
// on the SyncPolicy cadence and posts one summary notification per
// sync for inbound messages not yet announced. The controller is wired
// over a poll closure so the Example app (or any embedder) connects it
// to its live ChatController/DtnFfi instance.
import Foundation
import DtnModels

#if canImport(UIKit)
import UIKit
import BackgroundTasks
import UserNotifications
#endif

/// Identifier of the BGAppRefreshTask this controller registers. An
/// integrating app lists it under Info.plist
/// BGTaskSchedulerPermittedIdentifiers with UIBackgroundModes "fetch".
public enum BackgroundSyncTask {
    public static let identifier = "link.dtn.shell.sync"
}

public final class BackgroundSyncController {
    public var policy = SyncPolicy()
    private let poll: () throws -> [Message]
    /// Watermark of the newest inbound message already announced.
    private var lastNotifiedMessageId: Int64?
    private var consecutiveFailures = 0

    /// - Parameter poll: drains the real inbox (the ChatController poll
    ///   path) and returns the messages that arrived during this sync.
    public init(poll: @escaping () throws -> [Message]) {
        self.poll = poll
    }

    #if canImport(UIKit)
    private var foreground = true

    /// Register the refresh-task handler and request notification
    /// permission. Call once at app startup, before the app finishes
    /// launching (a BGTaskScheduler requirement).
    public func register() {
        BGTaskScheduler.shared.register(
            forTaskWithIdentifier: BackgroundSyncTask.identifier, using: nil) { [weak self] task in
                self?.handle(task: task)
        }
        UNUserNotificationCenter.current().requestAuthorization(
            options: [.alert, .sound, .badge]) { _, _ in }
    }

    /// (Re)submit the refresh task at the policy interval from now.
    public func scheduleNext(foreground: Bool) {
        self.foreground = foreground
        let request = BGAppRefreshTaskRequest(identifier: BackgroundSyncTask.identifier)
        let seconds = policy.nextIntervalSeconds(
            foreground: foreground, consecutiveFailures: consecutiveFailures)
        request.earliestBeginDate = Date(timeIntervalSinceNow: TimeInterval(seconds))
        do {
            try BGTaskScheduler.shared.submit(request)
        } catch {
            // Simulator or missing background modes: background refresh
            // is unavailable on this device; the sync stays a foreground
            // poll instead of being faked.
        }
    }

    public func onAppForeground() { scheduleNext(foreground: true) }
    public func onAppBackground() { scheduleNext(foreground: false) }

    private func handle(task: BGTask) {
        // Always chain the next run first, per the BGTaskScheduler contract.
        scheduleNext(foreground: foreground)
        task.expirationHandler = {}
        do {
            let fresh = try poll()
            consecutiveFailures = 0
            if let content = SyncPlanner.plan(lastNotifiedMessageId: lastNotifiedMessageId,
                                              appInForeground: foreground,
                                              newInbound: fresh) {
                post(content)
            }
            lastNotifiedMessageId = SyncPlanner.nextWatermark(current: lastNotifiedMessageId,
                                                              polled: fresh)
            task.setTaskCompleted(success: true)
        } catch {
            consecutiveFailures += 1
            task.setTaskCompleted(success: false)
        }
    }

    private func post(_ content: SyncNotificationContent) {
        let notification = UNMutableNotificationContent()
        notification.title = content.title
        notification.body = content.preview.map { content.text + "\n" + $0 } ?? content.text
        let request = UNNotificationRequest(
            identifier: "dtn.sync.\(content.latestMessageId)",
            content: notification, trigger: nil)
        UNUserNotificationCenter.current().add(request)
    }
    #endif
}
