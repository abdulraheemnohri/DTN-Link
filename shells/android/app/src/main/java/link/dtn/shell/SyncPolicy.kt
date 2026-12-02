package link.dtn.shell

/**
 * Pure sync-scheduling and notification policy for the mobile shells
 * (Phase 35), shared verbatim by the Android background service and
 * mirrored 1:1 in the iOS shell's SyncPolicy.swift. No Android, FFI or
 * UI imports on purpose: every rule here is covered by JVM unit tests.
 */
data class SyncPolicy(
    /** Poll cadence while the user is looking at the app. */
    val foregroundIntervalSeconds: Long = 30,
    /** Poll cadence while the app is backgrounded (alarm-driven). */
    val backgroundIntervalSeconds: Long = 300,
    /** First retry delay after a failed sync. */
    val initialBackoffSeconds: Long = 60,
    /** Ceiling for the exponential failure backoff. */
    val maxBackoffSeconds: Long = 1800,
) {
    init {
        require(foregroundIntervalSeconds > 0) { "foreground interval must be positive" }
        require(backgroundIntervalSeconds > 0) { "background interval must be positive" }
        require(initialBackoffSeconds > 0) { "initial backoff must be positive" }
        require(maxBackoffSeconds >= initialBackoffSeconds) { "backoff cap below the initial backoff" }
    }

    /**
     * Seconds until the next sync: the foreground/background cadence,
     * or the exponential backoff (initial * 2^(failures-1), capped) when
     * the last [consecutiveFailures] syncs failed. The backoff is never
     * allowed to fall below the base cadence, so failures can never make
     * the shell sync faster than healthy operation.
     */
    fun nextIntervalSeconds(foreground: Boolean, consecutiveFailures: Int): Long {
        val base = if (foreground) foregroundIntervalSeconds else backgroundIntervalSeconds
        if (consecutiveFailures <= 0) return base
        var backoff = initialBackoffSeconds
        var steps = consecutiveFailures - 1
        while (steps > 0 && backoff < maxBackoffSeconds) {
            val doubled = backoff * 2
            if (doubled <= backoff) { backoff = maxBackoffSeconds; break } // overflow guard
            backoff = doubled
            steps--
        }
        return maxOf(base, minOf(backoff, maxBackoffSeconds))
    }
}

/** One notification worth posting, with its rendered content. */
data class SyncNotification(
    /** Highest inbound message id covered; the new dedupe watermark. */
    val latestMessageId: Long,
    val newCount: Int,
    val senderCount: Int,
    val title: String,
    val text: String,
    /** Single-line preview of the newest message body, or null. */
    val preview: String?,
)

/**
 * Turns a poll result into at most one notification. The rules are
 * deliberate and test-pinned:
 *  - a foregrounded app never notifies (the user is already looking);
 *  - outbound messages never notify;
 *  - only messages newer than the last notified id notify (dedupe);
 *  - a batch of messages becomes one summary notification.
 */
object SyncPlanner {
    const val TITLE = "DTN-Link"
    const val PREVIEW_MAX_CHARS = 80

    fun plan(
        lastNotifiedMessageId: Long?,
        appInForeground: Boolean,
        newInbound: List<DtnMessage>,
    ): SyncNotification? {
        if (appInForeground) return null
        val floor = lastNotifiedMessageId ?: Long.MIN_VALUE
        val candidates = newInbound.filter { it.direction == Messages.DIR_IN && it.id > floor }
        if (candidates.isEmpty()) return null
        val latest = candidates.maxBy { it.id }
        val senders = candidates.map { it.peer }.toCollection(LinkedHashSet())
        return SyncNotification(
            latestMessageId = latest.id,
            newCount = candidates.size,
            senderCount = senders.size,
            title = TITLE,
            text = plural(candidates.size, "new message") + " from " + plural(senders.size, "contact"),
            preview = preview(latest.body),
        )
    }

    /**
     * The next watermark: the newest inbound id of a poll, even when
     * nothing notified (a foreground poll must not suppress later
     * background alerts for the same messages it drained).
     */
    fun nextWatermark(current: Long?, polled: List<DtnMessage>): Long? {
        val newest = polled.filter { it.direction == Messages.DIR_IN }.maxOfOrNull { it.id }
        return when {
            newest == null -> current
            current == null -> newest
            else -> maxOf(current, newest)
        }
    }

    /** Collapse whitespace runs and cap the preview at 80 chars. */
    fun preview(body: String): String? {
        val collapsed = body.split(Regex("\\s+")).filter { it.isNotEmpty() }.joinToString(" ")
        if (collapsed.isEmpty()) return null
        if (collapsed.length <= PREVIEW_MAX_CHARS) return collapsed
        return collapsed.take(PREVIEW_MAX_CHARS).trimEnd() + "…"
    }

    private fun plural(n: Int, what: String): String =
        n.toString() + " " + what + if (n == 1) "" else "(s)"
}
