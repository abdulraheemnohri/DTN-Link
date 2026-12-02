package link.dtn.shell

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.fail
import org.junit.Test

/**
 * JVM tests over the Phase 35 sync policy: interval/backoff math and
 * the notification-planning rules. Pure Kotlin under test — no Android
 * or FFI involvement, exactly like MessagesTest.
 */
class SyncPolicyTest {
    private fun inbound(id: Long, peer: String = "dtn://bob", body: String = "hi") =
        DtnMessage(id, peer, Messages.DIR_IN, body, 1L, null)

    private fun outbound(id: Long, peer: String = "dtn://bob") =
        DtnMessage(id, peer, Messages.DIR_OUT, "me", 1L, null)

    // ---- interval math -------------------------------------------------

    @Test
    fun healthyForegroundUsesTheForegroundCadence() {
        assertEquals(30L, SyncPolicy().nextIntervalSeconds(foreground = true, consecutiveFailures = 0))
    }

    @Test
    fun healthyBackgroundUsesTheBackgroundCadence() {
        assertEquals(300L, SyncPolicy().nextIntervalSeconds(foreground = false, consecutiveFailures = 0))
    }

    @Test
    fun backoffDoublesFromTheInitialDelayAndCaps() {
        val p = SyncPolicy()
        assertEquals(60L, p.nextIntervalSeconds(false, 1))
        assertEquals(120L, p.nextIntervalSeconds(false, 2))
        assertEquals(240L, p.nextIntervalSeconds(false, 3))
        assertEquals(480L, p.nextIntervalSeconds(false, 4))
        assertEquals(960L, p.nextIntervalSeconds(false, 5))
        assertEquals(1800L, p.nextIntervalSeconds(false, 6))
        assertEquals(1800L, p.nextIntervalSeconds(false, 20))
    }

    @Test
    fun backoffNeverFallsBelowTheBaseCadence() {
        val p = SyncPolicy(backgroundIntervalSeconds = 600, initialBackoffSeconds = 60)
        assertEquals(600L, p.nextIntervalSeconds(false, 1))
        assertEquals(600L, p.nextIntervalSeconds(false, 2))
    }

    @Test
    fun anImpossibleBackoffCapIsRejected() {
        try {
            SyncPolicy(initialBackoffSeconds = 5, maxBackoffSeconds = 2)
            fail("expected the cap-below-backoff configuration to be rejected")
        } catch (expected: IllegalArgumentException) {
            // fail closed
        }
    }

    // ---- notification planning ------------------------------------------

    @Test
    fun foregroundedAppsNeverNotify() {
        assertNull(SyncPlanner.plan(null, true, listOf(inbound(1))))
    }

    @Test
    fun outboundOnlyPollsNeverNotify() {
        assertNull(SyncPlanner.plan(null, false, listOf(outbound(1), outbound(2))))
    }

    @Test
    fun messagesAtOrBelowTheWatermarkNeverReNotify() {
        val polled = listOf(inbound(5), inbound(7), inbound(9))
        assertNull(SyncPlanner.plan(9L, false, polled))
        assertNull(SyncPlanner.plan(10L, false, polled))
        // strictly newer messages do notify, even after a partial watermark
        assertEquals(9L, SyncPlanner.plan(7L, false, polled)?.latestMessageId)
    }

    @Test
    fun aBatchBecomesOneSummaryWithTheNewestIdAsWatermark() {
        val plan = SyncPlanner.plan(
            null, false,
            listOf(inbound(5, "dtn://alice"), inbound(7, "dtn://bob"), inbound(7, "dtn://bob")),
        ) ?: fail("expected a notification")
        assertEquals(7L, plan.latestMessageId)
        assertEquals(3, plan.newCount)
        assertEquals(2, plan.senderCount)
        assertEquals("DTN-Link", plan.title)
        assertEquals("3 new message(s) from 2 contact(s)", plan.text)
    }

    @Test
    fun previewCollapsesWhitespaceAndCapsAtEightyChars() {
        val long = (1..100).joinToString(" ") { "word" }
        val p = SyncPlanner.preview(long) ?: fail("expected a preview")
        assertTrue(p.endsWith("…"))
        assertTrue(p.length <= SyncPlanner.PREVIEW_MAX_CHARS + 1)
        assertEquals("a  b  c", SyncPlanner.preview("a \n\tb \n c"))
    }

    @Test
    fun blankBodiesProduceNoPreview() {
        assertNull(SyncPlanner.preview(""))
        assertNull(SyncPlanner.preview("   \n\t "))
    }

    // ---- watermark advancement -------------------------------------------

    @Test
    fun watermarkAdvancesToTheNewestInboundIdEvenWithoutANotification() {
        assertEquals(9L, SyncPlanner.nextWatermark(null, listOf(inbound(9), outbound(10))))
        assertEquals(9L, SyncPlanner.nextWatermark(5L, listOf(inbound(9))))
        // outbound messages never move the watermark
        assertNull(SyncPlanner.nextWatermark(null, listOf(outbound(10))))
        // an empty poll keeps the current watermark
        assertEquals(5L, SyncPlanner.nextWatermark(5L, emptyList()))
        assertNull(SyncPlanner.nextWatermark(null, emptyList()))
        // the watermark never moves backwards
        assertEquals(9L, SyncPlanner.nextWatermark(9L, listOf(inbound(3))))
    }
}
