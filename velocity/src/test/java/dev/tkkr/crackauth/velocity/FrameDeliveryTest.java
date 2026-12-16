package dev.tkkr.crackauth.velocity;

import org.junit.jupiter.api.Test;

import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

class FrameDeliveryTest {
    private final ArrayDeque<Runnable> scheduled = new ArrayDeque<>();
    private final List<byte[]> sent = new ArrayList<>();
    private final List<String> failed = new ArrayList<>();
    private boolean current = true;
    private final FrameDelivery<String> delivery = new FrameDelivery<>(scheduled::add, key -> current,
            (key, frame) -> sent.add(frame), failed::add);

    @Test
    void retriesSameFrameAndReportsMissingAcknowledgementOnce() {
        byte[] frame = {1};
        delivery.start("backend", frame);
        delivery.start("backend", new byte[]{2});
        delivery.acknowledge("other");
        for (int i = 0; i < 3; i++) {
            scheduled.remove().run();
        }
        assertEquals(List.of(frame, frame, frame), sent);
        assertEquals(List.of("backend"), failed);
        assertTrue(scheduled.isEmpty());
    }

    @Test
    void acknowledgementAndSwitchStopOnlyTheirOwnRetries() {
        delivery.start("backend", new byte[]{1});
        scheduled.remove().run();
        delivery.acknowledge("backend");
        delivery.start("backend", new byte[]{2});
        scheduled.remove().run();
        current = false;
        scheduled.remove().run();
        assertEquals(3, sent.size());
        assertTrue(scheduled.isEmpty());
        assertTrue(failed.isEmpty());
    }
}
