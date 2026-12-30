package io.meridian.homehub;

import org.apache.logging.log4j.LogManager;

/** Manual smoke test, not part of the firmware image. */
final class LoggingSmokeTest {
    public static void main(String[] args) {
        LogManager.getLogger("smoke").info("hello {}", args.length > 0 ? args[0] : "world");
    }
}
