package io.meridian.homehub;

import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpHandler;
import java.io.IOException;
import java.util.regex.Pattern;
import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.Logger;

/** Receives sensor events from paired devices. */
final class EventHandler implements HttpHandler {
    private static final Logger log = LogManager.getLogger(EventHandler.class);
    private static final Pattern SERIAL = Pattern.compile("[A-Z0-9]{12}");
    private final DeviceRegistry registry;
    private final CloudForwarder forwarder;

    EventHandler(DeviceRegistry registry, CloudForwarder forwarder) {
        this.registry = registry;
        this.forwarder = forwarder;
    }

    @Override
    public void handle(HttpExchange ex) throws IOException {
        String serial = ex.getRequestHeaders().getFirst("X-Device-Serial");
        String token = ex.getRequestHeaders().getFirst("X-Device-Token");
        if (serial == null || !SERIAL.matcher(serial).matches() || !registry.tokenMatches(serial, token)) {
            log.warn("Event rejected: unknown device");
            ex.sendResponseHeaders(401, -1);
            return;
        }
        byte[] body = ex.getRequestBody().readNBytes(16_384);
        forwarder.publish(serial, body);
        log.info("Forwarded {} bytes for {}", body.length, serial);
        ex.sendResponseHeaders(204, -1);
    }
}
