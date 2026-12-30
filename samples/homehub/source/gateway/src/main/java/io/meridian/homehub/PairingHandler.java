package io.meridian.homehub;

import com.google.gson.Gson;
import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpHandler;
import java.io.IOException;
import java.io.InputStreamReader;
import java.nio.charset.StandardCharsets;
import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.Logger;

/** Pairs a new device. Runs before authentication, because a new device has no credentials yet. */
final class PairingHandler implements HttpHandler {
    private static final Logger log = LogManager.getLogger(PairingHandler.class);
    private static final Gson GSON = new Gson();
    private final DeviceRegistry registry;

    PairingHandler(DeviceRegistry registry) {
        this.registry = registry;
    }

    static final class PairRequest {
        String serial;
        String code;
        String model;
    }

    @Override
    public void handle(HttpExchange ex) throws IOException {
        PairRequest req = GSON.fromJson(new InputStreamReader(ex.getRequestBody(), StandardCharsets.UTF_8), PairRequest.class);
        String agent = ex.getRequestHeaders().getFirst("User-Agent");
        if (req == null || !registry.codeMatches(req.serial, req.code)) {
            log.warn("Pairing rejected for model {} from {} ({})", req == null ? "?" : req.model, ex.getRemoteAddress(), agent);
            ex.sendResponseHeaders(403, -1);
            return;
        }
        byte[] token = registry.issueToken(req.serial).getBytes(StandardCharsets.UTF_8);
        ex.sendResponseHeaders(200, token.length);
        ex.getResponseBody().write(token);
        ex.close();
    }
}
