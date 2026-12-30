package io.meridian.homehub;

import com.sun.net.httpserver.HttpServer;
import java.net.InetSocketAddress;
import java.util.concurrent.Executors;
import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.Logger;

public final class GatewayMain {
    private static final Logger log = LogManager.getLogger(GatewayMain.class);

    public static void main(String[] args) throws Exception {
        int port = Integer.parseInt(System.getenv().getOrDefault("HUB_PORT", "8443"));
        DeviceRegistry registry = new DeviceRegistry(System.getenv().getOrDefault("HUB_DB", "/var/lib/homehub/devices.db"));
        HttpServer server = HttpServer.create(new InetSocketAddress("0.0.0.0", port), 64);
        server.createContext("/v1/pair", new PairingHandler(registry));
        server.createContext("/v1/events", new EventHandler(registry, new CloudForwarder()));
        server.setExecutor(Executors.newFixedThreadPool(8));
        server.start();
        log.info("Gateway listening on port {}", port);
    }

    private GatewayMain() {}
}
