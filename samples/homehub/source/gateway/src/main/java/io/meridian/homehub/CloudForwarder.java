package io.meridian.homehub;

import org.eclipse.paho.client.mqttv3.MqttClient;
import org.eclipse.paho.client.mqttv3.MqttException;
import org.eclipse.paho.client.mqttv3.persist.MemoryPersistence;

/** Sends events to the Meridian cloud broker over TLS. */
final class CloudForwarder {
    private static final String BROKER = "ssl://broker.meridian.example:8883";
    private MqttClient client;

    synchronized void publish(String serial, byte[] body) {
        try {
            if (client == null || !client.isConnected()) {
                client = new MqttClient(BROKER, "hub-" + serial, new MemoryPersistence());
                client.connect();
            }
            client.publish("hubs/" + serial + "/events", body, 1, false);
        } catch (MqttException e) {
            throw new IllegalStateException("Broker unavailable: " + e.getReasonCode());
        }
    }
}
