# Meridian HomeHub 3.2.0

Smart home hub firmware. This is a fictional product written for the First24 demo.

- `gateway/`: Java service on port 8443. Pairs devices, receives sensor events and forwards them to the cloud broker.
- `admin-ui/`: Next.js admin page on port 3000, reachable from the home network.
- `deploy/`: service units and environment files. `dev.env` is for developer laptops, `hub.env` ships on the device.
