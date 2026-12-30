import { z } from "zod";

const Device = z.object({ serial: z.string(), model: z.string(), online: z.boolean() });
const BASE = "http://127.0.0.1:8444/internal";

export async function listDevices() {
  const res = await fetch(`${BASE}/devices`, { cache: "no-store" });
  return z.array(Device).parse(await res.json());
}

export async function removeDevice(serial: string) {
  await fetch(`${BASE}/devices/${encodeURIComponent(serial)}`, { method: "DELETE" });
}
