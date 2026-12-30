import { listDevices } from "../lib/hub";
import { requireSession } from "../lib/session";

export default async function Home() {
  const { user } = await requireSession();
  const devices = await listDevices();
  return (
    <main>
      <h1>Devices</h1>
      <p>Signed in as {user}</p>
      <ul>{devices.map((d) => <li key={d.serial}>{d.model} {d.online ? "online" : "offline"}</li>)}</ul>
    </main>
  );
}
