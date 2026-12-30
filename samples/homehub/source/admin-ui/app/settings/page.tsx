import { requireSession } from "../../lib/session";

export default async function Settings() {
  await requireSession();
  return <main><h1>Settings</h1><p>Hub name, time zone and updates.</p></main>;
}
