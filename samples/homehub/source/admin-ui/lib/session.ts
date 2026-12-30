import { readFileSync } from "node:fs";
import { cookies } from "next/headers";
import { redirect } from "next/navigation";
import { jwtVerify } from "jose";

const key = readFileSync(process.env.SESSION_KEY_FILE ?? "/etc/homehub/session.key");

export async function readSession(): Promise<{ user: string } | null> {
  const token = cookies().get("session")?.value;
  if (!token) return null;
  try {
    const { payload } = await jwtVerify(token, key, { algorithms: ["HS256"] });
    return typeof payload.sub === "string" ? { user: payload.sub } : null;
  } catch {
    return null;
  }
}

/** For pages: sends visitors without a valid session to the sign-in page. */
export async function requireSession() {
  const session = await readSession();
  if (!session) redirect("/login");
  return session;
}
