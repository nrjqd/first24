import { NextResponse } from "next/server";
import { z } from "zod";
import { listDevices, removeDevice } from "../../../lib/hub";
import { readSession } from "../../../lib/session";

export async function GET() {
  if (!(await readSession())) return NextResponse.json({ error: "sign in" }, { status: 401 });
  return NextResponse.json(await listDevices());
}

export async function DELETE(req: Request) {
  if (!(await readSession())) return NextResponse.json({ error: "sign in" }, { status: 401 });
  const { serial } = z.object({ serial: z.string().regex(/^[A-Z0-9]{12}$/) }).parse(await req.json());
  await removeDevice(serial);
  return new NextResponse(null, { status: 204 });
}
