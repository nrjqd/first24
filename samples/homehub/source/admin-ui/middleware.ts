import { NextRequest, NextResponse } from "next/server";

const LOCALES = ["en", "de", "fr", "nl"];

// Picks a display language. Access control lives in lib/session.ts and runs in every page and route.
export function middleware(req: NextRequest) {
  const res = NextResponse.next();
  if (!req.cookies.get("locale")) {
    const wanted = (req.headers.get("accept-language") ?? "en").slice(0, 2);
    res.cookies.set("locale", LOCALES.includes(wanted) ? wanted : "en");
  }
  return res;
}

export const config = { matcher: ["/((?!_next/static|favicon.ico).*)"] };
