import { NextRequest, NextResponse } from "next/server";

export async function GET(request: NextRequest) {
  const id = request.nextUrl.searchParams.get("id")?.trim() ?? "";
  if (!/^\d{6,16}$/.test(id)) {
    return NextResponse.json({ error: "Invalid probe id" }, { status: 400 });
  }

  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), 5000);
  try {
    const res = await fetch(`https://bash.ws/dnsleak/test/${id}?json`, {
      signal: controller.signal,
      cache: "no-store",
      headers: {
        Accept: "application/json",
        "User-Agent": "ipcheck-audit/1.0",
      },
    });
    if (!res.ok) {
      return NextResponse.json({ entries: [] }, { status: 200 });
    }
    const data = await res.json();
    return NextResponse.json(
      { entries: Array.isArray(data) ? data : [] },
      {
        headers: {
          "Cache-Control": "no-store, no-cache, must-revalidate, max-age=0",
        },
      }
    );
  } catch {
    return NextResponse.json({ entries: [] }, { status: 200 });
  } finally {
    clearTimeout(timer);
  }
}
