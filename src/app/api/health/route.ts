import { jsonNoStore } from "@/lib/http";

export async function GET() {
  return jsonNoStore({
    ok: true,
    service: "SecureDocManager",
    timestamp: new Date().toISOString(),
  });
}
