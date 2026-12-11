import "server-only";
import { z } from "zod";
import { AppError } from "@/lib/http";
import { getPublicEnv } from "./env";

const serverEnvSchema = z.object({
  SUPABASE_SERVICE_ROLE_KEY: z
    .string()
    .min(20, "SUPABASE_SERVICE_ROLE_KEY is required on the server"),
  ADMIN_BOOTSTRAP_EMAIL: z.string().email().optional(),
});

export function getServerEnv() {
  const pub = getPublicEnv();
  const parsed = serverEnvSchema.safeParse({
    SUPABASE_SERVICE_ROLE_KEY: process.env.SUPABASE_SERVICE_ROLE_KEY,
    ADMIN_BOOTSTRAP_EMAIL: process.env.ADMIN_BOOTSTRAP_EMAIL || undefined,
  });

  if (!parsed.success) {
    throw new AppError(
      500,
      "Server-side Supabase secret key is not configured. Set SUPABASE_SERVICE_ROLE_KEY in .env.local or your hosting environment variables.",
      "CONFIG_ERROR"
    );
  }

  return { ...pub, ...parsed.data };
}
