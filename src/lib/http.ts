import { NextResponse } from "next/server";
import { ZodError } from "zod";

export class AppError extends Error {
  constructor(
    public readonly statusCode: number,
    message: string,
    public readonly code?: string
  ) {
    super(message);
    this.name = "AppError";
  }
}

export function jsonNoStore(data: unknown, status = 200) {
  return NextResponse.json(data, {
    status,
    headers: {
      "Cache-Control": "private, no-store, no-cache, must-revalidate, max-age=0",
      Pragma: "no-cache",
      Expires: "0",
    },
  });
}

export function handleApiError(error: unknown) {
  if (error instanceof AppError) {
    return jsonNoStore(
      { error: error.message, code: error.code ?? "APP_ERROR" },
      error.statusCode
    );
  }
  if (error instanceof ZodError) {
    return jsonNoStore(
      {
        error: error.issues[0]?.message ?? "Invalid request input",
        issues: error.issues.map((i) => ({
          path: i.path.join("."),
          message: i.message,
        })),
        code: "VALIDATION_ERROR",
      },
      400
    );
  }

  console.error("[API_ERROR]", error);
  return jsonNoStore(
    { error: "An unexpected server error occurred", code: "INTERNAL_ERROR" },
    500
  );
}
