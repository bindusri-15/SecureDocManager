import { AppError } from "@/lib/http";
import type { AuditEventInput, RequestAuditContext } from "@/lib/security/audit";
import type { UserProfile } from "@/lib/types";
import { loginSchema, registerSchema } from "@/lib/validation";

export interface AuthGateway {
  signUp(input: {
    email: string;
    password: string;
    fullName: string;
  }): Promise<{
    user: { id: string; email: string } | null;
    hasSession: boolean;
    error: { message: string; status?: number; code?: string } | null;
  }>;

  signInWithPassword(input: {
    email: string;
    password: string;
  }): Promise<{
    user: { id: string; email: string } | null;
    error: { message: string; status?: number; code?: string } | null;
  }>;

  signOut(): Promise<void>;

  getProfileById(userId: string): Promise<UserProfile | null>;

  ensureOwnerProfile(input: {
    id: string;
    email: string;
    fullName: string;
  }): Promise<UserProfile>;

  audit(event: AuditEventInput): Promise<unknown>;
}

function mapSignUpError(err: { message: string; status?: number; code?: string }): AppError {
  const msg = err.message.toLowerCase();
  if (
    err.code === "user_already_exists" ||
    msg.includes("already registered") ||
    msg.includes("already exists")
  ) {
    return new AppError(
      409,
      "An account with this email already exists. Please sign in instead.",
      "EMAIL_ALREADY_EXISTS"
    );
  }
  if (err.status === 429 || msg.includes("rate limit")) {
    return new AppError(
      429,
      "Supabase signup email rate limit reached (2 emails/hour on default SMTP). Disable 'Confirm email' in Supabase Dashboard → Authentication → Providers → Email, or wait and retry.",
      "RATE_LIMITED"
    );
  }
  if (msg.includes("database error saving new user")) {
    return new AppError(
      500,
      "Auth succeeded, but database profile creation failed. Verify Stage 2 SQL migrations (profiles table and trigger) are applied in Supabase.",
      "PROFILE_TRIGGER_FAILED"
    );
  }
  if (err.status === 400 || err.status === 422) {
    return new AppError(400, err.message, "SIGNUP_VALIDATION_FAILED");
  }
  return new AppError(500, err.message || "Registration failed", "SIGNUP_FAILED");
}

function mapSignInError(err: { message: string; status?: number; code?: string }): AppError {
  const msg = err.message.toLowerCase();
  if (msg.includes("email not confirmed")) {
    return new AppError(
      403,
      "Please confirm your email address from your inbox before signing in.",
      "EMAIL_NOT_CONFIRMED"
    );
  }
  if (
    msg.includes("invalid login credentials") ||
    err.code === "invalid_credentials" ||
    err.status === 400
  ) {
    return new AppError(401, "Invalid email or password", "INVALID_CREDENTIALS");
  }
  if (err.status === 429 || msg.includes("rate limit")) {
    return new AppError(
      429,
      "Too many sign-in attempts. Please wait a moment and try again.",
      "RATE_LIMITED"
    );
  }
  return new AppError(500, err.message || "Sign-in failed", "LOGIN_FAILED");
}

export async function registerUser(
  gateway: AuthGateway,
  rawInput: unknown,
  auditCtx?: RequestAuditContext
): Promise<{
  userId: string;
  email: string;
  profile: UserProfile;
  requiresEmailConfirmation: boolean;
}> {
  const parsed = registerSchema.parse(rawInput);

  const signUpResult = await gateway.signUp({
    email: parsed.email,
    password: parsed.password,
    fullName: parsed.fullName,
  });

  if (signUpResult.error) {
    await gateway.audit({
      actorId: null,
      actorEmail: parsed.email,
      action: "auth.register_failed",
      resourceType: "session",
      resourceId: null,
      status: "error",
      ipAddress: auditCtx?.ipAddress ?? null,
      userAgent: auditCtx?.userAgent ?? null,
      metadata: { reason: signUpResult.error.code ?? signUpResult.error.message },
    });
    throw mapSignUpError(signUpResult.error);
  }

  if (!signUpResult.user) {
    throw new AppError(
      500,
      "Registration did not return a user record",
      "SIGNUP_INCOMPLETE"
    );
  }

  // Ensure profile exists with default role 'owner' (never 'admin')
  const existingProfile = await gateway.getProfileById(signUpResult.user.id);
  const profile =
    existingProfile ??
    (await gateway.ensureOwnerProfile({
      id: signUpResult.user.id,
      email: signUpResult.user.email,
      fullName: parsed.fullName,
    }));

  await gateway.audit({
    actorId: signUpResult.user.id,
    actorEmail: profile.email,
    action: "auth.register",
    resourceType: "profile",
    resourceId: signUpResult.user.id,
    status: "success",
    ipAddress: auditCtx?.ipAddress ?? null,
    userAgent: auditCtx?.userAgent ?? null,
    metadata: {
      role: profile.role,
      requires_email_confirmation: !signUpResult.hasSession,
    },
  });

  return {
    userId: signUpResult.user.id,
    email: profile.email,
    profile,
    requiresEmailConfirmation: !signUpResult.hasSession,
  };
}

export async function loginUser(
  gateway: AuthGateway,
  rawInput: unknown,
  auditCtx?: RequestAuditContext
): Promise<{ profile: UserProfile }> {
  const parsed = loginSchema.parse(rawInput);

  const result = await gateway.signInWithPassword({
    email: parsed.email,
    password: parsed.password,
  });

  if (result.error || !result.user) {
    await gateway.audit({
      actorId: null,
      actorEmail: parsed.email,
      action: "auth.login_failed",
      resourceType: "session",
      resourceId: null,
      status: "denied",
      ipAddress: auditCtx?.ipAddress ?? null,
      userAgent: auditCtx?.userAgent ?? null,
      metadata: { reason: result.error?.code ?? "invalid_credentials" },
    });
    throw result.error
      ? mapSignInError(result.error)
      : new AppError(401, "Invalid email or password", "INVALID_CREDENTIALS");
  }

  const profile = await gateway.getProfileById(result.user.id);
  if (!profile) {
    await gateway.signOut();
    throw new AppError(
      403,
      "User profile not found. Ensure database migrations are applied.",
      "PROFILE_MISSING"
    );
  }

  if (!profile.is_active) {
    await gateway.signOut();
    await gateway.audit({
      actorId: result.user.id,
      actorEmail: profile.email,
      action: "auth.login_suspended",
      resourceType: "session",
      resourceId: result.user.id,
      status: "denied",
      ipAddress: auditCtx?.ipAddress ?? null,
      userAgent: auditCtx?.userAgent ?? null,
    });
    throw new AppError(
      403,
      "Your account has been suspended. Contact an administrator.",
      "ACCOUNT_SUSPENDED"
    );
  }

  await gateway.audit({
    actorId: result.user.id,
    actorEmail: profile.email,
    action: "auth.login",
    resourceType: "session",
    resourceId: result.user.id,
    status: "success",
    ipAddress: auditCtx?.ipAddress ?? null,
    userAgent: auditCtx?.userAgent ?? null,
    metadata: { role: profile.role },
  });

  return { profile };
}
