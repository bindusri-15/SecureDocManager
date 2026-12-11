import crypto from "node:crypto";
import { afterEach, describe, expect, it } from "vitest";
import { getPublicEnv } from "@/lib/env";
import { AppError } from "@/lib/http";
import type { AuditEventInput } from "@/lib/security/audit";
import {
  loginUser,
  registerUser,
  type AuthGateway,
} from "@/lib/security/auth-service";
import type { UserProfile } from "@/lib/types";

class InMemoryAuthGateway implements AuthGateway {
  public users = new Map<
    string,
    { id: string; email: string; password: string; confirmed: boolean }
  >();
  public profiles = new Map<string, UserProfile>();
  public auditEvents: AuditEventInput[] = [];
  public signedOutCount = 0;
  public simulateTrigger = true;
  public requireEmailConfirm = false;
  public simulateDbTriggerError = false;
  public simulateRateLimit = false;

  async signUp(input: { email: string; password: string; fullName: string }) {
    if (this.simulateRateLimit) {
      return {
        user: null,
        hasSession: false,
        error: { message: "Email rate limit exceeded", status: 429 },
      };
    }
    if (this.simulateDbTriggerError) {
      return {
        user: null,
        hasSession: false,
        error: { message: "Database error saving new user", status: 500 },
      };
    }

    const email = input.email.toLowerCase();
    for (const u of this.users.values()) {
      if (u.email === email) {
        return {
          user: null,
          hasSession: false,
          error: {
            message: "User already registered",
            status: 422,
            code: "user_already_exists",
          },
        };
      }
    }

    const id = crypto.randomUUID();
    this.users.set(id, {
      id,
      email,
      password: input.password,
      confirmed: !this.requireEmailConfirm,
    });

    if (this.simulateTrigger) {
      const now = new Date().toISOString();
      this.profiles.set(id, {
        id,
        email,
        full_name: input.fullName,
        role: "owner",
        is_active: true,
        created_at: now,
        updated_at: now,
      });
    }

    return {
      user: { id, email },
      hasSession: !this.requireEmailConfirm,
      error: null,
    };
  }

  async signInWithPassword(input: { email: string; password: string }) {
    const email = input.email.toLowerCase();
    for (const u of this.users.values()) {
      if (u.email === email) {
        if (u.password !== input.password) {
          return {
            user: null,
            error: {
              message: "Invalid login credentials",
              status: 400,
              code: "invalid_credentials",
            },
          };
        }
        if (!u.confirmed) {
          return {
            user: null,
            error: {
              message: "Email not confirmed",
              status: 400,
              code: "email_not_confirmed",
            },
          };
        }
        return { user: { id: u.id, email: u.email }, error: null };
      }
    }
    return {
      user: null,
      error: {
        message: "Invalid login credentials",
        status: 400,
        code: "invalid_credentials",
      },
    };
  }

  async signOut() {
    this.signedOutCount += 1;
  }

  async getProfileById(userId: string): Promise<UserProfile | null> {
    return this.profiles.get(userId) ?? null;
  }

  async ensureOwnerProfile(input: {
    id: string;
    email: string;
    fullName: string;
  }): Promise<UserProfile> {
    const now = new Date().toISOString();
    const profile: UserProfile = {
      id: input.id,
      email: input.email.toLowerCase(),
      full_name: input.fullName,
      role: "owner",
      is_active: true,
      created_at: now,
      updated_at: now,
    };
    this.profiles.set(input.id, profile);
    return profile;
  }

  async audit(event: AuditEventInput) {
    this.auditEvents.push(event);
    return event;
  }
}

describe("Registration & Login Flow (API + Profile + Error Handling)", () => {
  const originalUrl = process.env.NEXT_PUBLIC_SUPABASE_URL;
  const originalAnon = process.env.NEXT_PUBLIC_SUPABASE_ANON_KEY;

  afterEach(() => {
    if (originalUrl === undefined) delete process.env.NEXT_PUBLIC_SUPABASE_URL;
    else process.env.NEXT_PUBLIC_SUPABASE_URL = originalUrl;
    if (originalAnon === undefined)
      delete process.env.NEXT_PUBLIC_SUPABASE_ANON_KEY;
    else process.env.NEXT_PUBLIC_SUPABASE_ANON_KEY = originalAnon;
  });

  it("Registers a new user with default 'owner' role and allows immediate sign-in", async () => {
    const gateway = new InMemoryAuthGateway();

    const reg = await registerUser(gateway, {
      fullName: "Jane Doe",
      email: "Jane.Doe@Vault.Test",
      password: "StrongPassword123!",
      role: "admin", // Must be ignored; newly registered users always start as 'owner'
    });

    expect(reg.email).toBe("jane.doe@vault.test");
    expect(reg.profile.role).toBe("owner");
    expect(reg.profile.is_active).toBe(true);
    expect(reg.requiresEmailConfirmation).toBe(false);

    // Subsequent sign-in succeeds
    const login = await loginUser(gateway, {
      email: "jane.doe@vault.test",
      password: "StrongPassword123!",
    });
    expect(login.profile.id).toBe(reg.userId);
    expect(login.profile.role).toBe("owner");

    expect(gateway.auditEvents.map((e) => e.action)).toEqual([
      "auth.register",
      "auth.login",
    ]);
  });

  it("Provisions an 'owner' profile if the DB trigger has not created one yet", async () => {
    const gateway = new InMemoryAuthGateway();
    gateway.simulateTrigger = false;

    const reg = await registerUser(gateway, {
      fullName: "Fallback User",
      email: "fallback@vault.test",
      password: "StrongPassword123!",
    });

    expect(reg.profile.role).toBe("owner");
    expect(await gateway.getProfileById(reg.userId)).not.toBeNull();
  });

  it("Handles email confirmation mode and blocks login until confirmed", async () => {
    const gateway = new InMemoryAuthGateway();
    gateway.requireEmailConfirm = true;

    const reg = await registerUser(gateway, {
      fullName: "Confirm User",
      email: "confirm@vault.test",
      password: "StrongPassword123!",
    });
    expect(reg.requiresEmailConfirmation).toBe(true);

    await expect(
      loginUser(gateway, {
        email: "confirm@vault.test",
        password: "StrongPassword123!",
      })
    ).rejects.toMatchObject({ statusCode: 403, code: "EMAIL_NOT_CONFIRMED" });
  });

  it("Maps duplicate email, rate limit, DB trigger failure, and invalid password cleanly", async () => {
    const gateway = new InMemoryAuthGateway();

    // Weak password rejected by Zod before hitting Supabase
    await expect(
      registerUser(gateway, {
        fullName: "Short Pw",
        email: "pw@vault.test",
        password: "123",
      })
    ).rejects.toThrow();

    // Duplicate email -> 409
    await registerUser(gateway, {
      fullName: "First User",
      email: "dup@vault.test",
      password: "StrongPassword123!",
    });
    await expect(
      registerUser(gateway, {
        fullName: "Second User",
        email: "dup@vault.test",
        password: "StrongPassword123!",
      })
    ).rejects.toMatchObject({ statusCode: 409, code: "EMAIL_ALREADY_EXISTS" });

    // Rate limit -> 429
    gateway.simulateRateLimit = true;
    await expect(
      registerUser(gateway, {
        fullName: "Rate User",
        email: "rate@vault.test",
        password: "StrongPassword123!",
      })
    ).rejects.toMatchObject({ statusCode: 429, code: "RATE_LIMITED" });
    gateway.simulateRateLimit = false;

    // DB trigger failure -> 500 PROFILE_TRIGGER_FAILED
    gateway.simulateDbTriggerError = true;
    await expect(
      registerUser(gateway, {
        fullName: "Trigger Fail",
        email: "trig@vault.test",
        password: "StrongPassword123!",
      })
    ).rejects.toMatchObject({
      statusCode: 500,
      code: "PROFILE_TRIGGER_FAILED",
    });
  });

  it("Rejects invalid credentials and suspended accounts during sign-in", async () => {
    const gateway = new InMemoryAuthGateway();
    const reg = await registerUser(gateway, {
      fullName: "Active User",
      email: "active@vault.test",
      password: "StrongPassword123!",
    });

    // Wrong password -> 401 + denied audit event
    await expect(
      loginUser(gateway, {
        email: "active@vault.test",
        password: "WrongPassword!",
      })
    ).rejects.toMatchObject({ statusCode: 401, code: "INVALID_CREDENTIALS" });

    // Suspend user and attempt login -> 403 + signs out immediately
    const profile = await gateway.getProfileById(reg.userId);
    profile!.is_active = false;

    await expect(
      loginUser(gateway, {
        email: "active@vault.test",
        password: "StrongPassword123!",
      })
    ).rejects.toMatchObject({ statusCode: 403, code: "ACCOUNT_SUSPENDED" });
    expect(gateway.signedOutCount).toBe(1);
  });

  it("Returns safe CONFIG_ERROR when Supabase env vars are missing", () => {
    delete process.env.NEXT_PUBLIC_SUPABASE_URL;
    delete process.env.NEXT_PUBLIC_SUPABASE_ANON_KEY;

    expect(() => getPublicEnv()).toThrowError(AppError);
    try {
      getPublicEnv();
    } catch (err) {
      expect((err as AppError).statusCode).toBe(500);
      expect((err as AppError).code).toBe("CONFIG_ERROR");
    }
  });
});
