import { AuditAction, Prisma, Role } from "@prisma/client";
import { getPrisma } from "../db/prisma.js";
import { hashPassword, verifyDummyPassword, verifyPassword } from "../utils/crypto.js";
import { appendAuditLog } from "./auditService.js";
import {
  createSession,
  createSessionInTx,
  destroyAllSessionsForUser,
  type AuthenticatedUser,
  type SessionCreationResult,
} from "./sessionService.js";

export class AppError extends Error {
  public readonly statusCode: number;
  public readonly code: string;

  constructor(statusCode: number, message: string, code = "ERROR") {
    super(message);
    this.statusCode = statusCode;
    this.code = code;
  }
}

export function serializeUser(user: AuthenticatedUser) {
  return {
    id: user.id,
    email: user.email,
    name: user.name,
    role: user.role,
    isActive: user.isActive,
    createdAt: user.createdAt,
  };
}

export async function registerUser(params: {
  name: string;
  email: string;
  password: string;
  ipAddress: string | null;
  userAgent: string | null;
  previousRawToken?: string;
}): Promise<{ user: AuthenticatedUser; sessionResult: SessionCreationResult }> {
  const prisma = getPrisma();
  const passwordHash = await hashPassword(params.password);

  let createdUser: AuthenticatedUser;
  try {
    createdUser = await prisma.user.create({
      data: {
        name: params.name,
        email: params.email,
        passwordHash,
        // Never accept role from client input during registration.
        role: Role.USER,
        isActive: true,
      },
      select: {
        id: true,
        email: true,
        name: true,
        role: true,
        isActive: true,
        createdAt: true,
      },
    });
  } catch (err) {
    if (
      err instanceof Prisma.PrismaClientKnownRequestError &&
      err.code === "P2002"
    ) {
      throw new AppError(409, "An account with this email already exists", "EMAIL_EXISTS");
    }
    throw err;
  }

  const sessionResult = await createSession({
    userId: createdUser.id,
    ipAddress: params.ipAddress,
    userAgent: params.userAgent,
    previousRawToken: params.previousRawToken,
  });

  return { user: createdUser, sessionResult };
}

export async function loginUser(params: {
  email: string;
  password: string;
  ipAddress: string | null;
  userAgent: string | null;
  previousRawToken?: string;
}): Promise<{ user: AuthenticatedUser; sessionResult: SessionCreationResult }> {
  const prisma = getPrisma();

  const existing = await prisma.user.findUnique({
    where: { email: params.email },
    select: {
      id: true,
      email: true,
      name: true,
      role: true,
      isActive: true,
      passwordHash: true,
      createdAt: true,
    },
  });

  if (!existing) {
    await verifyDummyPassword(params.password);
    throw new AppError(401, "Invalid email or password", "INVALID_CREDENTIALS");
  }

  const passwordValid = await verifyPassword(existing.passwordHash, params.password);
  if (!passwordValid) {
    throw new AppError(401, "Invalid email or password", "INVALID_CREDENTIALS");
  }

  if (!existing.isActive) {
    throw new AppError(403, "Account is disabled", "ACCOUNT_DISABLED");
  }

  const user: AuthenticatedUser = {
    id: existing.id,
    email: existing.email,
    name: existing.name,
    role: existing.role,
    isActive: existing.isActive,
    createdAt: existing.createdAt,
  };

  // Always issue a fresh session token and record LOGIN audit entry atomically.
  const sessionResult = await prisma.$transaction(async (tx) => {
    const created = await createSessionInTx(tx, {
      userId: user.id,
      ipAddress: params.ipAddress,
      userAgent: params.userAgent,
      previousRawToken: params.previousRawToken,
    });

    await appendAuditLog(tx, {
      actorId: user.id,
      action: AuditAction.LOGIN,
      documentId: null,
      ipAddress: params.ipAddress,
      metadata: { method: "password" },
    });

    return created;
  });

  return { user, sessionResult };
}

export async function updateUserProfile(params: {
  userId: string;
  name?: string;
  currentPassword?: string;
  newPassword?: string;
  ipAddress: string | null;
  userAgent: string | null;
}): Promise<{
  user: AuthenticatedUser;
  rotatedSession?: SessionCreationResult;
}> {
  const prisma = getPrisma();

  const existing = await prisma.user.findUnique({
    where: { id: params.userId },
    select: {
      id: true,
      email: true,
      name: true,
      role: true,
      isActive: true,
      passwordHash: true,
      createdAt: true,
    },
  });

  if (!existing || !existing.isActive) {
    throw new AppError(401, "Authentication required", "UNAUTHORIZED");
  }

  const updateData: { name?: string; passwordHash?: string } = {};
  if (params.name !== undefined) {
    updateData.name = params.name;
  }

  let passwordChanged = false;
  if (params.currentPassword !== undefined && params.newPassword !== undefined) {
    const validCurrent = await verifyPassword(
      existing.passwordHash,
      params.currentPassword
    );
    if (!validCurrent) {
      throw new AppError(400, "Current password is incorrect", "INVALID_CURRENT_PASSWORD");
    }
    updateData.passwordHash = await hashPassword(params.newPassword);
    passwordChanged = true;
  }

  const updated = await prisma.user.update({
    where: { id: params.userId },
    data: updateData,
    select: {
      id: true,
      email: true,
      name: true,
      role: true,
      isActive: true,
      createdAt: true,
    },
  });

  if (passwordChanged) {
    // Revoke all old sessions after password change and issue a fresh session for current client.
    await destroyAllSessionsForUser(params.userId);
    const rotatedSession = await createSession({
      userId: params.userId,
      ipAddress: params.ipAddress,
      userAgent: params.userAgent,
    });
    return { user: updated, rotatedSession };
  }

  return { user: updated };
}

export async function listUsersForAdmin() {
  const prisma = getPrisma();
  return prisma.user.findMany({
    orderBy: { createdAt: "desc" },
    select: {
      id: true,
      email: true,
      name: true,
      role: true,
      isActive: true,
      createdAt: true,
      updatedAt: true,
    },
  });
}

export async function updateUserRoleByAdmin(params: {
  actingAdminId: string;
  targetUserId: string;
  newRole: Role;
}) {
  const prisma = getPrisma();

  if (params.actingAdminId === params.targetUserId && params.newRole !== Role.ADMIN) {
    throw new AppError(
      400,
      "Administrators cannot demote their own account",
      "SELF_DEMOTION_FORBIDDEN"
    );
  }

  const target = await prisma.user.findUnique({
    where: { id: params.targetUserId },
    select: { id: true, role: true },
  });

  if (!target) {
    throw new AppError(404, "User not found", "USER_NOT_FOUND");
  }

  return prisma.user.update({
    where: { id: params.targetUserId },
    data: { role: params.newRole },
    select: {
      id: true,
      email: true,
      name: true,
      role: true,
      isActive: true,
      createdAt: true,
      updatedAt: true,
    },
  });
}
