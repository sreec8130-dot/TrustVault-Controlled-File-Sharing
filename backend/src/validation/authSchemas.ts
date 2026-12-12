import { z } from "zod";

export const passwordPolicySchema = z
  .string()
  .min(10, "Password must be at least 10 characters long")
  .max(128, "Password must not exceed 128 characters")
  .regex(/[A-Z]/, "Password must include at least one uppercase letter")
  .regex(/[a-z]/, "Password must include at least one lowercase letter")
  .regex(/[0-9]/, "Password must include at least one number")
  .regex(/[^A-Za-z0-9]/, "Password must include at least one special character");

export const registerSchema = z
  .object({
    name: z
      .string()
      .trim()
      .min(2, "Name must be at least 2 characters")
      .max(100, "Name must not exceed 100 characters"),
    email: z
      .string()
      .trim()
      .email("Valid email address is required")
      .max(254, "Email is too long")
      .transform((val) => val.toLowerCase()),
    password: passwordPolicySchema,
  })
  .strict();

export const loginSchema = z
  .object({
    email: z
      .string()
      .trim()
      .email("Valid email address is required")
      .max(254)
      .transform((val) => val.toLowerCase()),
    password: z
      .string()
      .min(1, "Password is required")
      .max(128, "Password must not exceed 128 characters"),
  })
  .strict();

export const updateProfileSchema = z
  .object({
    name: z
      .string()
      .trim()
      .min(2, "Name must be at least 2 characters")
      .max(100, "Name must not exceed 100 characters")
      .optional(),
    currentPassword: z.string().min(1).max(128).optional(),
    newPassword: passwordPolicySchema.optional(),
  })
  .strict()
  .refine(
    (data) =>
      data.name !== undefined ||
      (data.currentPassword !== undefined && data.newPassword !== undefined),
    {
      message: "Provide a name update or both currentPassword and newPassword",
    }
  )
  .refine(
    (data) =>
      (data.currentPassword === undefined && data.newPassword === undefined) ||
      (data.currentPassword !== undefined && data.newPassword !== undefined),
    {
      message: "Both currentPassword and newPassword are required to change password",
    }
  );

export const updateUserRoleSchema = z
  .object({
    role: z.enum(["USER", "ADMIN"]),
  })
  .strict();

export const uuidParamSchema = z.string().uuid("Invalid identifier format");
