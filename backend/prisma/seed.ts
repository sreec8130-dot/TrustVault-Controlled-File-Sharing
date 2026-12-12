import { Role } from "@prisma/client";
import dotenv from "dotenv";
import { getPrisma, disconnectPrisma } from "../src/db/prisma.js";
import { hashPassword } from "../src/utils/crypto.js";

dotenv.config();

async function main() {
  if (process.env.NODE_ENV === "production") {
    throw new Error("Refusing to seed demo accounts in production");
  }

  const prisma = getPrisma();
  const demoPassword = "CipherNest#Dev2026!";
  const passwordHash = await hashPassword(demoPassword);

  const accounts = [
    {
      email: "recipient@ciphernest.dev",
      name: "Demo Recipient (User B)",
      role: Role.USER,
    },
    {
      email: "unauthorized@ciphernest.dev",
      name: "Demo Unauthorized (User C)",
      role: Role.USER,
    },
    {
      email: "admin@ciphernest.dev",
      name: "Demo Security Admin",
      role: Role.ADMIN,
    },
  ];

  for (const acc of accounts) {
    await prisma.user.upsert({
      where: { email: acc.email },
      update: {},
      create: {
        email: acc.email,
        name: acc.name,
        passwordHash,
        role: acc.role,
        isActive: true,
      },
    });
  }

  console.log("Seeded dev/test accounts:");
  for (const acc of accounts) {
    console.log(`- ${acc.email} (${acc.role})`);
  }
  console.log(`Dev password for seeded accounts: ${demoPassword}`);
}

main()
  .catch((err) => {
    console.error(err);
    process.exit(1);
  })
  .finally(async () => {
    await disconnectPrisma();
  });
