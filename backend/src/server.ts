import { getEnv } from "./config/env.js";
import { disconnectPrisma } from "./db/prisma.js";
import { createApp } from "./app.js";

const env = getEnv();
const app = createApp();

const server = app.listen(env.PORT, () => {
  console.log(`TrustVault: Controlled File Sharing API listening on port ${env.PORT} (${env.NODE_ENV})`);
});

async function shutdown(signal: string) {
  console.log(`Received ${signal}, shutting down gracefully...`);
  server.close(async () => {
    await disconnectPrisma();
    process.exit(0);
  });
}

process.on("SIGINT", () => void shutdown("SIGINT"));
process.on("SIGTERM", () => void shutdown("SIGTERM"));
