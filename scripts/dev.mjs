import { spawn } from "node:child_process";

const npmCmd = process.platform === "win32" ? "npm.cmd" : "npm";

function startService(name, prefix) {
  const child = spawn(npmCmd, ["--prefix", prefix, "run", "dev"], {
    stdio: "inherit",
    shell: process.platform === "win32",
  });

  child.on("exit", (code) => {
    if (code && code !== 0) {
      console.error(`[${name}] exited with code ${code}`);
      process.exitCode = code;
    }
  });

  return child;
}

const backend = startService("backend", "backend");
const frontend = startService("frontend", "frontend");

function shutdown() {
  backend.kill("SIGINT");
  frontend.kill("SIGINT");
}

process.on("SIGINT", shutdown);
process.on("SIGTERM", shutdown);
