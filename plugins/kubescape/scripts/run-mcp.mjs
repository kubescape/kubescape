import { spawn } from "node:child_process";

const child = spawn("kubescape", ["mcpserver", ...process.argv.slice(2)], {
  stdio: "inherit",
});

child.on("error", (err) => {
  if (err.code === "ENOENT") {
    process.stderr.write(
      "kubescape CLI was not found on PATH. Install it from https://kubescape.io/docs/install-cli/ and try again.\n",
    );
  } else {
    process.stderr.write(`Failed to start kubescape mcpserver: ${err.message}\n`);
  }
  process.exit(1);
});

for (const sig of ["SIGINT", "SIGTERM"]) {
  process.on(sig, () => {
    if (!child.killed) {
      child.kill(sig);
    }
  });
}

child.on("exit", (code, signal) => {
  if (signal) {
    process.kill(process.pid, signal);
  } else {
    process.exit(code ?? 1);
  }
});
