import { appendFileSync } from "node:fs";
import { processTransport } from "./codelight_hook.ts";

const mode = process.argv[2];
const receipt = process.argv[3];
if (receipt === undefined) throw new Error("missing receipt path");
switch (mode) {
  case "hook":
    appendFileSync(receipt, `${process.ppid} ${process.argv.at(-1)}\n`);
    break;
  case "host": {
    const transport = processTransport([
      process.execPath, import.meta.path, "hook", receipt,
    ]);
    // The event starts a reporter; the snapshot is still queued at exit.
    transport.event({
      agentId: "opencode", sessionId: "session-1", state: "working",
      eventName: "session.status", cwd: "",
    });
    transport.snapshot({
      agentId: "opencode", complete: true, sessions: [],
      eventName: "session.status.snapshot", cwd: "",
    });
    process.stdout.write(JSON.stringify({ pid: process.pid }));
    process.exit(0);
  }
  default:
    throw new Error("unknown fixture mode");
}
