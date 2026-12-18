import { parentPort, workerData } from "node:worker_threads";
import { type ReporterJob, runReporter } from "./codelight_hook.ts";

// Runs reporters one at a time, off the host's event loop. The shared counter
// lets the host wait for them synchronously while it exits.
const finished: unknown = workerData?.finished;
if (!(finished instanceof Int32Array) || parentPort === null) {
  throw new Error("codelight reporter worker started without its host");
}
const host = parentPort;

host.on("message", (message: ReporterJob & { readonly id: number }) => {
  let delivered = false;
  try {
    delivered = runReporter(message);
  } catch { // no-excuse-ok: catch - a taint that cannot be written is still a failed report.
  }
  Atomics.add(finished, 0, 1);
  Atomics.notify(finished, 0);
  host.postMessage({ id: message.id, delivered });
});
