import { spawnSync } from "node:child_process";
import { Worker } from "node:worker_threads";
import { invalidateFailedReport } from "./codelight_failure.ts";

export type CodelightState =
  | "working"
  | "waiting"
  | "idle"
  | "ended"
  | "unknown";

export type CodelightReport = {
  readonly agentId: string;
  readonly sessionId: string;
  readonly state: CodelightState;
  readonly eventName: string;
  readonly cwd: string;
  readonly providerEvidenceComplete?: boolean;
};

export type CodelightSnapshotSession = {
  readonly sessionId: string;
  readonly state: "working" | "waiting" | "idle";
};

export type CodelightSnapshot = {
  readonly agentId: string;
  readonly complete: boolean;
  readonly sessions: readonly CodelightSnapshotSession[];
  readonly eventName: string;
  readonly cwd: string;
};

export type CodelightSink = (report: CodelightReport) => void;
// Reports whether the reporter accepted the snapshot. A sink that never calls
// it leaves delivery unconfirmed, so callers must keep resending.
export type SnapshotDelivery = (delivered: boolean) => void;
export type CodelightSnapshotSink = (
  snapshot: CodelightSnapshot,
  onDelivery?: SnapshotDelivery,
) => void;

export type CodelightTransport = {
  readonly event: CodelightSink;
  readonly snapshot: CodelightSnapshotSink;
};

export type CompletingSink<T> = (
  value: T,
  complete: () => void,
) => void;

export type OrderedSinkOptions<T> = {
  // A value replaces the queued, not yet started value with the same key; the
  // replaced value goes to `superseded`. The newer value keeps its own place.
  readonly key?: (value: T) => string;
  readonly superseded?: (value: T) => void;
};

export type OrderedSink<T> = {
  (value: T): void;
  // Removes and returns the values not yet started, oldest first.
  drain(): T[];
};

export function orderedSink<T = CodelightReport>(
  send: CompletingSink<T>,
  options: OrderedSinkOptions<T> = {},
): OrderedSink<T> {
  const queue: T[] = [];
  let active = false;

  const startNext = (): void => {
    if (active) return;
    const value = queue.shift();
    if (value === undefined) return;
    active = true;
    let completed = false;
    const complete = (): void => {
      if (completed) return;
      completed = true;
      active = false;
      startNext();
    };
    try {
      send(value, complete);
    } catch {
      complete();
    }
  };

  const sink = (value: T): void => {
    const key = options.key?.(value);
    if (key !== undefined) {
      const index = queue.findIndex((queued) => options.key?.(queued) === key);
      const [replaced] = index < 0 ? [] : queue.splice(index, 1);
      if (replaced !== undefined) options.superseded?.(replaced);
    }
    queue.push(value);
    startNext();
  };
  sink.drain = (): T[] => queue.splice(0);
  return sink;
}

type LifecycleMessage =
  | { readonly kind: "event"; readonly value: CodelightReport }
  | {
    readonly kind: "snapshot";
    readonly value: CodelightSnapshot;
    readonly onDelivery: SnapshotDelivery | undefined;
  };

type HookInvocation = {
  readonly agentId: string;
  readonly hook: string;
  readonly input: Readonly<Record<string, unknown>>;
};

export type ReporterJob = {
  readonly command: readonly string[];
  readonly invocation: HookInvocation;
  // The host's environment when the reporter starts: the worker's own copy is
  // fixed at its creation, but a reporter must see what the host sees now.
  readonly env: Readonly<Record<string, string | undefined>>;
};

function hookInvocation(message: LifecycleMessage): HookInvocation {
  switch (message.kind) {
    case "event":
      return {
        agentId: message.value.agentId,
        hook: message.value.state,
        input: {
          session_id: message.value.sessionId,
          hook_event_name: message.value.eventName,
          cwd: message.value.cwd,
          provider_evidence_complete:
            message.value.providerEvidenceComplete ?? true,
        },
      };
    case "snapshot":
      return {
        agentId: message.value.agentId,
        hook: "snapshot",
        input: {
          hook_event_name: message.value.eventName,
          cwd: message.value.cwd,
          complete: message.value.complete,
          sessions: message.value.sessions.map(({ sessionId, state }) => ({
            session_id: sessionId,
            state,
          })),
        },
      };
  }
}

// Every report for the same session, or every snapshot of the same agent,
// describes the same state at a later moment, so only the newest queued one
// needs a reporter.
function coalescingKey(message: LifecycleMessage): string {
  switch (message.kind) {
    case "event":
      return `event\0${message.value.agentId}\0${message.value.sessionId}`;
    case "snapshot":
      return `snapshot\0${message.value.agentId}`;
  }
}

const REPORTER_TIMEOUT_MS = 2000;

// Runs one reporter to completion and taints the agent when it fails. It
// blocks its thread, so only the reporter worker calls it.
export function runReporter(job: ReporterJob): boolean {
  const { command, invocation, env } = job;
  const executable = command[0];
  const result = executable === undefined ? undefined : spawnSync(
    executable,
    [
      ...command.slice(1),
      "--agent",
      invocation.agentId,
      "--hook",
      invocation.hook,
    ],
    {
      env,
      input: JSON.stringify(invocation.input),
      stdio: ["pipe", "ignore", "ignore"],
      timeout: REPORTER_TIMEOUT_MS,
      killSignal: "SIGKILL",
    },
  );
  const delivered = result !== undefined && result.error === undefined &&
    result.status === 0 && result.signal === null;
  if (!delivered) invalidateFailedReport(invocation.agentId, env);
  return delivered;
}

type ReporterResult = { readonly id: number; readonly delivered: boolean };

function isReporterResult(value: unknown): value is ReporterResult {
  return typeof value === "object" && value !== null &&
    "id" in value && typeof value.id === "number" &&
    "delivered" in value && typeof value.delivered === "boolean";
}

// One reporter thread per host process. Each reporter must find the host as
// its OS ancestor, and the host may exit at any moment (OpenCode exits
// explicitly after short commands), so the main thread never waits for a
// reporter while it runs, and on exit it hands every queued report to the
// thread and waits, on a shared counter, until the thread has finished them.
const reporterThread = (() => {
  const finished = new Int32Array(new SharedArrayBuffer(4));
  const outstanding = new Map<number, {
    readonly job: ReporterJob;
    readonly done: (delivered: boolean) => void;
  }>();
  const drains = new Set<() => ReporterJob[]>();
  let worker: Worker | undefined;
  let exitHooked = false;
  let nextId = 0;
  let posted = 0;

  const abandon = (): void => {
    worker = undefined;
    posted = Atomics.load(finished, 0);
    const lost = [...outstanding.values()];
    outstanding.clear();
    for (const { job, done } of lost) {
      try {
        invalidateFailedReport(job.invocation.agentId, job.env);
      } catch { // no-excuse-ok: catch - monitoring cannot break the host agent.
      }
      done(false);
    }
  };

  const start = (): Worker => {
    const started = new Worker(
      new URL("./codelight_reporter_worker.ts", import.meta.url),
      { workerData: { finished } },
    );
    started.unref();
    started.on("message", (message: unknown) => {
      if (!isReporterResult(message)) return;
      const entry = outstanding.get(message.id);
      outstanding.delete(message.id);
      entry?.done(message.delivered);
    });
    started.on("error", () => {
      if (worker === started) abandon();
    });
    started.on("exit", () => {
      if (worker === started) abandon();
    });
    if (!exitHooked) {
      exitHooked = true;
      process.on("exit", flush);
    }
    return started;
  };

  const post = (job: ReporterJob, done: (delivered: boolean) => void): void => {
    worker ??= start();
    const id = nextId++;
    outstanding.set(id, { job, done });
    posted += 1;
    worker.postMessage({ id, ...job });
  };

  const flush = (): void => {
    for (const drain of drains) {
      for (const job of drain()) post(job, () => {});
    }
    // Each reporter is killed after its own timeout, so this wait is bounded.
    const deadline = performance.now() +
      (posted - Atomics.load(finished, 0)) * (REPORTER_TIMEOUT_MS + 500);
    for (;;) {
      const count = Atomics.load(finished, 0);
      const remaining = deadline - performance.now();
      if (count >= posted || remaining <= 0) return;
      Atomics.wait(finished, 0, count, remaining);
    }
  };

  return {
    post,
    register: (drain: () => ReporterJob[]): void => {
      drains.add(drain);
    },
  };
})();

export function processTransport(
  command: readonly string[],
): CodelightTransport {
  const job = (message: LifecycleMessage): ReporterJob => ({
    command,
    invocation: hookInvocation(message),
    env: { ...process.env },
  });
  const send = orderedSink<LifecycleMessage>((message, complete) => {
    reporterThread.post(job(message), (delivered) => {
      try {
        if (message.kind === "snapshot") message.onDelivery?.(delivered);
      } finally {
        complete();
      }
    });
  }, {
    key: coalescingKey,
    superseded: (message) => {
      if (message.kind === "snapshot") message.onDelivery?.(false);
    },
  });
  reporterThread.register(() => send.drain().map(job));
  return {
    event: (report) => send({ kind: "event", value: report }),
    snapshot: (snapshot, onDelivery) =>
      send({ kind: "snapshot", value: snapshot, onDelivery }),
  };
}

export function processSink(command: readonly string[]): CodelightSink {
  return processTransport(command).event;
}
