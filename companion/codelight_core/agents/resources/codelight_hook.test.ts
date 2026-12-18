import { describe, expect, test } from "bun:test";
import { mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { spawnSync } from "node:child_process";

import {
  type CodelightReport,
  type CodelightSnapshot,
  orderedSink,
  processTransport,
} from "./codelight_hook.ts";

function report(
  state: CodelightReport["state"],
  sessionId = "session-1",
): CodelightReport {
  return {
    agentId: "opencode",
    sessionId,
    state,
    eventName: "session.status",
    cwd: "/workspace",
  };
}

const snapshot: CodelightSnapshot = {
  agentId: "opencode", complete: true, sessions: [],
  eventName: "session.status.snapshot", cwd: "",
};

function within<T>(promise: Promise<T>, ms: number): Promise<T> {
  let timer: ReturnType<typeof setTimeout> | undefined;
  const timeout = new Promise<never>((_, reject) => {
    timer = setTimeout(() => reject(new Error(`no signal within ${ms} ms`)), ms);
  });
  return Promise.race([promise, timeout]).finally(() => clearTimeout(timer));
}

function acknowledged(
  send: (onDelivery: (delivered: boolean) => void) => void,
): Promise<boolean> {
  return new Promise((resolve) => send(resolve));
}

// A reporter that appends its hook and stdin payload to a log, one line each.
function recordingReporter(log: string): string[] {
  return ["/bin/sh", "-c", '{ printf "%s " "$4"; cat; echo; } >> "$0"', log];
}

function recorded(log: string): Array<{ hook: string; session?: string }> {
  return readFileSync(log, "utf8").trim().split("\n").map((line) => {
    const space = line.indexOf(" ");
    const input: unknown = JSON.parse(line.slice(space + 1));
    const session = typeof input === "object" && input !== null &&
        "session_id" in input && typeof input.session_id === "string"
      ? input.session_id
      : undefined;
    return session === undefined
      ? { hook: line.slice(0, space) }
      : { hook: line.slice(0, space), session };
  });
}

describe("ordered hook sink", () => {
  test("does not start the next report until the previous report completes", () => {
    const started: string[] = [];
    const completions: Array<() => void> = [];
    const sink = orderedSink((item, complete) => {
      started.push(item.state);
      completions.push(complete);
    });

    sink(report("idle"));
    sink(report("working"));

    expect(started).toEqual(["idle"]);
    completions[0]?.();
    expect(started).toEqual(["idle", "working"]);
  });

  test("replaces a queued value with a newer one of the same key", () => {
    const started: string[] = [];
    const superseded: string[] = [];
    const completions: Array<() => void> = [];
    const sink = orderedSink<CodelightReport>((item, complete) => {
      started.push(`${item.sessionId}:${item.state}`);
      completions.push(complete);
    }, {
      key: (item) => item.sessionId,
      superseded: (item) => superseded.push(`${item.sessionId}:${item.state}`),
    });

    sink(report("working", "a"));
    sink(report("waiting", "a"));
    sink(report("working", "b"));
    sink(report("idle", "a"));

    expect(superseded).toEqual(["a:waiting"]);
    completions[0]?.();
    completions[1]?.();
    expect(started).toEqual(["a:working", "b:working", "a:idle"]);
  });

  test("drain hands back the values not yet started", () => {
    const sink = orderedSink<CodelightReport>(() => {});
    sink(report("working"));
    sink(report("idle", "session-2"));
    sink(report("ended", "session-3"));

    expect(sink.drain().map((item) => item.state)).toEqual(["idle", "ended"]);
    expect(sink.drain()).toEqual([]);
  });
});

test("short-lived host delivers its running and queued reports before explicit exit", () => {
  const directory = mkdtempSync(join(tmpdir(), "codelight-lifetime-"));
  const receipt = join(directory, "receipt");
  try {
    const host = spawnSync(process.execPath, [
      join(import.meta.dir, "transport_lifetime.fixture.ts"), "host", receipt,
    ], { encoding: "utf8", timeout: 10_000 });
    expect(host.status).toBe(0);
    const result: unknown = JSON.parse(host.stdout);
    expect(result).toEqual({ pid: host.pid });
    expect(readFileSync(receipt, "utf8")).toBe(
      `${host.pid} working\n${host.pid} snapshot\n`,
    );
  } finally {
    rmSync(directory, { recursive: true, force: true });
  }
});

describe("process transport", () => {
  test("acknowledges a reporter that exits successfully", async () => {
    const transport = processTransport(["/bin/sh", "-c", "exit 0"]);
    expect(await within(acknowledged((ack) => transport.snapshot(snapshot, ack)), 5000))
      .toBe(true);
  });

  test("reports a failing reporter as undelivered", async () => {
    const home = mkdtempSync(join(tmpdir(), "codelight-ack-"));
    const previous = process.env["CODELIGHT_CONFIG_HOME"];
    process.env["CODELIGHT_CONFIG_HOME"] = home;
    try {
      const transport = processTransport(["/bin/sh", "-c", "exit 1"]);
      expect(await within(acknowledged((ack) => transport.snapshot(snapshot, ack)), 5000))
        .toBe(false);
    } finally {
      if (previous === undefined) delete process.env["CODELIGHT_CONFIG_HOME"];
      else process.env["CODELIGHT_CONFIG_HOME"] = previous;
      rmSync(home, { recursive: true, force: true });
    }
  });

  test("delivers in order and only the newest queued report per session", async () => {
    const directory = mkdtempSync(join(tmpdir(), "codelight-order-"));
    const log = join(directory, "log");
    try {
      const transport = processTransport(recordingReporter(log));
      transport.event(report("working", "a"));
      transport.event(report("waiting", "a"));
      transport.event(report("working", "b"));
      transport.event(report("idle", "a"));
      const delivered = acknowledged((ack) => transport.snapshot(snapshot, ack));

      expect(await within(delivered, 5000)).toBe(true);
      expect(recorded(log)).toEqual([
        { hook: "working", session: "a" },
        { hook: "working", session: "b" },
        { hook: "idle", session: "a" },
        { hook: "snapshot" },
      ]);
    } finally {
      rmSync(directory, { recursive: true, force: true });
    }
  });

  test("acknowledges a superseded snapshot as undelivered", async () => {
    const directory = mkdtempSync(join(tmpdir(), "codelight-supersede-"));
    const log = join(directory, "log");
    try {
      const transport = processTransport(recordingReporter(log));
      transport.event(report("working"));
      const older = acknowledged((ack) => transport.snapshot(snapshot, ack));
      const newer = acknowledged((ack) =>
        transport.snapshot({ ...snapshot, eventName: "newer" }, ack));

      expect(await within(older, 5000)).toBe(false);
      expect(await within(newer, 5000)).toBe(true);
      expect(recorded(log).map(({ hook }) => hook)).toEqual(["working", "snapshot"]);
      expect(readFileSync(log, "utf8")).toContain('"hook_event_name":"newer"');
    } finally {
      rmSync(directory, { recursive: true, force: true });
    }
  });
});
