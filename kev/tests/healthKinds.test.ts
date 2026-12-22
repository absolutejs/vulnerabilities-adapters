import { expect, test } from "bun:test";
import { vulnerabilityFailureKind } from "@absolutejs/vulnerabilities/health";
import { createKevAdapter } from "../src";

const failure = (response: Response) =>
  createKevAdapter({ fetch: async () => response })
    .fetch({ cursor: null, signal: new AbortController().signal })
    .catch((error: unknown) => vulnerabilityFailureKind(error));

test("an HTTP failure keeps its status: 503 is down, 429 busy, 403 credentials", async () => {
  expect(await failure(new Response("", { status: 503 }))).toBe("down");
  expect(await failure(new Response("", { status: 429 }))).toBe("busy");
  expect(await failure(new Response("", { status: 403 }))).toBe("credentials");
});

test("a catalog that doesn't validate reads as invalid", async () => {
  expect(await failure(Response.json({ vulnerabilities: "nope" }))).toBe(
    "invalid",
  );
});
