import { expect, test } from "bun:test";
import { vulnerabilityFailureKind } from "@absolutejs/vulnerabilities/health";
import { createOsvAdapter } from "../src";

const failure = (respond: () => Response) =>
  createOsvAdapter({
    fetch: async () => respond(),
    queries: [{ package: { ecosystem: "npm", name: "left-pad" } }],
    retry: { attempts: 1 },
  })
    .fetch({ cursor: null, signal: new AbortController().signal })
    .catch((error: unknown) => vulnerabilityFailureKind(error));

test("an HTTP failure keeps its status after the retries", async () => {
  expect(await failure(() => new Response("", { status: 503 }))).toBe("down");
  expect(await failure(() => new Response("", { status: 401 }))).toBe(
    "credentials",
  );
});

test("misaligned or malformed batch results read as invalid", async () => {
  expect(await failure(() => Response.json({ results: [] }))).toBe("invalid");
  expect(await failure(() => Response.json({ results: ["nope"] }))).toBe(
    "invalid",
  );
});
