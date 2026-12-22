import { expect, test } from "bun:test";
import { vulnerabilityFailureKind } from "@absolutejs/vulnerabilities/health";
import { createEpssAdapter } from "../src";

const failure = (response: Response) =>
  createEpssAdapter({ cves: ["CVE-2026-0001"], fetch: async () => response })
    .fetch({ cursor: null, signal: new AbortController().signal })
    .catch((error: unknown) => vulnerabilityFailureKind(error));

test("an HTTP failure keeps its status", async () => {
  expect(await failure(new Response("", { status: 502 }))).toBe("down");
  expect(await failure(new Response("", { status: 429 }))).toBe("busy");
});

test("an answer that doesn't validate, or names CVEs not asked for, reads as invalid", async () => {
  expect(await failure(Response.json({ status: "bad" }))).toBe("invalid");
  expect(
    await failure(
      Response.json({
        data: [
          {
            cve: "CVE-2026-9999",
            date: "2026-07-18",
            epss: "0.1",
            percentile: "0.5",
          },
        ],
        status: "OK",
        "status-code": 200,
      }),
    ),
  ).toBe("invalid");
});
