import { expect, test } from "bun:test";
import {
  VULNERABILITY_CONTRACT_VERSION,
  createStableFindingId,
  type ManagedVulnerabilityFinding,
} from "@absolutejs/vulnerabilities";
import { vulnerabilityFailureKind } from "@absolutejs/vulnerabilities/health";
import { createPostgresVulnerabilityStore } from "../src";
import { makePgliteTag } from "./pglite";

const timestamp = "2026-07-18T18:00:00.000Z";
const findingId = createStableFindingId({
  assetId: "production-web-1",
  componentIdentity: "pkg:deb/ubuntu/nginx@1.24.0-2ubuntu7.4",
  tenantId: "tenant-1",
  vulnerabilityIds: ["CVE-2026-0001"],
});
const finding: ManagedVulnerabilityFinding = {
  assetId: "production-web-1",
  componentId: "component-nginx",
  contract: VULNERABILITY_CONTRACT_VERSION,
  firstSeenAt: timestamp,
  id: findingId,
  lastSeenAt: timestamp,
  observationIds: ["observation-1"],
  severity: "high",
  status: "new",
  tenantId: "tenant-1",
  vulnerabilityIds: ["CVE-2026-0001"],
};

test("a stored row that no longer decodes reads as invalid, not a plain error", async () => {
  const { db, sql } = makePgliteTag();
  const store = createPostgresVulnerabilityStore({ sql });
  await store.findings.save(finding);
  await db.query(
    `UPDATE vulnerability_findings SET value = '{"not":"a finding"}'::jsonb`,
  );
  const error = await store.findings
    .get("tenant-1", findingId)
    .catch((caught: unknown) => caught);
  expect(error).toBeInstanceOf(Error);
  expect(vulnerabilityFailureKind(error)).toBe("invalid");
});

test("the caller's own invalid input stays a plain error", async () => {
  const { sql } = makePgliteTag();
  const store = createPostgresVulnerabilityStore({ sql });
  const error = await store.findings
    .save({
      ...finding,
      severity: "nope",
    } as unknown as ManagedVulnerabilityFinding)
    .catch((caught: unknown) => caught);
  expect(error).toBeInstanceOf(Error);
  expect(vulnerabilityFailureKind(error)).toBe("error");
});
