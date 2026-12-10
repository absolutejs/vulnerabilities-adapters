import { describe, expect, test } from "bun:test";
import { getTableName, isTable } from "drizzle-orm";
import type { PgTable } from "drizzle-orm/pg-core";
import {
  vulnerabilityAlertDeliveries,
  vulnerabilityAlertEvents,
  vulnerabilityAlertIncidents,
  vulnerabilityAlertPolicyVersions,
  vulnerabilityFeedLeases,
  vulnerabilityFeedRecords,
  vulnerabilityFeedSnapshots,
  vulnerabilityFeedSyncRuns,
  vulnerabilityFindings,
  vulnerabilityObservations,
  vulnerabilityRemediationExecutions,
  vulnerabilityRemediationPlans,
  vulnerabilityRemediationVerifications,
  vulnerabilityRiskAssessments,
  vulnerabilityVexApplications,
  vulnerabilityVexDecisions,
} from "../src";

// Typecheck-level proof: every exported table must stay assignable to the
// installed drizzle-orm's PgTable (rc.5+ requires `isAlias` in the table config).
const tables: PgTable[] = [
  vulnerabilityAlertDeliveries,
  vulnerabilityAlertEvents,
  vulnerabilityAlertIncidents,
  vulnerabilityAlertPolicyVersions,
  vulnerabilityFeedLeases,
  vulnerabilityFeedRecords,
  vulnerabilityFeedSnapshots,
  vulnerabilityFeedSyncRuns,
  vulnerabilityFindings,
  vulnerabilityObservations,
  vulnerabilityRemediationExecutions,
  vulnerabilityRemediationPlans,
  vulnerabilityRemediationVerifications,
  vulnerabilityRiskAssessments,
  vulnerabilityVexApplications,
  vulnerabilityVexDecisions,
];

describe("exported drizzle tables", () => {
  test("are drizzle tables assignable to PgTable", () => {
    expect(tables).toHaveLength(16);
    for (const table of tables) {
      expect({ name: getTableName(table), table: isTable(table) }).toEqual({
        name: getTableName(table),
        table: true,
      });
    }
  });
});
