import { describe, expect, test } from "bun:test";
import { Type } from "typebox";
import { Value } from "typebox/value";
import { manifest } from "../src/manifest";

describe("manifest schemas", () => {
  test("settings are a typebox 1.x object schema", () => {
    expect(Type.IsObject(manifest.settings)).toBe(true);
  });

  test("every tool input is a typebox 1.x object or union schema", () => {
    for (const [name, tool] of Object.entries(manifest.tools ?? {})) {
      expect({
        name,
        typebox: Type.IsObject(tool.input) || Type.IsUnion(tool.input),
      }).toEqual({ name, typebox: true });
    }
  });

  test("implementation settings are typebox 1.x and apply their defaults", () => {
    const postgres = manifest.implements?.find(
      (implementation) =>
        implementation.factory === "createPostgresVulnerabilityStore",
    );
    expect(postgres?.settings).toBeDefined();
    if (!postgres?.settings) return;
    expect(Type.IsObject(postgres.settings)).toBe(true);
    expect(Value.Default(postgres.settings, {})).toEqual({
      ensureSchema: true,
      tablePrefix: "vulnerability",
    });
  });
});
