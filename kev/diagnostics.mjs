// Package-owned offline checks. Only static call metadata is inspected.
const targets = [
  { from: "@absolutejs/vulnerabilities-kev", name: "createKevAdapter" },
  { from: "@absolutejs/vulnerabilities-kev", name: "normalizeKevCatalog" },
];
function inspect(input, { absent, unknown }) {
  function kev(r) {
    if (r.api === "createKevAdapter") {
      r.endpoint("url");
      return;
    }
    const entries = list(r, 0, "vulnerabilities");
    validate(
      r,
      r.get("count"),
      "a KEV count matching the array",
      (v) => numberIn(0)(v) && (!entries || entries.length === v),
    );
    validate(
      r,
      r.get("dateReleased"),
      "a KEV release timestamp",
      (v) => typeof v === "string" && Number.isFinite(Date.parse(v)),
    );
    for (const e of entries ?? [])
      validate(
        r,
        e.literal("cveID"),
        "a KEV CVE identifier",
        (v) => typeof v === "string" && /^CVE-\d{4}-\d{4,}$/.test(v),
      );
  }
  function list(r, index, key = "$self") {
    const items = r.call.argumentMembers?.(index, key, "list");
    if (!items) {
      const label = key === "$self" ? "argument " + (index + 1) : key;
      if (
        r.call.argumentLiteral?.(index, key === "$self" ? undefined : key) ===
          unknown &&
        !r.call.argumentMembers?.(index, key, "registry") &&
        r.call.argumentCallback?.(index) !== true
      )
        r.pending.add(label);
      else r.errors.add("Supply an array for " + label);
    }
    return items;
  }
  function validate(r, v, label, valid) {
    if (v === unknown) r.pending.add(label);
    else if (!valid(v)) r.errors.add("Provide " + label);
  }
  function numberIn(min, max = Number.MAX_SAFE_INTEGER, integer = true) {
    return (v) =>
      typeof v === "number" &&
      Number.isFinite(v) &&
      (!integer || Number.isSafeInteger(v)) &&
      v >= min &&
      v <= max;
  }
  kev(input);
}
export default {
  contract: 1,
  check(context) {
    if (!context.reviewSource)
      return [
        {
          id: "source",
          label: "vulnerabilities-kev diagnostics",
          status: "skip",
          detail: "Use Doctor 0.147.0 or later for package source checks.",
        },
      ];
    return context.reviewSource(targets, inspect);
  },
};
