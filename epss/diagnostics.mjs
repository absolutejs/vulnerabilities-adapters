// Package-owned offline checks. Only static call metadata is inspected.
const targets = [
  { from: "@absolutejs/vulnerabilities-epss", name: "batchEpssCves" },
  { from: "@absolutejs/vulnerabilities-epss", name: "createEpssAdapter" },
];
function inspect(input, { absent, unknown }) {
  function epss(r) {
    if (r.api === "batchEpssCves") {
      const items = list(r, 0);
      if (items?.length === 0) r.errors.add("Supply at least one CVE");
      for (const item of items ?? [])
        validate(
          r,
          item.literal("$self"),
          "CVE identifiers",
          (v) => typeof v === "string" && /^CVE-\d{4}-\d{4,}$/i.test(v.trim()),
        );
      r.secondary("maxBatchSize", 1);
      r.secondary("maxUrlLength", 1);
    } else r.endpoint("url");
    const date = r.api === "batchEpssCves" ? arg(r, 1, "date") : r.get("date");
    if (date !== absent)
      validate(
        r,
        date,
        "a calendar date in YYYY-MM-DD",
        (v) =>
          typeof v === "string" &&
          /^\d{4}-\d{2}-\d{2}$/.test(v) &&
          Number.isFinite(Date.parse(v)) &&
          new Date(v).toISOString().startsWith(v),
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
  function arg(r, index, key) {
    return r.call.argumentLiteral
      ? r.call.argumentLiteral(index, key)
      : unknown;
  }
  epss(input);
}
export default {
  contract: 1,
  check(context) {
    if (!context.reviewSource)
      return [
        {
          id: "source",
          label: "vulnerabilities-epss diagnostics",
          status: "skip",
          detail: "Use Doctor 0.147.0 or later for package source checks.",
        },
      ];
    return context.reviewSource(targets, inspect);
  },
};
