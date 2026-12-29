// Package-owned offline checks. Only static call metadata is inspected.
const targets = [
  { from: "@absolutejs/vulnerabilities-osv", name: "createOsvAdapter" },
  { from: "@absolutejs/vulnerabilities-osv", name: "normalizeOsvAdvisory" },
];
function inspect(input, { absent, unknown }) {
  function osv(r) {
    if (r.api === "normalizeOsvAdvisory") {
      for (const [name, v] of [
        ["modified", r.get("modified")],
        ["fetchedAt", arg(r, 1, "fetchedAt")],
      ])
        validate(
          r,
          v,
          "a timestamp for " + name,
          (v) => typeof v === "string" && Number.isFinite(Date.parse(v)),
        );
      r.secondCallback("sourceUrl");
    } else {
      r.endpoint("apiUrl");
      for (const q of list(r, 0, "queries") ?? [])
        for (const k of [
          "commit",
          "package.ecosystem",
          "package.name",
          "package.purl",
          "version",
        ])
          if (q.literal(k) !== absent)
            validate(r, q.literal(k), "nonblank OSV " + k, nonblank);
    }
  }
  function arg(r, index, key) {
    return r.call.argumentLiteral
      ? r.call.argumentLiteral(index, key)
      : unknown;
  }
  function validate(r, v, label, valid) {
    if (v === unknown) r.pending.add(label);
    else if (!valid(v)) r.errors.add("Provide " + label);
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
  const nonblank = (v) => typeof v === "string" && !!v.trim();
  osv(input);
}
export default {
  contract: 1,
  check(context) {
    if (!context.reviewSource)
      return [
        {
          id: "source",
          label: "vulnerabilities-osv diagnostics",
          status: "skip",
          detail: "Use Doctor 0.147.0 or later for package source checks.",
        },
      ];
    return context.reviewSource(targets, inspect);
  },
};
