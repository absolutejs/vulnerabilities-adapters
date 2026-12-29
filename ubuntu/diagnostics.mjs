// Package-owned offline checks. Only static call metadata is inspected.
const targets = [
  { from: "@absolutejs/vulnerabilities-ubuntu", name: "createUbuntuAdapter" },
];
function inspect(input, { absent, unknown }) {
  function ubuntu({ call, errors, pending }) {
    const components = call.members?.("components", "list");
    if (!components) pending.add("Ubuntu components");
    else if (!components.length)
      errors.add("Provide installed Ubuntu packages to check for advisories");
    for (const item of components ?? []) {
      for (const key of ["name", "version", "ecosystem"]) {
        const v = item.literal(key);
        if (v === unknown) pending.add("components." + key);
        else if (
          typeof v !== "string" ||
          !v.trim() ||
          (key === "ecosystem" && !/^Ubuntu:.+/.test(v))
        )
          errors.add(
            "Supply component " +
              key +
              (key === "ecosystem" ? " in Ubuntu:<release> form" : ""),
          );
      }
    }
  }
  ubuntu(input);
}
export default {
  contract: 1,
  check(context) {
    if (!context.reviewSource)
      return [
        {
          id: "source",
          label: "vulnerabilities-ubuntu diagnostics",
          status: "skip",
          detail: "Use Doctor 0.147.0 or later for package source checks.",
        },
      ];
    return context.reviewSource(targets, inspect);
  },
};
