// @vitest-environment node

import { describe, expect, it } from "vitest";

import { mergeOpenIdFederationFormValues } from "./realm-update";

describe("mergeOpenIdFederationFormValues", () => {
  it("keeps an explicitly cleared Terms of Service URI cleared", () => {
    const savedRealm = mergeOpenIdFederationFormValues(
      {
        realm: "test",
        openIdFederationTosUri: "https://example.org/terms",
      },
      {
        realm: "test",
        openIdFederationTosUri: "",
      },
    );

    expect(JSON.parse(JSON.stringify(savedRealm))).toHaveProperty(
      "openIdFederationTosUri",
      null,
    );
  });

  it("preserves a saved value when the field is absent from the form", () => {
    const savedRealm = mergeOpenIdFederationFormValues(
      {
        realm: "test",
        openIdFederationTosUri: "https://example.org/terms",
      },
      { realm: "test" },
    );

    expect(savedRealm.openIdFederationTosUri).toBe("https://example.org/terms");
  });
});
