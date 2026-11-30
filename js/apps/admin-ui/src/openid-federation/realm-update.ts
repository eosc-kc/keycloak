import type RealmRepresentation from "@keycloak/keycloak-admin-client/lib/defs/realmRepresentation";

import { isEmptyValue } from "../util";

const openIdFederationFields: (keyof RealmRepresentation)[] = [
  "openIdFederationContacts",
  "openIdFederationHistoricalKeysEndpoint",
  "openIdFederationLogoUri",
  "openIdFederationOrganizationName",
  "openIdFederationOrganizationUri",
  "openIdFederationPolicyUri",
  "openIdFederationTosUri",
  "openIdFederationResolveEndpoint",
];

export const mergeOpenIdFederationFormValues = (
  realm: RealmRepresentation,
  formValues: RealmRepresentation,
): RealmRepresentation => {
  const normalizedValues = { ...formValues };

  for (const field of openIdFederationFields) {
    if (!Object.prototype.hasOwnProperty.call(formValues, field)) {
      continue;
    }

    if (formValues[field] === undefined) {
      delete normalizedValues[field];
    } else if (isEmptyValue(formValues[field])) {
      Object.assign(normalizedValues, { [field]: null });
    }
  }

  return {
    ...realm,
    ...normalizedValues,
    id: formValues.realm,
  };
};
