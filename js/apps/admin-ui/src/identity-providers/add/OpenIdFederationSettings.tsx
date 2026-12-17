import type IdentityProviderRepresentation from "@keycloak/keycloak-admin-client/lib/defs/identityProviderRepresentation";

import { FormGroup, Title } from "@patternfly/react-core";
import { useFormContext, useWatch } from "react-hook-form";
import { useTranslation } from "react-i18next";

import { FormErrorText, TextControl } from "@keycloak/keycloak-ui-shared";
import useFormatDate, { FORMAT_DATE_AND_TIME } from "../../utils/useFormatDate";
import { convertAttributeNameToForm } from "../../util";

type OpenIdFederationSettingsProps = {
  readOnly: boolean;
  create?: boolean;
};

export const OpenIdFederationSettings = ({
  readOnly,
  create,
}: OpenIdFederationSettingsProps) => {
  const { t } = useTranslation();
  const formatDate = useFormatDate();

  const {
    control,
    formState: { errors },
  } = useFormContext<IdentityProviderRepresentation>();

  const config = useWatch({
    control,
    name: convertAttributeNameToForm("config") as any,
  }) as Record<string, any> | undefined;

  const expirationSeconds = Number(config?.["expiration.time"] ?? 0);
  const lastRefreshedSeconds = Number(config?.lastRefreshTime ?? 0);
  return (
    <div className="pf-v5-c-form pf-m-horizontal">
      {!create ? (
        <>
          <TextControl
            name="config.authorityHints"
            label={t("authorityHints")}
            type="url"
            isDisabled={readOnly}
          />

          <TextControl
            name="config.trustAnchorId"
            label={t("trustAnchorId")}
            type="text"
            isDisabled={readOnly}
          />

          <FormGroup label={t("expirationTime")}>
            {expirationSeconds
              ? formatDate(
                  new Date(expirationSeconds * 1000),
                  FORMAT_DATE_AND_TIME,
                )
              : ""}
          </FormGroup>
          {!!lastRefreshedSeconds && (
            <FormGroup label={t("lastRefresh")}>
              {formatDate(new Date(lastRefreshedSeconds), FORMAT_DATE_AND_TIME)}
            </FormGroup>
          )}
        </>
      ) : (
        <>
          <Title headingLevel="h2" size="xl" className="kc-form-panel__title">
            {t("openIdFederationSettings")}
          </Title>

          <TextControl
            name="config.issuer"
            label={t("issuer")}
            type="url"
            // isReadOnly={readOnly}
            rules={{ required: t("required") }}
          />
          {errors.config?.issuer?.message && (
            <FormErrorText message={String(errors.config.issuer.message)} />
          )}
        </>
      )}
    </div>
  );
};
