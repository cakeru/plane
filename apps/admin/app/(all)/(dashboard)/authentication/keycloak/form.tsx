/**
 * Copyright (c) 2023-present Plane Software, Inc. and contributors
 * SPDX-License-Identifier: AGPL-3.0-only
 * See the LICENSE file for details.
 */

import { isEmpty } from "lodash-es";
import { useWatch } from "react-hook-form";
// plane internal packages
import { API_BASE_URL } from "@plane/constants";
import type { IFormattedInstanceConfiguration, TInstanceKeycloakAuthenticationConfigurationKeys } from "@plane/types";
// components
import { CodeBlock } from "@/components/common/code-block";
import type { TControllerInputFormField } from "@/components/common/controller-input";
import type { TControllerSwitchFormField } from "@/components/common/controller-switch";
import type { TCopyField } from "@/components/common/copy-field";
import { OAuthProviderForm } from "@/components/authentication/oauth-provider-form";
// hooks
import { useOAuthProviderConfigForm } from "@/hooks/use-oauth-provider-config-form";

type Props = {
  config: IFormattedInstanceConfiguration;
};

type KeycloakConfigFormValues = Record<TInstanceKeycloakAuthenticationConfigurationKeys, string>;

const KEYCLOAK_FORM_SWITCH_FIELD: TControllerSwitchFormField<KeycloakConfigFormValues> = {
  name: "ENABLE_KEYCLOAK_SYNC",
  label: "Keycloak",
};

export function InstanceKeycloakConfigForm(props: Props) {
  const { config } = props;
  // form data
  const {
    control,
    formState: { errors },
    onSave,
  } = useOAuthProviderConfigForm<KeycloakConfigFormValues>("Keycloak", {
    KEYCLOAK_SERVER_URL: config["KEYCLOAK_SERVER_URL"] || "",
    KEYCLOAK_REALM: config["KEYCLOAK_REALM"] || "",
    KEYCLOAK_CLIENT_ID: config["KEYCLOAK_CLIENT_ID"] || "",
    KEYCLOAK_CLIENT_SECRET: config["KEYCLOAK_CLIENT_SECRET"] || "",
    KEYCLOAK_REQUIRE_VERIFIED_EMAIL: config["KEYCLOAK_REQUIRE_VERIFIED_EMAIL"] || "1",
    ENABLE_KEYCLOAK_SYNC: config["ENABLE_KEYCLOAK_SYNC"] || "0",
  });
  // subscribed so the setup hints follow server edits
  const keycloakServerURL = useWatch({ control, name: "KEYCLOAK_SERVER_URL" });
  const keycloakRealm = useWatch({ control, name: "KEYCLOAK_REALM" });

  const originURL = !isEmpty(API_BASE_URL) ? API_BASE_URL : typeof window !== "undefined" ? window.location.origin : "";
  const keycloakAdminURL = keycloakServerURL
    ? `${keycloakServerURL.replace(/\/$/, "")}/admin/${keycloakRealm ? encodeURIComponent(keycloakRealm) : ""}/console`
    : "";

  const KEYCLOAK_FORM_FIELDS: TControllerInputFormField<KeycloakConfigFormValues>[] = [
    {
      key: "KEYCLOAK_SERVER_URL",
      type: "text",
      label: "Keycloak server URL",
      description: (
        <>
          Base URL of your Keycloak instance, without <CodeBlock darkerShade>/realms/&lt;realm&gt;</CodeBlock>. For
          example, <CodeBlock darkerShade>https://sso.example.com</CodeBlock>. The API container must be able to reach
          this URL.
        </>
      ),
      placeholder: "https://sso.example.com",
      error: Boolean(errors.KEYCLOAK_SERVER_URL),
      required: true,
    },
    {
      key: "KEYCLOAK_REALM",
      type: "text",
      label: "Realm",
      description: <>The Keycloak realm that contains your Plane client and users.</>,
      placeholder: "plane",
      error: Boolean(errors.KEYCLOAK_REALM),
      required: true,
    },
    {
      key: "KEYCLOAK_CLIENT_ID",
      type: "text",
      label: "Client ID",
      description: (
        <>
          Find this in your Keycloak client settings
          {keycloakAdminURL && (
            <>
              {" "}
              at{" "}
              <a
                href={keycloakAdminURL}
                target="_blank"
                className="text-accent-primary hover:underline"
                rel="noreferrer"
              >
                the Keycloak admin console
              </a>
            </>
          )}
          .
        </>
      ),
      placeholder: "plane",
      error: Boolean(errors.KEYCLOAK_CLIENT_ID),
      required: true,
    },
    {
      key: "KEYCLOAK_CLIENT_SECRET",
      type: "password",
      label: "Client secret",
      description: (
        <>
          Copy the client secret from the <CodeBlock darkerShade>Credentials</CodeBlock> tab of your Keycloak client.
        </>
      ),
      placeholder: "client-secret",
      error: Boolean(errors.KEYCLOAK_CLIENT_SECRET),
      required: true,
    },
    {
      key: "KEYCLOAK_REQUIRE_VERIFIED_EMAIL",
      type: "text",
      label: "Require verified email",
      description: (
        <>
          Set to <CodeBlock darkerShade>1</CodeBlock> to reject users whose Keycloak email is not verified, or{" "}
          <CodeBlock darkerShade>0</CodeBlock> to allow them. Keeping this enabled prevents an account-takeover risk
          when a Keycloak user can set an arbitrary email address.
        </>
      ),
      placeholder: "1",
      error: Boolean(errors.KEYCLOAK_REQUIRE_VERIFIED_EMAIL),
      required: false,
    },
  ];

  const KEYCLOAK_SERVICE_FIELD: TCopyField[] = [
    {
      key: "Callback_URI",
      label: "Web callback URI",
      url: `${originURL}/auth/keycloak/callback/`,
      description: (
        <>
          Add this to <CodeBlock darkerShade>Valid redirect URIs</CodeBlock> in your Keycloak client.
        </>
      ),
    },
    {
      key: "Space_Callback_URI",
      label: "Space callback URI",
      url: `${originURL}/auth/spaces/keycloak/callback/`,
      description: (
        <>
          Add this to <CodeBlock darkerShade>Valid redirect URIs</CodeBlock> as well if you use Plane Spaces.
        </>
      ),
    },
    {
      key: "Web_Origin",
      label: "Web origin",
      url: originURL,
      description: (
        <>
          Add this to <CodeBlock darkerShade>Web origins</CodeBlock> in your Keycloak client to allow CORS.
        </>
      ),
    },
  ];

  return (
    <OAuthProviderForm
      providerName="Keycloak"
      control={control}
      formFields={KEYCLOAK_FORM_FIELDS}
      switchField={KEYCLOAK_FORM_SWITCH_FIELD}
      onSave={onSave}
      serviceDetails={KEYCLOAK_SERVICE_FIELD}
    />
  );
}
