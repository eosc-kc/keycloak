import "@testing-library/jest-dom/vitest";

import { cleanup, render, screen } from "@testing-library/react";
import { MemoryRouter } from "react-router-dom";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

import { UserIdentityProviderLinks } from "./UserIdentityProviderLinks";

const mocks = vi.hoisted(() => ({
  find: vi.fn(),
  findOne: vi.fn(),
  listFederatedIdentities: vi.fn(),
}));

vi.mock("../admin-client", () => ({
  useAdminClient: () => ({
    adminClient: {
      identityProviders: {
        find: mocks.find,
        findOne: mocks.findOne,
      },
      users: {
        delFromFederatedIdentity: vi.fn(),
        listFederatedIdentities: mocks.listFederatedIdentities,
      },
    },
  }),
}));

vi.mock("@keycloak/keycloak-ui-shared", async () => {
  const React = await import("react");

  type Row = Record<string, unknown>;
  type Column = {
    name: string;
    cellRenderer?: (row: Row) => React.ReactNode;
  };

  return {
    FormPanel: ({ children }: { children: React.ReactNode }) => (
      <section>{children}</section>
    ),
    KeycloakDataTable: ({
      columns,
      loader,
    }: {
      columns: Column[];
      loader: () => Promise<Row[]>;
    }) => {
      const [rows, setRows] = React.useState<Row[]>([]);

      React.useEffect(() => {
        void loader().then(setRows);
      }, [loader]);

      return (
        <div>
          {rows.map((row, rowIndex) =>
            columns.map((column, columnIndex) => (
              <div key={`${rowIndex}-${columnIndex}`}>
                {column.cellRenderer?.(row) ?? String(row[column.name] ?? "")}
              </div>
            )),
          )}
        </div>
      );
    },
    useAlerts: () => ({ addAlert: vi.fn(), addError: vi.fn() }),
    useFetch: vi.fn(),
  };
});

vi.mock("react-i18next", () => ({
  useTranslation: () => ({ t: (key: string) => key }),
}));

vi.mock("../components/confirm-dialog/ConfirmDialog", () => ({
  useConfirmDialog: () => [vi.fn(), () => null],
}));

vi.mock("../context/access/Access", () => ({
  useAccess: () => ({
    hasAccess: () => true,
    hasSomeAccess: () => true,
  }),
}));

vi.mock("../context/realm-context/RealmContext", () => ({
  useRealm: () => ({ realm: "master" }),
}));

vi.mock("../context/server-info/ServerInfoProvider", () => ({
  useServerInfo: () => ({
    identityProviders: [{ id: "oidc", groupName: "Social" }],
  }),
}));

describe("UserIdentityProviderLinks", () => {
  beforeEach(() => {
    mocks.listFederatedIdentities.mockResolvedValue([
      {
        identityProvider: "repro-idp-100",
        userId: "external-user-100",
        userName: "external-user-100",
      },
    ]);
  });

  afterEach(() => {
    cleanup();
    vi.clearAllMocks();
  });

  it("resolves each linked provider directly instead of using the paginated list", async () => {
    mocks.findOne.mockResolvedValue({
      alias: "repro-idp-100",
      enabled: false,
      providerId: "oidc",
    });

    render(
      <MemoryRouter>
        <UserIdentityProviderLinks userId="user-id" />
      </MemoryRouter>,
    );

    const link = await screen.findByRole("link", { name: "Repro-idp-100" });
    expect(link).toHaveAttribute(
      "href",
      "/master/identity-providers/oidc/repro-idp-100/settings",
    );
    expect(screen.getByText("idpType.social")).toBeVisible();
    expect(mocks.findOne).toHaveBeenCalledWith({ alias: "repro-idp-100" });
    expect(mocks.find).not.toHaveBeenCalled();
  });

  it("marks a linked identity whose provider is unavailable", async () => {
    mocks.findOne.mockResolvedValue(undefined);

    render(
      <MemoryRouter>
        <UserIdentityProviderLinks userId="user-id" />
      </MemoryRouter>,
    );

    const providerName = await screen.findByText("Repro-idp-100");
    expect(providerName.closest("a")).toBeNull();
    expect(screen.getByText("linkedIdentityProviderNotFound")).toBeVisible();
  });
});
