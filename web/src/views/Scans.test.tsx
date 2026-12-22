import { cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";

import type { Organization } from "../api";
import { Scans } from "./Scans";

const ORG = "0b9c2f9e-6a4b-4c51-9a8f-1f2e3d4c5b6a";
const DOM = "2c9c2f9e-6a4b-4c51-9a8f-1f2e3d4c5b6c";
const BASE = `/api/v1/orgs/${ORG}`;

afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
});

function serve() {
  const calls: { path: string; init: RequestInit }[] = [];
  vi.stubGlobal(
    "fetch",
    vi.fn((path: string, init: RequestInit) => {
      calls.push({ path, init });
      const routes: Record<string, unknown> = {
        [`GET ${BASE}/scans`]: [],
        [`GET ${BASE}/schedules`]: [],
        [`GET ${BASE}/domains`]: [
          { id: DOM, name: "exemplo.pt", status: "verified", txt_record_name: "", txt_record_value: "" },
        ],
        [`POST ${BASE}/scans`]: { id: DOM, domain_id: DOM, status: "queued", reason: "", hostnames: [], steps: [] },
        [`PUT ${BASE}/domains/${DOM}/schedule`]: {},
      };
      const body = routes[`${init.method ?? "GET"} ${path}`];
      return Promise.resolve(
        new Response(JSON.stringify(body ?? { detail: "?" }), { status: body ? 200 : 404 }),
      );
    }),
  );
  return calls;
}

const org = (role: Organization["role"]): Organization => ({ id: ORG, name: "Org", role });

describe("Scans", () => {
  it("pede o scan e grava a repetição com a mesma lista de nomes", async () => {
    const calls = serve();
    render(<Scans org={org("analyst")} onUnauthorized={() => undefined} onNavigate={() => undefined} />);
    await screen.findByRole("option", { name: "exemplo.pt" });
    fireEvent.change(screen.getByLabelText("Domínio verificado"), { target: { value: DOM } });
    fireEvent.change(screen.getByLabelText(/Nomes a analisar/), {
      target: { value: "www.exemplo.pt\nloja.exemplo.pt" },
    });
    fireEvent.change(screen.getByLabelText("Repetir"), { target: { value: "semanal" } });
    fireEvent.click(screen.getByRole("button", { name: "Pedir scan" }));
    await screen.findByText("Scan pedido e repetido (semanal).");
    const put = calls.find((c) => c.init.method === "PUT");
    expect(put?.path).toBe(`${BASE}/domains/${DOM}/schedule`);
    expect(JSON.parse(put?.init.body as string)).toEqual({
      frequency: "semanal",
      hostnames: ["www.exemplo.pt", "loja.exemplo.pt"],
    });
    expect((put?.init.headers as Record<string, string>)["X-Perimetro-Csrf"]).toBe("1");
  });

  it("um viewer não vê o formulário nem as ações", async () => {
    serve();
    render(<Scans org={org("viewer")} onUnauthorized={() => undefined} onNavigate={() => undefined} />);
    await waitFor(() => {
      expect(screen.getByText("Sem agendamentos.")).toBeTruthy();
    });
    expect(screen.queryByRole("button", { name: "Pedir scan" })).toBeNull();
    expect(screen.queryByRole("columnheader", { name: "Ação" })).toBeNull();
  });
});
