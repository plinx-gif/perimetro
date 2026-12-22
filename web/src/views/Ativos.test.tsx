import { cleanup, fireEvent, render, screen } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";

import type { Organization } from "../api";
import { Ativos } from "./Ativos";

const ORG: Organization = { id: "0b9c2f9e-6a4b-4c51-9a8f-1f2e3d4c5b6a", name: "Exemplo", role: "viewer" };

const ASSETS = [
  { hostname: "loja.exemplo.pt", criticidade: "alta", dono: "Ana", achados_abertos: 3, pior_prioridade: "P1" },
  { hostname: "teste.exemplo.pt", criticidade: "normal", dono: "", achados_abertos: 0, pior_prioridade: null },
];

afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
});

describe("Ativos", () => {
  it("quem só vê lê a criticidade e o dono, sem campos para mudar", async () => {
    vi.stubGlobal("fetch", vi.fn(() => Promise.resolve(new Response(JSON.stringify(ASSETS), { status: 200 }))));
    render(<Ativos org={ORG} onUnauthorized={() => undefined} onNavigate={() => undefined} />);
    expect(await screen.findByText("loja.exemplo.pt")).toBeTruthy();
    expect(screen.getByText("alta")).toBeTruthy();
    expect(screen.queryByRole("combobox")).toBeNull();
    expect(screen.queryByRole("button", { name: "Guardar" })).toBeNull();
  });

  it("o administrador muda a criticidade e o dono de um nome", async () => {
    const calls: { url: string; method: string; body: unknown }[] = [];
    vi.stubGlobal(
      "fetch",
      vi.fn((url: string, init: RequestInit) => {
        const body: unknown = typeof init.body === "string" ? JSON.parse(init.body) : null;
        calls.push({ url, method: init.method ?? "GET", body });
        const reply = init.method === "PUT" ? ASSETS[1] : ASSETS;
        return Promise.resolve(new Response(JSON.stringify(reply), { status: 200 }));
      }),
    );
    render(<Ativos org={{ ...ORG, role: "admin" }} onUnauthorized={() => undefined} onNavigate={() => undefined} />);
    fireEvent.click(await screen.findByRole("button", { name: "Editar teste.exemplo.pt" }));
    const select = await screen.findByLabelText("Criticidade de teste.exemplo.pt");
    fireEvent.change(select, { target: { value: "baixa" } });
    fireEvent.change(screen.getByLabelText("Dono de teste.exemplo.pt"), { target: { value: "Rui" } });
    fireEvent.click(screen.getByRole("button", { name: "Guardar" }));
    expect(await screen.findByText(/teste.exemplo.pt: guardado/)).toBeTruthy();
    expect(calls).toContainEqual({
      url: `/api/v1/orgs/${ORG.id}/assets/context`,
      method: "PUT",
      body: { hostname: "teste.exemplo.pt", criticidade: "baixa", dono: "Rui" },
    });
  });

  it("leva aos achados do nome e filtra os que não têm dono", async () => {
    vi.stubGlobal("fetch", vi.fn(() => Promise.resolve(new Response(JSON.stringify(ASSETS), { status: 200 }))));
    const go = vi.fn();
    render(<Ativos org={ORG} onUnauthorized={() => undefined} onNavigate={go} />);
    fireEvent.click(await screen.findByRole("button", { name: "Ver 3 achados de loja.exemplo.pt" }));
    expect(go).toHaveBeenCalledWith("achados", { query: "loja.exemplo.pt" });
    fireEvent.click(screen.getByRole("button", { name: /^Sem dono/ }));
    expect(screen.queryByText("loja.exemplo.pt")).toBeNull();
    expect(screen.getByText("teste.exemplo.pt")).toBeTruthy();
  });
});
