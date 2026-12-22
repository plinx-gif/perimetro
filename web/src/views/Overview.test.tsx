import { cleanup, fireEvent, render, screen } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";

import type { Organization } from "../api";
import { Overview, verdict } from "./Overview";

const ORG: Organization = { id: "0b9c2f9e-6a4b-4c51-9a8f-1f2e3d4c5b6a", name: "Exemplo", role: "viewer" };
const BASE = `/api/v1/orgs/${ORG.id}`;

function finding(id: string, tier: string, extra: object = {}) {
  return {
    id, cve: `CVE-2026-${id}`, rule: null, tier, score: 50, confidence: "validado", status: "aberto",
    hostname: `${id}.exemplo.pt`, port: 443, aberto_desde: "2026-12-01T10:00:00Z",
    prazo: "2099-01-01T00:00:00Z", prazo_ultrapassado: false, kev: false, epss: null, cvss: null, ...extra,
  };
}

function serve(findings: object[], scans: object[] | null = [{ id: "s", domain_id: "d", status: "done", reason: "", hostnames: ["a"], steps: [] }]) {
  const routes: Record<string, unknown> = {
    [`${BASE}/findings?limit=500`]: findings,
    [`${BASE}/scans`]: scans,
    [`${BASE}/assets`]: [],
    [`${BASE}/domains`]: [],
    [`${BASE}/schedules`]: [],
  };
  vi.stubGlobal("fetch", vi.fn((url: string) => {
    const body = routes[url];
    return Promise.resolve(new Response(JSON.stringify(body ?? { detail: "indisponível" }), { status: body ? 200 : 503 }));
  }));
}

function figure(label: string): string | null | undefined {
  return screen.getByText(label, { selector: ".livro dt" }).nextElementSibling?.textContent;
}

afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
});

describe("Visão geral", () => {
  it("conta só o que está em aberto e corta a fila nos oito primeiros", async () => {
    serve([
      ...Array.from({ length: 9 }, (_, i) => finding(`100${String(i)}`, "P2")),
      finding("2000", "P1", { kev: true, prazo: "2020-01-01T00:00:00Z", prazo_ultrapassado: true }),
      finding("3000", "P1", { status: "corrigido", kev: true, prazo: null }),
    ]);
    const go = vi.fn();
    render(<Overview org={ORG} onUnauthorized={() => undefined} onNavigate={go} />);
    await screen.findByText("Fila de correção");
    expect(figure("Em aberto")).toBe("10");
    expect(figure("Fora do prazo")).toBe("1");
    expect(figure("Exploração confirmada (KEV)")).toBe("1");
    expect(figure("Corrigidos")).toBe("1");
    expect(document.querySelectorAll(".fila li")).toHaveLength(8);
    fireEvent.click(screen.getByRole("button", { name: "Ver todos os achados" }));
    expect(go).toHaveBeenCalledWith("achados");
  });

  it("não volta ao assistente quando os 100 scans mais recentes falharam", async () => {
    serve(
      [finding("1000", "P2")],
      Array.from({ length: 100 }, (_, i) => ({ id: `s${String(i)}`, domain_id: "d", status: "failed", reason: "", hostnames: ["a"], steps: [] })),
    );
    render(<Overview org={ORG} onUnauthorized={() => undefined} onNavigate={() => undefined} />);
    await screen.findByText("Fila de correção");
    expect(figure("Em aberto")).toBe("1");
  });

  it("não chama 'sem problemas' ao que não conseguiu carregar", async () => {
    vi.stubGlobal("fetch", vi.fn(() => Promise.resolve(new Response("{}", { status: 503 }))));
    render(<Overview org={ORG} onUnauthorized={() => undefined} onNavigate={() => undefined} />);
    expect(await screen.findByRole("alert")).toBeTruthy();
    expect(screen.queryByText(/Sem problemas em aberto/)).toBeNull();
    expect(screen.queryByText("Fila de correção")).toBeNull();
  });

  it("o veredicto segue a prioridade mais alta", () => {
    expect(verdict({ P1: 1, P2: 3 }).level).toBe("p1");
    expect(verdict({ P2: 1 }).level).toBe("p2");
    expect(verdict({ P4: 1 }).level).toBe("ok");
    expect(verdict({}).text).toContain("Sem problemas em aberto");
  });
});
