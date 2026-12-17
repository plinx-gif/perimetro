import { cleanup, fireEvent, render, screen } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";

import type { Organization } from "../api";
import { Findings } from "./Findings";

const ORG: Organization = { id: "0b9c2f9e-6a4b-4c51-9a8f-1f2e3d4c5b6a", name: "Exemplo", role: "viewer" };

afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
});

function finding(id: string, tier: string, status: string, score = 50) {
  return {
    id,
    cve: null,
    rule: "git-config",
    tier,
    score,
    confidence: "validado",
    status,
    hostname: "www.exemplo.pt",
    port: 443,
    aberto_desde: "2026-12-01T10:00:00Z",
    prazo: status === "aberto" || status === "reaberto" ? "2026-12-04T10:00:00Z" : null,
    prazo_ultrapassado: false,
  };
}

function serve(body: unknown) {
  vi.stubGlobal(
    "fetch",
    vi.fn(() => Promise.resolve(new Response(JSON.stringify(body), { status: 200 }))),
  );
}

describe("Findings", () => {
  it("resume os achados em aberto por prioridade, sem contar os corrigidos", async () => {
    serve([
      finding("a", "P1", "aberto", 97.5),
      finding("b", "P1", "reaberto"),
      finding("c", "P3", "aberto"),
      finding("d", "P2", "corrigido"),
    ]);
    render(<Findings org={ORG} onUnauthorized={() => undefined} />);
    const bar = await screen.findByRole("img");
    expect(bar.getAttribute("aria-label")).toBe(
      "Por prioridade: P1 Urgente: 2, P2 Alta: 0, P3 Média: 1, P4 Baixa: 0",
    );
    expect(screen.getByText("achados em aberto")).toBeTruthy();
    // Só as prioridades com achados desenham uma parte; a soma das larguras é 100.
    const rects = [...bar.querySelectorAll("rect")];
    expect(rects.map((r) => r.getAttribute("class"))).toEqual(["fundo-p1", "fundo-p3"]);
    const total = rects.reduce((sum, r) => sum + Number(r.getAttribute("width")), 0);
    expect(total + 0.4).toBeCloseTo(100);
    // Pontuação no formato português e prioridade sempre com texto ao lado da cor.
    expect(screen.getByText("97,5")).toBeTruthy();
    expect(document.querySelectorAll("td .prio")).toHaveLength(4);
  });

  it("sem achados não mostra o resumo", async () => {
    serve([]);
    render(<Findings org={ORG} onUnauthorized={() => undefined} />);
    expect(await screen.findByText("Sem achados.")).toBeTruthy();
    expect(screen.queryByRole("img")).toBeNull();
  });

  it("o analista re-testa um achado e vê o resultado do último re-teste", async () => {
    const calls: { url: string; method: string }[] = [];
    const listed = [
      { ...finding("0b9c2f9e-6a4b-4c51-9a8f-000000000001", "P1", "aberto"), reteste: null },
      {
        ...finding("0b9c2f9e-6a4b-4c51-9a8f-000000000002", "P2", "aberto"),
        reteste: { scan_id: "s", estado: "done", resultado: "continua" },
      },
    ];
    vi.stubGlobal(
      "fetch",
      vi.fn((url: string, init: RequestInit) => {
        calls.push({ url, method: init.method ?? "GET" });
        const body =
          init.method === "POST"
            ? { id: "s2", domain_id: "d", status: "queued", reason: "", hostnames: ["www.exemplo.pt"], steps: [] }
            : listed;
        return Promise.resolve(new Response(JSON.stringify(body), { status: 200 }));
      }),
    );
    render(<Findings org={{ ...ORG, role: "analyst" }} onUnauthorized={() => undefined} />);
    expect(await screen.findByText(/re-teste: continua/)).toBeTruthy();
    const buttons = screen.getAllByRole("button", { name: "Re-testar" });
    expect(buttons).toHaveLength(2);
    const [first] = buttons;
    if (first === undefined) throw new Error("sem botão");
    fireEvent.click(first);
    expect(await screen.findByText(/Re-teste pedido para www.exemplo.pt/)).toBeTruthy();
    expect(calls).toContainEqual({
      url: `/api/v1/orgs/${ORG.id}/findings/0b9c2f9e-6a4b-4c51-9a8f-000000000001/retest`,
      method: "POST",
    });
  });

  it("quem só vê não tem o botão de re-teste", async () => {
    serve([finding("a", "P1", "aberto")]);
    render(<Findings org={ORG} onUnauthorized={() => undefined} />);
    await screen.findByText("achado em aberto");
    expect(screen.queryByRole("button", { name: "Re-testar" })).toBeNull();
  });

  it("mostra o prazo e conta os que estão fora do prazo", async () => {
    vi.useFakeTimers({ toFake: ["Date"] });
    vi.setSystemTime(new Date("2026-12-09T12:00:00Z"));
    serve([
      { ...finding("a", "P1", "aberto"), prazo_ultrapassado: true },
      { ...finding("b", "P3", "aberto"), prazo: "2026-12-31T10:00:00Z", port: null },
      finding("c", "P2", "corrigido"),
    ]);
    render(<Findings org={ORG} onUnauthorized={() => undefined} />);
    expect(await screen.findByText("1 fora do prazo")).toBeTruthy();
    expect(screen.getByText("5 dias de atraso")).toBeTruthy();
    expect(screen.getByText("até 31/12")).toBeTruthy();
    expect(screen.getAllByText("www.exemplo.pt:443")).toHaveLength(2);
    expect(screen.getByText("www.exemplo.pt")).toBeTruthy();
    vi.useRealTimers();
  });
});
