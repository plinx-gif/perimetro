import { cleanup, render, screen } from "@testing-library/react";
import { afterEach, describe, expect, it } from "vitest";

import type { Finding, Scan } from "../api";
import { Evolucao } from "./Evolucao";
import { evolutionScans } from "./evolucao";
import { MapaDecisao } from "./MapaDecisao";

afterEach(cleanup);

const scan = (id: string, extra: Partial<Scan> = {}): Scan => ({
  id, domain_id: "d", status: "done", reason: "", hostnames: ["a.exemplo.pt"], steps: [], ...extra,
});

describe("Evolução entre scans", () => {
  it("usa os dez concluídos mais recentes, sem re-testes, do mais antigo para o mais recente", () => {
    const list = [
      scan("em-curso", { status: "running" }),
      scan("reteste", { retest_of: "f" }),
      ...Array.from({ length: 12 }, (_, i) => scan(`s${String(i)}`)),
    ];
    const ids = evolutionScans(list).map((s) => s.id);
    expect(ids).toHaveLength(10);
    expect(ids[0]).toBe("s9");
    expect(ids.at(-1)).toBe("s0");
  });

  it("descreve cada scan em texto e soma as entradas e as correções", () => {
    const change = (scan_id: string, novos: number, corrigidos: number, reabertos: number) => ({
      scan_id, novos, corrigidos, reabertos, changes: [],
    });
    render(
      <Evolucao
        scans={[scan("b"), scan("a")]}
        names={new Map([["d", "exemplo.pt"]])}
        changes={[change("a", 4, 0, 0), change("b", 1, 3, 1)]}
      />,
    );
    expect(screen.getByText("exemplo.pt: 1 novo, 1 reaberto, 3 corrigidos")).toBeTruthy();
    expect(screen.getByText("6")).toBeTruthy();
    expect(screen.getByText("+4")).toBeTruthy();
  });

  it("com um só scan não desenha um gráfico sem comparação", () => {
    render(<Evolucao scans={[]} names={new Map()} changes={[]} />);
    expect(screen.getByText(/a partir do segundo scan/)).toBeTruthy();
  });
});

describe("Mapa de exploração", () => {
  it("desenha só CVE com os dois sinais e diz quantas ficam de fora", () => {
    const f = (id: string, extra: Partial<Finding>): Finding => ({
      id, cve: `CVE-2026-${id}`, rule: null, tier: "P2", score: 50, confidence: "validado", status: "aberto",
      hostname: "a.exemplo.pt", port: 443, aberto_desde: "2026-12-01T00:00:00Z", prazo: null,
      prazo_ultrapassado: false, kev: false, epss: 0.2, cvss: 8, ...extra,
    });
    render(
      <MapaDecisao
        onOpen={() => undefined}
        open={[f("1001", { kev: true }), f("1002", {}), f("1003", { epss: null }), f("x", { cve: null, rule: "git-config" })]}
      />,
    );
    expect(document.querySelectorAll(".ponto")).toHaveLength(2);
    expect(screen.getByRole("img").getAttribute("aria-label")).toContain("1 no KEV");
    expect(screen.getByText("1 CVE sem estes sinais")).toBeTruthy();
  });
});
