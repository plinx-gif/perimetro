import { cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";

import type { Organization } from "../api";
import { ladder } from "./FindingPanel";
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

/** Abre a análise do primeiro achado da lista. */
function openFirst() {
  const [first] = document.querySelectorAll<HTMLButtonElement>("tbody button.abrir");
  if (first === undefined) throw new Error("lista vazia");
  fireEvent.click(first);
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
    openFirst();
    fireEvent.click(await screen.findByRole("button", { name: "Re-testar" }));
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
    openFirst();
    expect(await screen.findByRole("heading", { name: "Porquê esta prioridade" })).toBeTruthy();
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

  it("mostra a subida pela criticidade, o dono e a decisão em vigor", async () => {
    serve([
      { ...finding("a", "P1", "aberto"), tier_base: "P2", criticidade: "alta", dono: "Loja online" },
      {
        ...finding("b", "P3", "risco_aceite"),
        decisao: {
          tipo: "risco_aceite",
          justificacao: "Servidor sai de produção em janeiro.",
          decidido_por: "ana@exemplo.pt",
          decidido_em: "2026-12-01T10:00:00Z",
          expira_em: "2027-01-31T00:00:00Z",
        },
      },
    ]);
    render(<Findings org={ORG} onUnauthorized={() => undefined} />);
    expect(await screen.findByText("Subiu de P2: ativo de criticidade alta")).toBeTruthy();
    expect(screen.getByText(/Loja online/)).toBeTruthy();
    const decisao = screen.getByText(/aceite até 31\/01\/2027 · ana@exemplo.pt/);
    expect(decisao.getAttribute("title")).toBe("Servidor sai de produção em janeiro.");
    // Quem só vê não decide nem revoga.
    expect(screen.queryByRole("button", { name: "Decidir" })).toBeNull();
    expect(screen.queryByRole("button", { name: "Revogar decisão" })).toBeNull();
  });

  it("o administrador aceita o risco com justificação e prazo", async () => {
    const calls: { url: string; method: string; body: unknown }[] = [];
    vi.stubGlobal(
      "fetch",
      vi.fn((url: string, init: RequestInit) => {
        const body: unknown = typeof init.body === "string" ? JSON.parse(init.body) : null;
        calls.push({ url, method: init.method ?? "GET", body });
        const reply = init.method === "POST" ? {} : [finding("0b9c2f9e-6a4b-4c51-9a8f-000000000003", "P2", "aberto")];
        return Promise.resolve(new Response(JSON.stringify(reply), { status: init.method === "POST" ? 201 : 200 }));
      }),
    );
    render(<Findings org={{ ...ORG, role: "admin" }} onUnauthorized={() => undefined} />);
    await screen.findByText("achado em aberto");
    openFirst();
    fireEvent.click(await screen.findByRole("button", { name: "Decidir" }));
    const submit = screen.getByRole("button", { name: "Registar decisão" });
    expect((submit as HTMLButtonElement).disabled).toBe(true);
    fireEvent.change(screen.getByLabelText(/Justificação/), {
      target: { value: "Servidor sai de produção em janeiro." },
    });
    fireEvent.change(screen.getByLabelText(/Volta a abrir em/), { target: { value: "2027-01-31" } });
    fireEvent.click(submit);
    expect(await screen.findByText("Risco aceite e registado.")).toBeTruthy();
    expect(calls).toContainEqual({
      url: `/api/v1/orgs/${ORG.id}/findings/0b9c2f9e-6a4b-4c51-9a8f-000000000003/decision`,
      method: "POST",
      body: {
        tipo: "risco_aceite",
        justificacao: "Servidor sai de produção em janeiro.",
        expira_em: "2027-01-31",
      },
    });
  });

  it("o falso positivo não leva prazo", async () => {
    const bodies: unknown[] = [];
    vi.stubGlobal(
      "fetch",
      vi.fn((_url: string, init: RequestInit) => {
        if (typeof init.body === "string") bodies.push(JSON.parse(init.body));
        const reply = init.method === "POST" ? {} : [finding("0b9c2f9e-6a4b-4c51-9a8f-000000000004", "P2", "aberto")];
        return Promise.resolve(new Response(JSON.stringify(reply), { status: 200 }));
      }),
    );
    render(<Findings org={{ ...ORG, role: "admin" }} onUnauthorized={() => undefined} />);
    await screen.findByText("achado em aberto");
    openFirst();
    fireEvent.click(await screen.findByRole("button", { name: "Decidir" }));
    fireEvent.click(screen.getByLabelText("Falso positivo"));
    expect(screen.queryByLabelText(/Volta a abrir em/)).toBeNull();
    fireEvent.change(screen.getByLabelText(/Justificação/), { target: { value: "Banner falso, versão real é a 2.4.62." } });
    fireEvent.click(screen.getByRole("button", { name: "Registar decisão" }));
    expect(await screen.findByText("Marcado como falso positivo.")).toBeTruthy();
    expect(bodies).toEqual([
      { tipo: "falso_positivo", justificacao: "Banner falso, versão real é a 2.4.62.", expira_em: null },
    ]);
  });

  it("quem só vê abre a correção pronta e copia a configuração", async () => {
    const id = "0b9c2f9e-6a4b-4c51-9a8f-000000000005";
    const writeText = vi.fn(() => Promise.resolve());
    vi.stubGlobal("navigator", { clipboard: { writeText } });
    vi.stubGlobal(
      "fetch",
      vi.fn((url: string) => {
        const body = url.endsWith(id)
          ? {
              ...finding(id, "P3", "aberto"),
              first_seen: "2026-12-01T10:00:00Z",
              last_seen: "2026-12-08T10:00:00Z",
              correcao: {
                titulo: "Ativar HSTS em www.exemplo.pt",
                nota: "Comece com max-age=300.",
                receitas: [
                  { plataforma: "nginx", texto: "add_header Strict-Transport-Security \"max-age=31536000\" always;", comando: false },
                  { plataforma: "geral", texto: "1. Teste.\n2. Aplique.", comando: false },
                ],
              },
            }
          : [finding(id, "P3", "aberto")];
        return Promise.resolve(new Response(JSON.stringify(body), { status: 200 }));
      }),
    );
    render(<Findings org={ORG} onUnauthorized={() => undefined} />);
    await screen.findByText("achado em aberto");
    openFirst();
    expect(await screen.findByRole("heading", { name: "Ativar HSTS em www.exemplo.pt" })).toBeTruthy();
    expect(screen.getByText("Comece com max-age=300.")).toBeTruthy();
    // Os passos gerais não têm botão de copiar; a configuração do nginx tem.
    const copy = screen.getAllByRole("button", { name: "Copiar" });
    expect(copy).toHaveLength(1);
    const [button] = copy;
    if (button === undefined) throw new Error("sem botão");
    fireEvent.click(button);
    expect(await screen.findByRole("button", { name: "Copiado" })).toBeTruthy();
    expect(writeText).toHaveBeenCalledWith('add_header Strict-Transport-Security "max-age=31536000" always;');
    fireEvent.click(screen.getByRole("button", { name: "Fechar" }));
    expect(screen.queryByRole("heading", { name: "Ativar HSTS em www.exemplo.pt" })).toBeNull();
  });

  it("filtra por estado, prioridade, prazo e texto, e mostra os sinais", async () => {
    serve([
      { ...finding("a", "P1", "aberto"), cve: "CVE-2024-3400", kev: true, epss: 0.943, cvss: 10, prazo_ultrapassado: true },
      { ...finding("b", "P2", "aberto"), hostname: "loja.exemplo.pt" },
      finding("c", "P3", "corrigido"),
    ]);
    render(<Findings org={ORG} onUnauthorized={() => undefined} />);
    expect(await screen.findByText("EPSS 94,3 % · CVSS 10,0")).toBeTruthy();
    expect(screen.getByText("KEV")).toBeTruthy();
    const rows = () => document.querySelectorAll("td .prio").length;
    expect(rows()).toBe(3);
    fireEvent.click(screen.getByRole("button", { name: "Em aberto" }));
    expect(rows()).toBe(2);
    fireEvent.click(screen.getByLabelText("Só fora do prazo"));
    expect(rows()).toBe(1);
    fireEvent.click(screen.getByLabelText("Só fora do prazo"));
    fireEvent.change(screen.getByRole("searchbox"), { target: { value: "LOJA 443" } });
    expect(rows()).toBe(1);
    fireEvent.click(screen.getByRole("button", { name: /^P1/ }));
    expect(screen.getByText("Nenhum achado corresponde aos filtros.")).toBeTruthy();
  });

  it("explica o critério que decidiu a prioridade, com os limites do motor", () => {
    const f = { ...finding("a", "P2", "aberto"), cve: "CVE-2024-6387", rule: null, kev: false, epss: 0.1, cvss: 8.1 };
    expect(ladder(f).decisive).toBe(1);
    expect(ladder({ ...f, kev: true }).decisive).toBe(0);
    expect(ladder({ ...f, epss: 0.09 }).decisive).toBe(2);
    expect(ladder({ ...f, epss: null, cvss: 6.9 }).decisive).toBe(-1);
  });

  it("abre pelo endereço, passa ao seguinte e devolve o foco à lista ao fechar", async () => {
    const [a, b] = ["0b9c2f9e-6a4b-4c51-9a8f-000000000006", "0b9c2f9e-6a4b-4c51-9a8f-000000000007"];
    serve([finding(a, "P1", "aberto"), { ...finding(b, "P2", "aberto"), rule: "dns-dmarc-em-falta" }]);
    const onSelect = vi.fn();
    render(<Findings org={ORG} onUnauthorized={() => undefined} initialSelected={a} onSelect={onSelect} />);
    expect(await screen.findByRole("heading", { name: "Repositório .git acessível no site" })).toBe(document.activeElement);
    fireEvent.click(screen.getByRole("button", { name: "Seguinte" }));
    expect(screen.getByRole("heading", { name: "DMARC em falta" })).toBeTruthy();
    expect(onSelect).toHaveBeenLastCalledWith(b);
    expect(screen.getByRole<HTMLButtonElement>("button", { name: "Seguinte" }).disabled).toBe(true);
    fireEvent.click(screen.getByRole("button", { name: "Fechar" }));
    await waitFor(() => {
      expect(document.activeElement?.id).toBe(`achado-${b}`);
    });
    expect(onSelect).toHaveBeenLastCalledWith(null);
  });

  it("diz quando o achado do endereço não está na lista", async () => {
    serve([finding("0b9c2f9e-6a4b-4c51-9a8f-000000000008", "P1", "aberto")]);
    render(<Findings org={ORG} onUnauthorized={() => undefined} initialSelected="0b9c2f9e-6a4b-4c51-9a8f-000000000999" />);
    expect(await screen.findByText(/não está na lista/)).toBeTruthy();
  });
});
