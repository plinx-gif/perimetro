import { cleanup, fireEvent, render, screen } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";

import type { FindingDetail, Organization, Role } from "../api";
import { Prova } from "./Prova";

const org = (role: Role): Organization => ({ id: "0b9c2f9e-6a4b-4c51-9a8f-1f2e3d4c5b6a", name: "Exemplo", role });
const FINDING: FindingDetail = {
  id: "0b9c2f9e-6a4b-4c51-9a8f-000000000001",
  cve: null,
  rule: "git-config",
  tier: "P1",
  score: 95,
  confidence: "validado",
  status: "aberto",
  hostname: "www.exemplo.pt",
  port: 443,
  aberto_desde: "2026-12-01T10:00:00Z",
  prazo: null,
  prazo_ultrapassado: false,
  first_seen: "2026-12-01T10:00:00Z",
  last_seen: "2026-12-02T10:00:00Z",
  correcao: null,
  tem_prova: true,
};

function answer(status: number, body: unknown) {
  const spy = vi.fn<(url: string, init: RequestInit) => Promise<Response>>(() =>
    Promise.resolve(new Response(JSON.stringify(body), { status })),
  );
  vi.stubGlobal("fetch", spy);
  return spy;
}

afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
});

describe("Prova", () => {
  it("só pede a prova quando o analista a abre, e mostra o conteúdo como texto", async () => {
    const hostile = "<img src=x onerror=alert(1)>";
    const spy = answer(200, { campos: [{ nome: "Endereço testado", valores: [hostile] }] });
    render(<Prova org={org("analyst")} finding={FINDING} onUnauthorized={() => undefined} />);
    expect(spy).not.toHaveBeenCalled();
    fireEvent.click(screen.getByRole("button", { name: "Abrir prova" }));
    expect(await screen.findByText(hostile)).toBeTruthy();
    expect(document.querySelector("img")).toBeNull();
    expect(spy.mock.calls[0]?.[0]).toMatch(/\/findings\/0b9c2f9e-6a4b-4c51-9a8f-000000000001\/evidence$/);
    expect(spy.mock.calls[0]?.[1].method).toBe("POST");
    fireEvent.click(screen.getByRole("button", { name: "Esconder prova" }));
    expect(screen.queryByText(hostile)).toBeNull();
  });

  it("quem só vê sabe que há prova mas não tem o botão", () => {
    render(<Prova org={org("viewer")} finding={FINDING} onUnauthorized={() => undefined} />);
    expect(screen.getByText(/Só analistas e administradores/)).toBeTruthy();
    expect(screen.queryByRole("button")).toBeNull();
  });

  it("sem prova guardada diz porquê", () => {
    render(<Prova org={org("admin")} finding={{ ...FINDING, tem_prova: false }} onUnauthorized={() => undefined} />);
    expect(screen.getByText(/Sem prova guardada/)).toBeTruthy();
    expect(screen.queryByRole("button")).toBeNull();
  });

  it("um erro fica à vista e deixa tentar outra vez; sessão expirada volta ao início", async () => {
    answer(503, { detail: "a prova não pôde ser aberta agora; tente outra vez" });
    const onUnauthorized = vi.fn();
    render(<Prova org={org("admin")} finding={FINDING} onUnauthorized={onUnauthorized} />);
    fireEvent.click(screen.getByRole("button", { name: "Abrir prova" }));
    expect((await screen.findByRole("alert")).textContent).toContain("tente outra vez");
    answer(401, { detail: "não autenticado" });
    fireEvent.click(await screen.findByRole("button", { name: "Abrir prova" }));
    await vi.waitFor(() => { expect(onUnauthorized).toHaveBeenCalled(); });
  });
});
