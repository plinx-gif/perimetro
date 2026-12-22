import { cleanup, render, screen } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";

import type { Organization } from "../api";
import { Conformidade } from "./Conformidade";

const ORG: Organization = { id: "0b9c2f9e-6a4b-4c51-9a8f-1f2e3d4c5b6a", name: "Exemplo", role: "viewer" };

function serve(body: unknown, status = 200) {
  const fetch = vi.fn(() => Promise.resolve(new Response(JSON.stringify(body), { status })));
  vi.stubGlobal("fetch", fetch);
  return fetch;
}

afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
});

describe("Conformidade", () => {
  it("agrupa a ISO 27001 por tema e mostra as dez medidas do NIS2", async () => {
    const fetch = serve([
      { referencial: "ISO 27001", controlo: "A.8.24", titulo: "Utilização de criptografia", achados_abertos: 2, pior_prioridade: "P3" },
      { referencial: "ISO 27001", controlo: "A.8.8", titulo: "Gestão de vulnerabilidades técnicas", achados_abertos: 5, pior_prioridade: "P1" },
      { referencial: "NIS2", controlo: "21.º(2)(e)", titulo: "x", achados_abertos: 5, pior_prioridade: "P1" },
    ]);
    render(<Conformidade org={ORG} onUnauthorized={() => undefined} />);
    expect(await screen.findByText("Controlos tecnológicos")).toBeTruthy();
    expect(fetch).toHaveBeenCalledWith(`/api/v1/orgs/${ORG.id}/compliance`, expect.anything());
    // Pela numeração do Anexo A: 8.8 antes de 8.24.
    expect([...document.querySelectorAll(".codigo")].map((e) => e.textContent)).toEqual(["A.8.8", "A.8.24"]);
    expect(document.querySelectorAll(".medidas li")).toHaveLength(10);
    expect(screen.getByText("5 achados")).toBeTruthy();
    expect(screen.getAllByText("não observável de fora")).toHaveLength(3);
  });

  it("sem achados não afirma conformidade", async () => {
    serve([]);
    render(<Conformidade org={ORG} onUnauthorized={() => undefined} />);
    expect(await screen.findByText(/Nenhum controlo do Anexo A/)).toBeTruthy();
    expect(screen.getByText(/não prova que o controlo funciona/)).toBeTruthy();
  });

  it("mostra o erro da API em vez de uma lista vazia", async () => {
    serve({ detail: "indisponível" }, 503);
    render(<Conformidade org={ORG} onUnauthorized={() => undefined} />);
    expect((await screen.findByRole("alert")).textContent).toContain("indisponível");
    expect(screen.queryByText(/Nenhum controlo/)).toBeNull();
  });
});
