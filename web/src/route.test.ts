import { describe, expect, it } from "vitest";

import { formatRoute, parseRoute } from "./route";

const ID = "0b9c2f9e-6a4b-4c51-9a8f-000000000001";

describe("endereços do painel", () => {
  it("lê o que escreve", () => {
    expect(parseRoute(formatRoute("achados", ID))).toEqual({ tab: "achados", item: ID, query: "" });
    expect(parseRoute(formatRoute("achados", null, "loja & cia"))).toEqual({
      tab: "achados",
      item: null,
      query: "loja & cia",
    });
  });

  it("ignora endereços desconhecidos e ids que não são UUID", () => {
    expect(parseRoute("").tab).toBe("visao");
    expect(parseRoute("#conteudo").tab).toBe("visao");
    expect(parseRoute("#/nada/x").tab).toBe("visao");
    expect(parseRoute("#/achados/..%2Fme").item).toBeNull();
    expect(parseRoute(`#/ativos/${ID}`).item).toBeNull();
  });
});
