// Endereço de cada ecrã, no fragmento do URL: dá para guardar, partilhar e voltar atrás.
// O fragmento nunca chega ao servidor e só escolhe o que se mostra; as permissões são da API.

export type Tab = "visao" | "achados" | "conformidade" | "ativos" | "scans" | "dominios" | "alertas";

const PATHS: Record<Tab, string> = {
  visao: "visao-geral",
  achados: "achados",
  conformidade: "conformidade",
  ativos: "ativos",
  scans: "scans",
  dominios: "dominios",
  alertas: "alertas",
};

export interface Route {
  tab: Tab;
  /** Achado aberto no painel de análise. */
  item: string | null;
  /** Texto de pesquisa com que a página abre. */
  query: string;
}

const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;

/** Fragmento em rota; o que não for reconhecido abre a visão geral. */
export function parseRoute(hash: string): Route {
  const [path = "", search = ""] = hash.replace(/^#\/?/, "").split("?", 2);
  const [name = "", item = ""] = path.split("/");
  const tab = (Object.keys(PATHS) as Tab[]).find((t) => PATHS[t] === name) ?? "visao";
  return {
    tab,
    item: tab === "achados" && UUID.test(item) ? item : null,
    query: (new URLSearchParams(search).get("q") ?? "").slice(0, 200),
  };
}

export function formatRoute(tab: Tab, item: string | null = null, query = ""): string {
  const search = query === "" ? "" : `?${new URLSearchParams({ q: query }).toString()}`;
  return `#/${PATHS[tab]}${item === null ? "" : `/${item}`}${search}`;
}

/** Navegação entre páginas, opcionalmente para um achado ou uma pesquisa. */
export type Navigate = (tab: Tab, target?: { item?: string; query?: string }) => void;
