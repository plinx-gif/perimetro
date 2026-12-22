import { useCallback, useMemo, useState } from "react";

import { ApiError, api, exportUrls, type Asset, type Criticality, type Finding, type Organization } from "../api";
import type { Navigate } from "../route";
import { TableScroll, Loading, Notice, PageHeader, Prio, StackBar, TIERS, plural } from "../ui";
import { isOpen } from "./findingParts";
import { errorMessage, useLoad } from "./useLoad";

const CRITICIDADES: { id: Criticality; nome: string }[] = [
  { id: "alta", nome: "Alta (sobe uma prioridade)" },
  { id: "normal", nome: "Normal" },
  { id: "baixa", nome: "Baixa (desce uma, exceto KEV)" },
];

interface RowProps {
  asset: Asset;
  open: Finding[];
  canEdit: boolean;
  max: number;
  onSave: (hostname: string, criticidade: Criticality, dono: string) => Promise<void>;
  onFindings: (hostname: string) => void;
}

function Linha({ asset, open, canEdit, max, onSave, onFindings }: RowProps) {
  const [editing, setEditing] = useState(false);
  const [criticidade, setCriticidade] = useState<Criticality>(asset.criticidade);
  const [dono, setDono] = useState(asset.dono);
  const [busy, setBusy] = useState(false);
  const changed = criticidade !== asset.criticidade || dono.trim() !== asset.dono;
  const counts = TIERS.map((t) => ({ id: t.id, n: open.filter((f) => f.tier === t.id).length }));
  const text = counts
    .filter((c) => c.n > 0)
    .map((c) => `${String(c.n)} ${c.id}`)
    .join(", ");

  async function save() {
    setBusy(true);
    try {
      await onSave(asset.hostname, criticidade, dono);
    } finally {
      setBusy(false);
    }
  }

  return (
    <tr className={asset.achados_abertos === 0 ? "sereno" : undefined}>
      <td>
        <span className="linha-ident">{asset.hostname}</span>
      </td>
      <td>{asset.pior_prioridade ? <Prio tier={asset.pior_prioridade} /> : <span className="discreto">nenhuma</span>}</td>
      <td className="num">
        {asset.achados_abertos > 0 ? (
          <button
            type="button"
            className="texto"
            aria-label={`Ver ${plural(asset.achados_abertos, "achado", "achados")} de ${asset.hostname}`}
            onClick={() => {
              onFindings(asset.hostname);
            }}
          >
            {asset.achados_abertos}
          </button>
        ) : (
          0
        )}
      </td>
      <td className="barras-celula" title={text || undefined}>
        <StackBar counts={counts} max={max} />
        <span className="sr">{text}</span>
      </td>
      <td>
        {editing ? (
          <select
            aria-label={`Criticidade de ${asset.hostname}`}
            value={criticidade}
            onChange={(e) => { setCriticidade(e.target.value as Criticality); }}
          >
            {CRITICIDADES.map((c) => (
              <option key={c.id} value={c.id}>
                {c.nome}
              </option>
            ))}
          </select>
        ) : (
          <span className={asset.criticidade === "alta" ? "criticidade-alta" : undefined}>{asset.criticidade}</span>
        )}
      </td>
      <td>
        {editing ? (
          <input
            aria-label={`Dono de ${asset.hostname}`}
            maxLength={200}
            placeholder="equipa ou pessoa"
            value={dono}
            onChange={(e) => { setDono(e.target.value); }}
          />
        ) : (
          asset.dono || <span className="discreto">sem dono</span>
        )}
      </td>
      {canEdit && (
        <td className="acoes">
          {editing ? (
            <>
              <button type="button" className="texto" disabled={!changed || busy} onClick={() => void save()}>
                Guardar
              </button>
              <button
                type="button"
                className="texto"
                onClick={() => {
                  setCriticidade(asset.criticidade);
                  setDono(asset.dono);
                  setEditing(false);
                }}
              >
                Cancelar
              </button>
            </>
          ) : (
            <button
              type="button"
              className="texto"
              aria-label={`Editar ${asset.hostname}`}
              onClick={() => { setEditing(true); }}
            >
              Editar
            </button>
          )}
        </td>
      )}
    </tr>
  );
}

type Scope = "todos" | "expostos" | "sem-dono" | "criticos";

const SCOPES: { id: Scope; label: string; test: (a: Asset) => boolean }[] = [
  { id: "todos", label: "Todos", test: () => true },
  { id: "expostos", label: "Com achados", test: (a) => a.achados_abertos > 0 },
  { id: "criticos", label: "Criticidade alta", test: (a) => a.criticidade === "alta" },
  { id: "sem-dono", label: "Sem dono", test: (a) => a.dono === "" },
];

interface Props {
  org: Organization;
  onUnauthorized: () => void;
  onNavigate: Navigate;
}

/** Nomes vistos nos scans, com criticidade e dono (ADR 0045). */
export function Ativos({ org, onUnauthorized, onNavigate }: Props) {
  const load = useCallback(() => api.assets(org.id), [org.id]);
  const { data, error, reload } = useLoad(load, onUnauthorized);
  // Só para a repartição por prioridade de cada nome; sem ela, a tabela continua a servir.
  const loadFindings = useCallback(() => api.findings(org.id), [org.id]);
  const findings = useLoad(loadFindings, onUnauthorized);
  const byHost = useMemo(() => {
    const map = new Map<string, Finding[]>();
    for (const f of findings.data ?? []) {
      if (isOpen(f)) map.set(f.hostname, [...(map.get(f.hostname) ?? []), f]);
    }
    return map;
  }, [findings.data]);
  const canEdit = org.role === "admin";
  const [message, setMessage] = useState<string | null>(null);
  const [failure, setFailure] = useState<string | null>(null);

  async function save(hostname: string, criticidade: Criticality, dono: string) {
    setMessage(null);
    setFailure(null);
    try {
      await api.putAssetContext(org.id, hostname, criticidade, dono);
      setMessage(`${hostname}: guardado. As prioridades dos achados foram recalculadas.`);
      reload();
      findings.reload();
    } catch (e) {
      if (e instanceof ApiError && e.status === 401) {
        onUnauthorized();
        return;
      }
      setFailure(errorMessage(e));
    }
  }

  const [query, setQuery] = useState("");
  const [scope, setScope] = useState<Scope>("todos");
  const [sort, setSort] = useState<"exposicao" | "nome">("exposicao");
  const rank = (t: string | null) => {
    const i = TIERS.findIndex((x) => x.id === t);
    return i < 0 ? 99 : i;
  };
  const rows = useMemo(() => {
    const q = query.trim().toLowerCase();
    const test = SCOPES.find((s) => s.id === scope)?.test ?? (() => true);
    const list = (data ?? []).filter(
      (a) => test(a) && (q === "" || a.hostname.includes(q) || a.dono.toLowerCase().includes(q)),
    );
    return [...list].sort((a, b) =>
      sort === "nome"
        ? a.hostname.localeCompare(b.hostname)
        : rank(a.pior_prioridade) - rank(b.pior_prioridade) ||
          b.achados_abertos - a.achados_abertos ||
          a.hostname.localeCompare(b.hostname),
    );
  }, [data, query, scope, sort]);
  const all = data ?? [];
  const max = Math.max(...all.map((a) => a.achados_abertos), 1);
  const colunas = canEdit ? 7 : 6;

  return (
    <section aria-labelledby="titulo-ativos">
      <PageHeader
        id="titulo-ativos"
        context="Exposição externa"
        title="Ativos"
        description="Os nomes vistos nos scans. A criticidade ajusta a prioridade dos achados de cada nome: alta sobe uma, baixa desce uma (nunca em vulnerabilidades exploradas, KEV). O dono aparece nos achados e nos relatórios."
        actions={
          <a className="botao" href={exportUrls(org.id).surface} download>
            Superfície de ataque (PDF)
          </a>
        }
      />
      {message && <Notice kind="info">{message}</Notice>}
      {(error ?? failure) && <Notice kind="erro">{error ?? failure}</Notice>}
      <div className="bloco">
        <div className="filtros">
          <input
            type="search"
            aria-label="Procurar por nome ou dono"
            placeholder="Nome ou dono"
            value={query}
            onChange={(e) => {
              setQuery(e.target.value);
            }}
            spellCheck={false}
          />
          <div className="segmentos" role="group" aria-label="Mostrar">
            {SCOPES.map((s) => (
              <button
                key={s.id}
                type="button"
                aria-pressed={scope === s.id}
                onClick={() => { setScope(s.id); }}
              >
                {s.label} <span className="n">{all.filter(s.test).length}</span>
              </button>
            ))}
          </div>
          <div className="segmentos" role="group" aria-label="Ordenar">
            <button type="button" aria-pressed={sort === "exposicao"} onClick={() => { setSort("exposicao"); }}>
              Mais expostos primeiro
            </button>
            <button type="button" aria-pressed={sort === "nome"} onClick={() => { setSort("nome"); }}>
              Por nome
            </button>
          </div>
          <span className="espaco" />
          <span className="contagem">{data ? `${String(rows.length)} de ${String(all.length)}` : ""}</span>
        </div>
        {data === null && !error ? (
          <Loading what="o inventário" />
        ) : (
          <TableScroll label="Inventário de ativos">
            <table className="t-ativos">
              <thead>
                <tr>
                  <th>Nome</th>
                  <th>Pior</th>
                  <th className="num">Em aberto</th>
                  <th className="barras-celula">Por prioridade</th>
                  <th>Criticidade</th>
                  <th>Dono</th>
                  {canEdit && (
                    <th>
                      <span className="sr">Ações</span>
                    </th>
                  )}
                </tr>
              </thead>
              <tbody>
                {rows.map((a) => (
                  <Linha
                    key={`${a.hostname}|${a.criticidade}|${a.dono}`}
                    asset={a}
                    open={byHost.get(a.hostname) ?? []}
                    canEdit={canEdit}
                    max={max}
                    onSave={save}
                    onFindings={(hostname) => { onNavigate("achados", { query: hostname }); }}
                  />
                ))}
                {all.length > 0 && rows.length === 0 && (
                  <tr>
                    <td colSpan={colunas}>
                      <div className="vazio">Nenhum nome corresponde à pesquisa.</div>
                    </td>
                  </tr>
                )}
                {data?.length === 0 && (
                  <tr>
                    <td colSpan={colunas}>
                      <div className="vazio">Ainda sem ativos: aparecem depois do primeiro scan.</div>
                    </td>
                  </tr>
                )}
              </tbody>
            </table>
          </TableScroll>
        )}
      </div>
    </section>
  );
}
