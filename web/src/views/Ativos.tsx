import { useCallback, useMemo, useState } from "react";

import { ApiError, api, exportUrls, type Asset, type Criticality, type Organization } from "../api";
import { TableScroll, Loading, Meter, Notice, PageHeader, Prio, TIERS } from "../ui";
import { errorMessage, useLoad } from "./useLoad";

const CRITICIDADES: { id: Criticality; nome: string }[] = [
  { id: "alta", nome: "Alta (sobe uma prioridade)" },
  { id: "normal", nome: "Normal" },
  { id: "baixa", nome: "Baixa (desce uma, exceto KEV)" },
];

interface RowProps {
  asset: Asset;
  canEdit: boolean;
  max: number;
  onSave: (hostname: string, criticidade: Criticality, dono: string) => Promise<void>;
}

function Linha({ asset, canEdit, max, onSave }: RowProps) {
  const [criticidade, setCriticidade] = useState<Criticality>(asset.criticidade);
  const [dono, setDono] = useState(asset.dono);
  const [busy, setBusy] = useState(false);
  const changed = criticidade !== asset.criticidade || dono.trim() !== asset.dono;

  async function save() {
    setBusy(true);
    try {
      await onSave(asset.hostname, criticidade, dono);
    } finally {
      setBusy(false);
    }
  }

  return (
    <tr>
      <td>
        <span className="linha-ident">{asset.hostname}</span>
      </td>
      <td>{asset.pior_prioridade ? <Prio tier={asset.pior_prioridade} /> : <span className="discreto">—</span>}</td>
      <td className="num">{asset.achados_abertos}</td>
      <td className="barras-celula">
        <Meter value={asset.achados_abertos} max={max} tone={(asset.pior_prioridade ?? "p4").toLowerCase()} />
      </td>
      <td>
        {canEdit ? (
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
          asset.criticidade
        )}
      </td>
      <td>
        {canEdit ? (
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
          <button type="button" className="texto" disabled={!changed || busy} onClick={() => void save()}>
            Guardar
          </button>
        </td>
      )}
    </tr>
  );
}

interface Props {
  org: Organization;
  onUnauthorized: () => void;
}

/** Nomes vistos nos scans, com criticidade e dono (ADR 0045). */
export function Ativos({ org, onUnauthorized }: Props) {
  const load = useCallback(() => api.assets(org.id), [org.id]);
  const { data, error, reload } = useLoad(load, onUnauthorized);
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
    } catch (e) {
      if (e instanceof ApiError && e.status === 401) {
        onUnauthorized();
        return;
      }
      setFailure(errorMessage(e));
    }
  }

  const [query, setQuery] = useState("");
  const [sort, setSort] = useState<"exposicao" | "nome">("exposicao");
  const rank = (t: string | null) => {
    const i = TIERS.findIndex((x) => x.id === t);
    return i < 0 ? 99 : i;
  };
  const rows = useMemo(() => {
    const q = query.trim().toLowerCase();
    const list = (data ?? []).filter(
      (a) => q === "" || a.hostname.includes(q) || a.dono.toLowerCase().includes(q),
    );
    return [...list].sort((a, b) =>
      sort === "nome"
        ? a.hostname.localeCompare(b.hostname)
        : rank(a.pior_prioridade) - rank(b.pior_prioridade) ||
          b.achados_abertos - a.achados_abertos ||
          a.hostname.localeCompare(b.hostname),
    );
  }, [data, query, sort]);
  const all = data ?? [];
  const max = Math.max(...all.map((a) => a.achados_abertos), 1);
  const exposed = all.filter((a) => a.achados_abertos > 0).length;
  const high = all.filter((a) => a.criticidade === "alta").length;
  const orphan = all.filter((a) => a.dono === "").length;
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
      {data && data.length > 0 && (
        <dl className="livro livro-espaco" aria-label="Inventário">
          <div>
            <dt>Nomes no inventário</dt>
            <dd>{all.length}</dd>
          </div>
          <div className={exposed > 0 ? "alerta" : undefined}>
            <dt>Com achados em aberto</dt>
            <dd>{exposed}</dd>
          </div>
          <div>
            <dt>Criticidade alta</dt>
            <dd>{high}</dd>
          </div>
          <div>
            <dt>Sem dono atribuído</dt>
            <dd>{orphan}</dd>
          </div>
        </dl>
      )}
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
                  <th aria-hidden="true" />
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
                  <Linha key={`${a.hostname}|${a.criticidade}|${a.dono}`} asset={a} canEdit={canEdit} max={max} onSave={save} />
                ))}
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
