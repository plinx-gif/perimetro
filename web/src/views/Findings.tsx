import { useCallback, useMemo, useState } from "react";

import { ApiError, api, exportUrls, type DecisionKind, type Finding, type Organization } from "../api";
import { findingTitle } from "../regras";
import {
  DistBar,
  Loading,
  Notice,
  PageHeader,
  Prio,
  TIERS,
  TableScroll,
  decimal,
  plural,
  where,
} from "../ui";
import { FindingPanel } from "./FindingPanel";
import { ESTADO, RESULTADO, confiancaTexto, contexto, decisaoTexto, isOpen, prazoTexto } from "./findingParts";
import { errorMessage, useLoad } from "./useLoad";

/** Número de achados em aberto e a distribuição por prioridade (barra segmentada). */
function Resumo({ findings }: { findings: Finding[] }) {
  const open = findings.filter(isOpen);
  const counts = TIERS.map((t) => ({ ...t, n: open.filter((f) => f.tier === t.id).length }));
  const label = counts.map((c) => `${c.id} ${c.name}: ${String(c.n)}`).join(", ");
  const atrasados = open.filter((f) => f.prazo_ultrapassado).length;
  return (
    <div className="resumo">
      <div className="total">
        <strong>{open.length}</strong>
        <span>{open.length === 1 ? "achado em aberto" : "achados em aberto"}</span>
        {atrasados > 0 && (
          <span className="atraso">{atrasados === 1 ? "1 fora do prazo" : `${String(atrasados)} fora do prazo`}</span>
        )}
      </div>
      <div className="resumo-barra">
        <DistBar counts={counts} label={`Por prioridade: ${label}`} />
        <ul className="distribuicao" aria-hidden="true">
          {counts.map((c) => (
            <li key={c.id}>
              <span className={`prio prio-${c.id.toLowerCase()}`}>
                {c.id}
                <span className="nome">{c.name}</span>
              </span>
              <span className="valor">{c.n}</span>
            </li>
          ))}
        </ul>
      </div>
    </div>
  );
}

type StatusFilter = "todos" | "abertos" | "decididos" | "corrigidos";

const STATUS_FILTERS: { id: StatusFilter; label: string; test: (f: Finding) => boolean }[] = [
  { id: "todos", label: "Todos", test: () => true },
  { id: "abertos", label: "Em aberto", test: isOpen },
  { id: "decididos", label: "Com decisão", test: (f) => Boolean(f.decisao) || f.status === "risco_aceite" || f.status === "falso_positivo" },
  { id: "corrigidos", label: "Corrigidos", test: (f) => f.status === "corrigido" },
];

function matches(f: Finding, query: string): boolean {
  if (query === "") return true;
  const hay = [f.cve, f.rule, findingTitle(f), f.hostname, f.dono, f.port === null ? null : String(f.port)]
    .filter((v): v is string => typeof v === "string")
    .join(" ")
    .toLowerCase();
  return query
    .toLowerCase()
    .split(/\s+/)
    .every((part) => hay.includes(part));
}

/** Sinais de exploração por baixo da pontuação, quando a API os devolve. */
function signals(f: Finding): string | null {
  const parts: string[] = [];
  if (typeof f.epss === "number") parts.push(`EPSS ${decimal.format(f.epss * 100)} %`);
  if (typeof f.cvss === "number") parts.push(`CVSS ${decimal.format(f.cvss)}`);
  return parts.length > 0 ? parts.join(" · ") : null;
}

interface Props {
  org: Organization;
  onUnauthorized: () => void;
  /** Achado e pesquisa com que a página abre (vêm do endereço). */
  initialSelected?: string | null;
  initialQuery?: string;
  onSelect?: (id: string | null) => void;
}

export function Findings({ org, onUnauthorized, initialSelected = null, initialQuery = "", onSelect }: Props) {
  const load = useCallback(() => api.findings(org.id), [org.id]);
  const { data, error, reload } = useLoad(load, onUnauthorized);
  const urls = exportUrls(org.id);
  const [selected, setSelected] = useState<string | null>(initialSelected);
  const [agora] = useState(() => Date.now());
  const [message, setMessage] = useState<string | null>(null);
  const [failure, setFailure] = useState<string | null>(null);
  const [query, setQuery] = useState(initialQuery);
  const [status, setStatus] = useState<StatusFilter>("todos");
  const [tier, setTier] = useState<string | null>(null);
  const [lateOnly, setLateOnly] = useState(false);

  function select(id: string | null) {
    setSelected(id);
    onSelect?.(id);
  }

  function close() {
    const id = selected;
    select(null);
    // O foco volta à linha de onde a análise foi aberta.
    window.setTimeout(() => {
      if (id !== null) document.getElementById(`achado-${id}`)?.focus();
    }, 0);
  }

  const shown = useMemo(() => {
    const test = STATUS_FILTERS.find((s) => s.id === status)?.test ?? (() => true);
    const q = query.trim();
    return (data ?? []).filter(
      (f) => test(f) && (tier === null || f.tier === tier) && (!lateOnly || f.prazo_ultrapassado) && matches(f, q),
    );
  }, [data, status, tier, lateOnly, query]);

  async function retest(f: Finding) {
    setMessage(null);
    setFailure(null);
    try {
      const scan = await api.retest(org.id, f.id);
      setMessage(`Re-teste pedido para ${scan.hostnames.join(", ")}. O resultado aparece aqui quando o scan acabar.`);
      reload();
    } catch (e) {
      handle(e);
    }
  }

  function handle(e: unknown) {
    if (e instanceof ApiError && e.status === 401) {
      onUnauthorized();
      return;
    }
    setFailure(errorMessage(e));
  }

  async function decide(f: Finding, tipo: DecisionKind, justificacao: string, expiraEm: string | null): Promise<boolean> {
    setMessage(null);
    setFailure(null);
    try {
      await api.decide(org.id, f.id, tipo, justificacao, expiraEm);
      setMessage(tipo === "risco_aceite" ? "Risco aceite e registado." : "Marcado como falso positivo.");
      reload();
      return true;
    } catch (e) {
      handle(e);
      return false;
    }
  }

  async function revoke(f: Finding) {
    setMessage(null);
    setFailure(null);
    try {
      await api.revokeDecision(org.id, f.id);
      setMessage("Decisão revogada: o achado voltou a estar em aberto.");
      reload();
    } catch (e) {
      handle(e);
    }
  }

  const all = data ?? [];
  const tierCount = (id: string) => all.filter((f) => f.tier === id && (STATUS_FILTERS.find((s) => s.id === status)?.test(f) ?? true)).length;
  const filtered = status !== "todos" || tier !== null || lateOnly || query.trim() !== "";

  const current = selected === null ? undefined : all.find((f) => f.id === selected);
  const index = current === undefined ? -1 : shown.indexOf(current);
  const previous = index > 0 ? shown[index - 1] : undefined;
  const next = index >= 0 ? shown[index + 1] : undefined;

  return (
    <section aria-labelledby="titulo-achados">
      <PageHeader
        id="titulo-achados"
        context="Exposição externa"
        title="Achados"
        description="Ordenados por prioridade: primeiro o que está na lista KEV da CISA, depois a probabilidade de exploração (EPSS) e a gravidade (CVSS)."
        actions={
          <>
            <button type="button" onClick={reload}>
              Recarregar
            </button>
            <a className="botao" href={urls.csv} download>
              Exportar CSV
            </a>
            <a className="botao" href={urls.pdf} download>
              Relatório técnico (PDF)
            </a>
            <a className="botao" href={urls.executive} download>
              Relatório executivo (PDF)
            </a>
          </>
        }
      />
      {message && <Notice kind="info">{message}</Notice>}
      {(error ?? failure) && <Notice kind="erro">{error ?? failure}</Notice>}
      {data && data.length > 0 && <Resumo findings={data} />}
      {selected !== null && data && current === undefined && (
        <Notice kind="info">O achado deste endereço não está na lista desta organização.</Notice>
      )}
      <div className={current ? "mestre aberto" : "mestre"}>
      <div className="bloco mestre-lista">
        <div className="filtros" role="search" aria-label="Filtrar achados">
          <input
            type="search"
            aria-label="Procurar por CVE, regra, nome, porta ou dono"
            placeholder="CVE, regra, nome ou dono"
            value={query}
            onChange={(e) => {
              setQuery(e.target.value);
            }}
            spellCheck={false}
          />
          <div className="segmentos" role="group" aria-label="Estado">
            {STATUS_FILTERS.map((s) => (
              <button
                key={s.id}
                type="button"
                aria-pressed={status === s.id}
                onClick={() => {
                  setStatus(s.id);
                }}
              >
                {s.label}
              </button>
            ))}
          </div>
          <div className="segmentos" role="group" aria-label="Prioridade">
            <button type="button" aria-pressed={tier === null} onClick={() => { setTier(null); }}>
              Todas
            </button>
            {TIERS.map((t) => (
              <button
                key={t.id}
                type="button"
                aria-pressed={tier === t.id}
                title={t.name}
                onClick={() => {
                  setTier(tier === t.id ? null : t.id);
                }}
              >
                {t.id} <span className="n">{tierCount(t.id)}</span>
              </button>
            ))}
          </div>
          <label className="caixa">
            <input
              type="checkbox"
              checked={lateOnly}
              onChange={(e) => {
                setLateOnly(e.target.checked);
              }}
            />
            Só fora do prazo
          </label>
          <span className="espaco" />
          <span className="contagem" aria-live="polite">
            {data ? `${plural(shown.length, "achado", "achados")}${filtered ? ` de ${String(all.length)}` : ""}` : ""}
          </span>
        </div>
        {data === null && !error ? (
          <Loading what="os achados" />
        ) : (
          <TableScroll label="Lista de achados" className="contentor-achados">
            <table className="t-achados">
              <thead>
                <tr>
                  <th>Prioridade</th>
                  <th>Achado</th>
                  <th>Onde</th>
                  <th className="num">Pontuação</th>
                  <th>Estado</th>
                  <th>Prazo</th>
                </tr>
              </thead>
              <tbody>
                {shown.map((f) => {
                  const ctx = contexto(f);
                  const sig = signals(f);
                  return (
                    <tr key={f.id} className={selected === f.id ? "clicavel aberta" : "clicavel"}>
                      <td>
                        <Prio tier={f.tier} />
                        {ctx && (
                          <span className="discreto contexto" title={ctx}>
                            {" "}
                            {f.tier < (f.tier_base ?? f.tier) ? "↑" : "↓"}
                            <span className="sr">{ctx}</span>
                          </span>
                        )}
                      </td>
                      <td>
                        <button
                          type="button"
                          id={`achado-${f.id}`}
                          className="abrir"
                          aria-expanded={selected === f.id}
                          onClick={() => {
                            select(f.id);
                          }}
                        >
                          {findingTitle(f)}
                        </button>
                        {f.kev && (
                          <>
                            {" "}
                            <span className="kev" title="Na lista KEV da CISA: exploração confirmada">
                              KEV
                            </span>
                          </>
                        )}
                        <span className="sub">{confiancaTexto(f.confidence)}</span>
                      </td>
                      <td>
                        <span className="mono">{where(f)}</span>
                        {f.dono && <span className="sub">{f.dono}</span>}
                      </td>
                      <td className="num">
                        <span className="mono">{decimal.format(f.score)}</span>
                        {sig && <span className="sub">{sig}</span>}
                      </td>
                      <td>
                        {ESTADO[f.status] ?? f.status.replace("_", " ")}
                        {f.reteste && <span className="sub">{RESULTADO[f.reteste.resultado]}</span>}
                        {f.decisao && (
                          <span className="sub" title={f.decisao.justificacao}>
                            {decisaoTexto(f)}
                          </span>
                        )}
                      </td>
                      <td className={f.prazo_ultrapassado ? "prazo-celula atraso" : "prazo-celula"}>{prazoTexto(f, agora)}</td>
                    </tr>
                  );
                })}
                {shown.length === 0 && data && (
                  <tr>
                    <td colSpan={6}>
                      {data.length === 0 ? (
                        <div className="vazio">
                          <strong>Sem achados.</strong>
                          Aparecem aqui depois do primeiro scan concluído.
                        </div>
                      ) : (
                        <div className="vazio">
                          <strong>Nenhum achado corresponde aos filtros.</strong>
                          <button
                            type="button"
                            className="texto"
                            onClick={() => {
                              setQuery("");
                              setStatus("todos");
                              setTier(null);
                              setLateOnly(false);
                            }}
                          >
                            Limpar filtros
                          </button>
                        </div>
                      )}
                    </td>
                  </tr>
                )}
              </tbody>
            </table>
          </TableScroll>
        )}
      </div>
      {current && (
        <FindingPanel
          org={org}
          finding={current}
          agora={agora}
          position={index >= 0 ? `${String(index + 1)} de ${String(shown.length)}` : "fora dos filtros"}
          onPrevious={previous ? () => { select(previous.id); } : null}
          onNext={next ? () => { select(next.id); } : null}
          onClose={close}
          onUnauthorized={onUnauthorized}
          onRetest={retest}
          onRevoke={revoke}
          onDecide={decide}
        />
      )}
      </div>
    </section>
  );
}
