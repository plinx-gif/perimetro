import { useCallback, useState } from "react";

import { api, exportUrls, type Asset, type Finding, type Organization } from "../api";
import {
  Block,
  DistBar,
  Loading,
  Meter,
  Notice,
  PageHeader,
  Prio,
  StackBar,
  TIERS,
  TableScroll,
  dayTime,
  decimal,
  plural,
  where,
} from "../ui";
import { findingTitle } from "../regras";
import type { Navigate } from "../route";
import { Evolucao } from "./Evolucao";
import { evolutionScans, useEvolution } from "./evolucao";
import { prazoTexto } from "./findingParts";
import { MapaDecisao } from "./MapaDecisao";
import { PrimeiroScan } from "./PrimeiroScan";
import { useLoad } from "./useLoad";

interface Props {
  org: Organization;
  onUnauthorized: () => void;
  onNavigate: Navigate;
}

const ABERTOS = new Set(["aberto", "reaberto"]);
const MAX_SCANS = 100;
const QUEUE = 8;
const TOP_ASSETS = 8;
const SCAN_STATUS: Record<string, string> = {
  queued: "em fila",
  running: "a correr",
  done: "concluído",
  failed: "falhou",
};

/** A mesma leitura do relatório executivo, para o painel. */
export function verdict(counts: Record<string, number>): { text: string; level: string } {
  if (counts.P1) {
    return { text: "Há problemas P1: devem ser tratados já, esta semana no máximo.", level: "p1" };
  }
  if (counts.P2) {
    return { text: "Sem P1. Há problemas P2 a planear para as próximas semanas.", level: "p2" };
  }
  if (counts.P3 || counts.P4) {
    return { text: "Sem problemas urgentes. Restam melhorias de configuração (P3 e P4).", level: "ok" };
  }
  return { text: "Sem problemas em aberto nos ativos analisados.", level: "ok" };
}

function tierRank(t: string | null): number {
  const i = TIERS.findIndex((x) => x.id === t);
  return i < 0 ? 99 : i;
}

function Queue({ open, agora, onOpen }: { open: Finding[]; agora: number; onOpen: (id: string) => void }) {
  if (open.length === 0) {
    return (
      <div className="vazio">
        <strong>Nada em aberto.</strong>
        Os próximos scans confirmam se continua assim.
      </div>
    );
  }
  return (
    <ol className="fila">
      {open.slice(0, QUEUE).map((f) => (
        <li key={f.id}>
          <Prio tier={f.tier} />
          <span className="ident">
            <button
              type="button"
              className="abrir"
              onClick={() => {
                onOpen(f.id);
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
          </span>
          <span className="pont" title="Pontuação de prioridade">
            {decimal.format(f.score)}
          </span>
          <span className="onde">
            <span className="mono">{where(f)}</span>
            {f.dono && <> · {f.dono}</>}
          </span>
          <span className={f.prazo_ultrapassado ? "prazo atraso" : "prazo"}>{prazoTexto(f, agora)}</span>
        </li>
      ))}
    </ol>
  );
}

function Deadlines({ open, agora }: { open: Finding[]; agora: number }) {
  const week = agora + 7 * 86_400_000;
  const late = open.filter((f) => f.prazo_ultrapassado).length;
  const soon = open.filter(
    (f) => !f.prazo_ultrapassado && f.prazo !== null && new Date(f.prazo).getTime() <= week,
  ).length;
  const later = open.length - late - soon;
  const rows = [
    { label: "Fora do prazo", n: late, tone: "p1" },
    { label: "Vence em 7 dias", n: soon, tone: "p2" },
    { label: "Mais tarde", n: later, tone: "meta" },
  ];
  const max = Math.max(...rows.map((r) => r.n), 1);
  return (
    <dl className="barras">
      {rows.map((r) => (
        <div key={r.label}>
          <dt>{r.label}</dt>
          <dd>
            <Meter value={r.n} max={max} tone={r.tone} />
          </dd>
          <dd className="valor">{r.n}</dd>
        </div>
      ))}
    </dl>
  );
}

function ExposedAssets({ assets, open, onOpen }: { assets: Asset[]; open: Finding[]; onOpen: (hostname: string) => void }) {
  const ranked = [...assets]
    .filter((a) => a.achados_abertos > 0)
    .sort(
      (a, b) =>
        tierRank(a.pior_prioridade) - tierRank(b.pior_prioridade) ||
        b.achados_abertos - a.achados_abertos ||
        a.hostname.localeCompare(b.hostname),
    )
    .slice(0, TOP_ASSETS);
  if (ranked.length === 0) {
    return (
      <div className="vazio">
        <strong>Nenhum ativo com achados em aberto.</strong>
      </div>
    );
  }
  const max = Math.max(...ranked.map((a) => a.achados_abertos));
  return (
    <TableScroll label="Ativos mais expostos">
      <table className="t-expostos">
        <thead>
          <tr>
            <th>Nome</th>
            <th>Criticidade</th>
            <th>Dono</th>
            <th>Pior</th>
            <th className="num">Em aberto</th>
            <th>Por prioridade</th>
          </tr>
        </thead>
        <tbody>
          {ranked.map((a) => (
            <tr key={a.hostname} className="clicavel">
              <td>
                <button
                  type="button"
                  className="abrir linha-ident"
                  onClick={() => {
                    onOpen(a.hostname);
                  }}
                >
                  {a.hostname}
                </button>
              </td>
              <td>{a.criticidade}</td>
              <td>{a.dono || <span className="discreto">sem dono</span>}</td>
              <td>{a.pior_prioridade ? <Prio tier={a.pior_prioridade} /> : "—"}</td>
              <td className="num">{a.achados_abertos}</td>
              <td className="barras-celula">
                <StackBar
                  max={max}
                  counts={TIERS.map((t) => ({
                    id: t.id,
                    n: open.filter((f) => f.hostname === a.hostname && f.tier === t.id).length,
                  }))}
                />
              </td>
            </tr>
          ))}
        </tbody>
      </table>
    </TableScroll>
  );
}

/** Painel de entrada: postura de exposição da organização, a partir dos dados reais. */
export function Overview({ org, onUnauthorized, onNavigate }: Props) {
  const loadFindings = useCallback(() => api.findings(org.id), [org.id]);
  const loadAssets = useCallback(() => api.assets(org.id), [org.id]);
  const loadScans = useCallback(() => api.scans(org.id), [org.id]);
  const loadDomains = useCallback(() => api.domains(org.id), [org.id]);
  const loadSchedules = useCallback(() => api.schedules(org.id), [org.id]);
  const findings = useLoad(loadFindings, onUnauthorized);
  const assets = useLoad(loadAssets, onUnauthorized);
  const scans = useLoad(loadScans, onUnauthorized);
  const domains = useLoad(loadDomains, onUnauthorized);
  const schedules = useLoad(loadSchedules, onUnauthorized);
  const urls = exportUrls(org.id);
  const [agora] = useState(() => Date.now());
  const evolution = useEvolution(org.id, scans.data, onUnauthorized);
  const historyError = scans.error ?? evolution.error;
  const openFinding = (id: string) => {
    onNavigate("achados", { item: id });
  };

  // Sem nenhum scan concluído, a visão geral é o assistente do primeiro scan (ADR 0044). A API
  // devolve só os 100 scans mais recentes: com a lista cheia, pode haver um concluído antes.
  if (scans.data && !scans.data.some((s) => s.status === "done") && scans.data.length < MAX_SCANS) {
    return (
      <PrimeiroScan
        org={org}
        onUnauthorized={onUnauthorized}
        onDone={() => {
          onNavigate("achados");
        }}
      />
    );
  }

  const all = findings.data ?? [];
  const open = all.filter((f) => ABERTOS.has(f.status));
  const counts = Object.fromEntries(TIERS.map((t) => [t.id, open.filter((f) => f.tier === t.id).length]));
  const late = open.filter((f) => f.prazo_ultrapassado).length;
  const kevKnown = all.some((f) => f.kev !== undefined);
  const kev = open.filter((f) => f.kev).length;
  const fixed = all.filter((f) => f.status === "corrigido").length;
  const exposedHosts = new Set(open.map((f) => f.hostname)).size;
  const v = verdict(counts);
  const running = scans.data?.filter((s) => s.status === "queued" || s.status === "running") ?? [];
  const names = new Map(domains.data?.map((d) => [d.id, d.name]));
  const verified = domains.data?.filter((d) => d.status === "verified").length ?? 0;
  const nextRun = schedules.data
    ?.filter((s) => s.enabled)
    .map((s) => s.next_run)
    .sort()
    .at(0);

  return (
    <section aria-labelledby="titulo-visao">
      <PageHeader
        id="titulo-visao"
        context="Exposição externa"
        title="Visão geral"
        description="O que está exposto agora, o que corrigir primeiro e o que está fora do prazo, a partir dos scans concluídos."
        actions={
          <>
            <a className="botao" href={urls.surface} download>
              Superfície de ataque
            </a>
            <a className="botao" href={urls.pdf} download>
              Relatório técnico
            </a>
            <a className="botao principal" href={urls.executive} download>
              Relatório executivo
            </a>
          </>
        }
      />
      {findings.error && <Notice kind="erro">{findings.error}</Notice>}
      {findings.data === null ? (
        !findings.error && <Loading what="a visão geral" />
      ) : (
        <>
          <div className={`postura nivel-${v.level}`}>
            <div className="postura-leitura">
              <p className="postura-frase">{v.text}</p>
              {late > 0 && (
                <p className="postura-prazo">
                  {plural(late, "achado passou", "achados passaram")} o prazo da prioridade.
                </p>
              )}
            </div>
            <div className="postura-distribuicao">
              {open.length === 0 ? (
                <p className="discreto">Sem achados em aberto.</p>
              ) : (
                <>
                  <DistBar
                    counts={TIERS.map((t) => ({ id: t.id, n: counts[t.id] ?? 0 }))}
                    label={`Por prioridade: ${TIERS.map((t) => `${t.id} ${t.name}: ${String(counts[t.id] ?? 0)}`).join(", ")}`}
                  />
                  <ul className="distribuicao" aria-hidden="true">
                    {TIERS.map((t) => (
                      <li key={t.id}>
                        <span className={`prio prio-${t.id.toLowerCase()}`}>
                          {t.id}
                          <span className="nome">{t.name}</span>
                        </span>
                        <span className="valor">{counts[t.id]}</span>
                      </li>
                    ))}
                  </ul>
                </>
              )}
            </div>
            <dl className="livro" aria-label="Indicadores">
              <div>
                <dt>Em aberto</dt>
                <dd>{open.length}</dd>
              </div>
              <div className={late > 0 ? "alerta" : undefined}>
                <dt>Fora do prazo</dt>
                <dd>{late}</dd>
              </div>
              {kevKnown ? (
                <div className={kev > 0 ? "alerta" : undefined}>
                  <dt>Exploração confirmada (KEV)</dt>
                  <dd>{kev}</dd>
                </div>
              ) : (
                <div className={counts.P1 ? "alerta" : undefined}>
                  <dt>Urgentes (P1)</dt>
                  <dd>{counts.P1}</dd>
                </div>
              )}
              <div>
                <dt>Ativos com achados</dt>
                <dd>
                  {exposedHosts}
                  {assets.data && <small>de {assets.data.length}</small>}
                </dd>
              </div>
              <div>
                <dt>Corrigidos</dt>
                <dd>{fixed}</dd>
              </div>
            </dl>
          </div>
          {all.length >= 500 && (
            <p className="discreto">Contas feitas sobre os primeiros 500 achados, por prioridade.</p>
          )}

          <div className="grelha-visao">
            <Block
              title="Fila de correção"
              note="por prioridade e pontuação"
              aside={
                open.length > 0 && (
                  <button
                    type="button"
                    className="texto"
                    onClick={() => {
                      onNavigate("achados");
                    }}
                  >
                    Ver todos os achados
                  </button>
                )
              }
            >
              <Queue open={open} agora={agora} onOpen={openFinding} />
            </Block>
            <div className="coluna-lateral">
              <Block title="Mapa de exploração" note="CVE em aberto">
                <MapaDecisao open={open} onOpen={openFinding} />
              </Block>
              <Block title="Prazos" note="P1 3 dias · P2 7 · P3 30 · P4 90">
                <div className="bloco-corpo">
                  <Deadlines open={open} agora={agora} />
                </div>
              </Block>
            </div>
          </div>

          <div className="grelha-visao inversa">
            <Block title="Evolução" note="o que mudou em cada scan concluído">
              {historyError ? (
                <div className="vazio">
                  <strong>Histórico indisponível.</strong>
                  {historyError}
                </div>
              ) : evolution.data === null || scans.data === null || evolution.data.length !== evolutionScans(scans.data).length ? (
                <Loading what="o histórico" />
              ) : (
                <Evolucao changes={evolution.data} scans={scans.data} names={names} />
              )}
            </Block>
            <Block
              title="Atividade"
              aside={
                <button
                  type="button"
                  className="texto"
                  onClick={() => {
                    onNavigate("scans");
                  }}
                >
                  Scans
                </button>
              }
            >
              <ul className="lista-simples">
                <li>
                  <span className="principal">Scans em curso</span>
                  <strong>{scans.data ? running.length : "—"}</strong>
                </li>
                <li>
                  <span className="principal">Próximo scan agendado</span>
                  <span>{nextRun ? dayTime(nextRun) : "nenhum"}</span>
                </li>
                <li>
                  <span className="principal">Domínios verificados</span>
                  <span>
                    {domains.data ? `${String(verified)} de ${String(domains.data.length)}` : "—"}
                  </span>
                </li>
                {scans.error && (
                  <li>
                    <span className="principal erro">{scans.error}</span>
                  </li>
                )}
                {scans.data?.slice(0, 4).map((s) => (
                  <li key={s.id}>
                    <span className="principal">
                      <span className="mono">{names.get(s.domain_id) ?? "—"}</span>
                      <span className="discreto"> · {plural(s.hostnames.length, "nome", "nomes")}</span>
                      {s.retest_of && <span className="discreto"> · re-teste</span>}
                    </span>
                    <span className={`estado estado-${s.status}`}>{SCAN_STATUS[s.status] ?? s.status}</span>
                  </li>
                ))}
              </ul>
            </Block>
          </div>

          <div className="grelha-larga">
            <Block
              title="Ativos mais expostos"
              aside={
                <button
                  type="button"
                  className="texto"
                  onClick={() => {
                    onNavigate("ativos");
                  }}
                >
                  Inventário
                </button>
              }
            >
              {assets.error ? (
                <div className="bloco-corpo erro">{assets.error}</div>
              ) : assets.data === null ? (
                <Loading what="os ativos" />
              ) : (
                <ExposedAssets
                  assets={assets.data}
                  open={open}
                  onOpen={(hostname) => {
                    onNavigate("achados", { query: hostname });
                  }}
                />
              )}
            </Block>
          </div>
        </>
      )}
    </section>
  );
}
