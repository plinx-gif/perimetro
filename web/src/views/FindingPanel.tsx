import { useCallback, useEffect, useRef, useState } from "react";

import { api, type DecisionKind, type Finding, type Organization } from "../api";
import { findingTitle, ruleText } from "../regras";
import { Loading, Prio, decimal, longDay, where } from "../ui";
import { Correcao, DecisionForm, ESTADO, RESULTADO, contexto, isOpen, prazoTexto } from "./findingParts";
import { Prova } from "./Prova";
import { useLoad } from "./useLoad";

// Os limites do motor de priorização (intel/scoring.py), só para explicar o resultado.
const EPSS_LIMIT = 0.1;
const CVSS_LIMIT = 7;

interface Rung {
  signal: string;
  rule: string;
  value: string;
  met: boolean;
}

/** Os três critérios do motor, pela ordem em que decidem a prioridade de uma CVE. */
export function ladder(f: Finding): { rungs: Rung[]; decisive: number } {
  const epss = f.epss ?? null;
  const cvss = f.cvss ?? null;
  const rungs = [
    {
      signal: "KEV",
      rule: "exploração confirmada pela CISA: P1",
      value: f.kev === undefined ? "sem dados" : f.kev ? "sim" : "não",
      met: f.kev === true,
    },
    {
      signal: "EPSS",
      rule: "10 % ou mais de probabilidade em 30 dias: P2",
      value: epss === null ? "sem dados" : `${decimal.format(epss * 100)} %`,
      met: epss !== null && epss >= EPSS_LIMIT,
    },
    {
      signal: "CVSS",
      rule: "gravidade 7,0 ou mais: P3",
      value: cvss === null ? "sem dados" : decimal.format(cvss),
      met: cvss !== null && cvss >= CVSS_LIMIT,
    },
  ];
  return { rungs, decisive: rungs.findIndex((r) => r.met) };
}

const CONFIDENCE: Record<string, string> = {
  potencial: "Deteção baseada só na versão aproximada: confirme antes de agir.",
  detetado: "Versão exata identificada no serviço.",
  validado: "Confirmado por um teste com prova.",
};

function Why({ finding }: { finding: Finding }) {
  const ctx = contexto(finding);
  const { rungs, decisive } = ladder(finding);
  const confidence = CONFIDENCE[finding.confidence];
  return (
    <section className="painel-parte" aria-labelledby="painel-porque">
      <h3 id="painel-porque">Porquê esta prioridade</h3>
      {finding.cve !== null ? (
        <ol className="escada">
          {rungs.map((r, i) => (
            <li key={r.signal} className={i === decisive ? "decide" : undefined}>
              <span className="sinal">{r.signal}</span>
              <span className="valor">{r.value}</span>
              <span className="regra">
                {r.rule}
                {i === decisive && <strong> · foi este que decidiu</strong>}
              </span>
            </li>
          ))}
        </ol>
      ) : (
        <p>{ruleText(finding.rule ?? "")?.risk ?? "Regra sem CVE: a prioridade vem do tipo de problema."}</p>
      )}
      {finding.cve !== null && decisive < 0 && (
        <p className="discreto">Nenhum critério foi atingido: sem exploração conhecida nem gravidade alta.</p>
      )}
      {ctx && <p>{ctx}</p>}
      {confidence && <p className="discreto">{confidence}</p>}
    </section>
  );
}

interface Props {
  org: Organization;
  finding: Finding;
  agora: number;
  position: string;
  onPrevious: (() => void) | null;
  onNext: (() => void) | null;
  onClose: () => void;
  onUnauthorized: () => void;
  onRetest: (f: Finding) => Promise<void>;
  onRevoke: (f: Finding) => Promise<void>;
  /** Devolve true quando a decisão ficou registada. */
  onDecide: (f: Finding, tipo: DecisionKind, justificacao: string, expiraEm: string | null) => Promise<boolean>;
}

/** Análise de um achado: o que é, porque tem esta prioridade, prazos, decisão e correção. */
export function FindingPanel(props: Props) {
  const { org, finding, agora, onUnauthorized } = props;
  const load = useCallback(() => api.finding(org.id, finding.id), [org.id, finding.id]);
  const detail = useLoad(load, onUnauthorized);
  const [decidingId, setDecidingId] = useState<string | null>(null);
  const deciding = decidingId === finding.id && !finding.decisao;
  const title = useRef<HTMLHeadingElement>(null);
  const canRetest = org.role === "analyst" || org.role === "admin";
  const canDecide = org.role === "admin";
  const open = isOpen(finding);
  const seen = detail.data?.id === finding.id ? detail.data : null;

  // Quem abre com o teclado ou com leitor de ecrã passa logo para a análise.
  useEffect(() => {
    title.current?.focus();
  }, []);

  return (
    <aside className="bloco painel-achado" aria-labelledby="painel-titulo">
      <div className="painel-nav">
        <button type="button" className="texto" disabled={props.onPrevious === null} onClick={props.onPrevious ?? undefined}>
          Anterior
        </button>
        <button type="button" className="texto" disabled={props.onNext === null} onClick={props.onNext ?? undefined}>
          Seguinte
        </button>
        <span className="contagem">{props.position}</span>
        <span className="espaco" />
        <button type="button" className="texto" onClick={props.onClose}>
          Fechar
        </button>
      </div>
      <header className="painel-topo">
        <p className="linha">
          <Prio tier={finding.tier} />
          {finding.kev && <span className="kev">KEV</span>}
          <span>{ESTADO[finding.status] ?? finding.status}</span>
        </p>
        <h2 id="painel-titulo" ref={title} tabIndex={-1}>
          {findingTitle(finding)}
        </h2>
        <p className="mono quebra">{where(finding)}</p>
        {(canRetest || (canDecide && (open || finding.decisao))) && (
          <div className="painel-acoes">
            {canRetest && (
              <button
                type="button"
                disabled={finding.reteste?.resultado === "em_curso"}
                onClick={() => void props.onRetest(finding)}
              >
                Re-testar
              </button>
            )}
            {canDecide && open && !finding.decisao && (
              <button type="button" aria-expanded={deciding} onClick={() => { setDecidingId(deciding ? null : finding.id); }}>
                Decidir
              </button>
            )}
            {canDecide && finding.decisao && (
              <button type="button" onClick={() => void props.onRevoke(finding)}>
                Revogar decisão
              </button>
            )}
          </div>
        )}
        {finding.reteste && <p className="discreto">Último {RESULTADO[finding.reteste.resultado]}.</p>}
      </header>

      {deciding && (
        <DecisionForm
          key={finding.id}
          finding={finding}
          agora={agora}
          onSubmit={async (tipo, justificacao, expiraEm) => {
            if (await props.onDecide(finding, tipo, justificacao, expiraEm)) setDecidingId(null);
          }}
          onCancel={() => { setDecidingId(null); }}
        />
      )}

      {finding.decisao && (
        <section className="painel-parte" aria-labelledby="painel-decisao">
          <h3 id="painel-decisao">Decisão em vigor</h3>
          <blockquote>{finding.decisao.justificacao}</blockquote>
          <p className="discreto">
            {finding.decisao.tipo === "risco_aceite" ? "Risco aceite" : "Falso positivo"}
            {finding.decisao.decidido_por !== null && <> por {finding.decisao.decidido_por}</>} em{" "}
            {longDay(finding.decisao.decidido_em)}
            {finding.decisao.expira_em !== null && <>, até {longDay(finding.decisao.expira_em)}</>}.
          </p>
        </section>
      )}

      <Why finding={finding} />

      <section className="painel-parte" aria-labelledby="painel-tempos">
        <h3 id="painel-tempos">Prazos e contexto</h3>
        <dl className="ficha">
          <div>
            <dt>Prazo</dt>
            <dd className={finding.prazo_ultrapassado ? "atraso" : undefined}>{prazoTexto(finding, agora)}</dd>
          </div>
          <div>
            <dt>Em aberto desde</dt>
            <dd>{longDay(finding.aberto_desde)}</dd>
          </div>
          {seen && (
            <>
              <div>
                <dt>Visto pela primeira vez</dt>
                <dd>{longDay(seen.first_seen)}</dd>
              </div>
              <div>
                <dt>Visto pela última vez</dt>
                <dd>{longDay(seen.last_seen)}</dd>
              </div>
            </>
          )}
          <div>
            <dt>Pontuação</dt>
            <dd>{decimal.format(finding.score)} de 100</dd>
          </div>
          <div>
            <dt>Dono do ativo</dt>
            <dd>{finding.dono === undefined || finding.dono === "" ? "sem dono" : finding.dono}</dd>
          </div>
          {finding.criticidade && (
            <div>
              <dt>Criticidade do ativo</dt>
              <dd>{finding.criticidade}</dd>
            </div>
          )}
          {finding.rule !== null && (
            <div>
              <dt>Regra</dt>
              <dd className="mono quebra">{finding.rule}</dd>
            </div>
          )}
        </dl>
      </section>

      {seen?.tem_prova !== undefined && (
        <Prova key={finding.id} org={org} finding={seen} onUnauthorized={onUnauthorized} />
      )}

      <section className="painel-parte" aria-labelledby="painel-correcao">
        <h3 id="painel-correcao">Como corrigir</h3>
        {detail.error ? (
          <p className="erro" role="alert">{detail.error}</p>
        ) : seen === null ? (
          <Loading what="a correção" />
        ) : (
          <Correcao correction={seen.correcao} />
        )}
      </section>
      {finding.cve !== null && (
        <section className="painel-parte" aria-labelledby="painel-fontes">
          <h3 id="painel-fontes">Fontes públicas</h3>
          <ul className="fontes">
            <li>
              <a href={`https://nvd.nist.gov/vuln/detail/${encodeURIComponent(finding.cve)}`} target="_blank" rel="noopener noreferrer">
                NVD
              </a>
            </li>
            <li>
              <a href={`https://www.cve.org/CVERecord?id=${encodeURIComponent(finding.cve)}`} target="_blank" rel="noopener noreferrer">
                CVE.org
              </a>
            </li>
          </ul>
        </section>
      )}
    </aside>
  );
}
