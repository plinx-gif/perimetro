import { Fragment, useCallback, useState, type SyntheticEvent } from "react";

import { api, parseHostnames, type Frequency, type Organization, type ScanStep } from "../api";
import { TableScroll, Block, Loading, Notice, PageHeader, dayTime, plural } from "../ui";
import type { Navigate } from "../route";
import { evolutionScans, useEvolution } from "./evolucao";
import { ScanChanges } from "./ScanChanges";
import { errorMessage, useLoad } from "./useLoad";

interface Props {
  org: Organization;
  onUnauthorized: () => void;
  onNavigate: Navigate;
}

const FREQUENCY: Record<Frequency, string> = {
  diario: "diário",
  semanal: "semanal",
  mensal: "mensal",
};

const STATUS: Record<string, string> = {
  queued: "em fila",
  running: "a correr",
  done: "concluído",
  failed: "falhou",
};

function signed(sign: string, n: number): string {
  return n === 0 ? "0" : `${sign}${String(n)}`;
}

function stepClass(p: ScanStep): string | undefined {
  if (p.status === "failed" || p.status === "falhou" || p.status === "erro") return "falhou";
  if (p.status === "ok" || p.status === "done") return "ok";
  return undefined;
}

export function Scans({ org, onUnauthorized, onNavigate }: Props) {
  const loadScans = useCallback(() => api.scans(org.id), [org.id]);
  const loadDomains = useCallback(() => api.domains(org.id), [org.id]);
  const loadSchedules = useCallback(() => api.schedules(org.id), [org.id]);
  const scans = useLoad(loadScans, onUnauthorized);
  const schedules = useLoad(loadSchedules, onUnauthorized);
  const [repeat, setRepeat] = useState<Frequency | "">("");
  const domains = useLoad(loadDomains, onUnauthorized);
  const [domainId, setDomainId] = useState("");
  const [hosts, setHosts] = useState("");
  const [message, setMessage] = useState<string | null>(null);
  const [open, setOpen] = useState<string | null>(null);
  const canScan = org.role === "analyst" || org.role === "admin";
  const verified = domains.data?.filter((d) => d.status === "verified") ?? [];
  const names = new Map(domains.data?.map((d) => [d.id, d.name]));
  const evolution = useEvolution(org.id, scans.data, onUnauthorized);
  const delta = new Map(evolution.data?.map((c) => [c.scan_id, c]));
  const recent = scans.data ? evolutionScans(scans.data).length : 0;
  const active = scans.data?.filter((s) => s.status === "queued" || s.status === "running").length ?? 0;

  const create = async (event: SyntheticEvent) => {
    event.preventDefault();
    const hostnames = parseHostnames(hosts);
    if (domainId === "" || hostnames.length === 0) {
      setMessage("Escolha um domínio verificado e pelo menos um nome.");
      return;
    }
    try {
      await api.createScan(org.id, domainId, hostnames);
      if (repeat !== "") {
        await api.putSchedule(org.id, domainId, repeat, hostnames);
        schedules.reload();
      }
      setHosts("");
      setMessage(
        repeat === ""
          ? "Scan pedido. O estado atualiza ao recarregar."
          : `Scan pedido e repetido (${FREQUENCY[repeat]}).`,
      );
      scans.reload();
    } catch (err) {
      setMessage(errorMessage(err));
    }
  };

  return (
    <section aria-labelledby="titulo-scans">
      <PageHeader
        id="titulo-scans"
        context="Operação"
        title="Scans"
        description="Cada scan descobre os serviços expostos dos nomes pedidos, procura vulnerabilidades e compara com os scans anteriores."
        actions={
          <button type="button" onClick={scans.reload}>
            Recarregar
          </button>
        }
      />
      {message && <Notice kind="info">{message}</Notice>}
      {scans.error && <Notice kind="erro">{scans.error}</Notice>}
      <div className="grelha-operacao">
        <Block
          title="Histórico"
          note={scans.data ? `${plural(scans.data.length, "scan", "scans")}${active ? ` · ${String(active)} em curso` : ""}` : undefined}
        >
          {scans.data === null && !scans.error ? (
            <Loading what="os scans" />
          ) : (
            <TableScroll label="Tabela de scans">
              <table className="t-scans">
                <thead>
                  <tr>
                    <th>Domínio e nomes</th>
                    <th>Estado</th>
                    <th>Passos</th>
                    <th>Alterações</th>
                  </tr>
                </thead>
                <tbody>
                  {scans.data?.map((s) => (
                    <Fragment key={s.id}>
                      <tr className={open === s.id ? "aberta" : undefined}>
                        <td>
                          <span className="linha-ident">{names.get(s.domain_id) ?? "—"}</span>
                          {s.retest_of && <span className="discreto"> · re-teste</span>}
                          <span className="sub quebra">{s.hostnames.join(", ")}</span>
                        </td>
                        <td>
                          <span className={`estado estado-${s.status}`}>{STATUS[s.status] ?? s.status}</span>
                          {s.reason && <span className="sub">{s.reason}</span>}
                        </td>
                        <td>
                          {s.steps.length === 0 ? (
                            <span className="discreto">—</span>
                          ) : (
                            <ul className="passos-scan" aria-label="Passos">
                              {s.steps.map((p, i) => (
                                <li key={`${p.tool}-${String(i)}`} className={stepClass(p)} title={p.reason || undefined}>
                                  {p.tool}
                                  <span className="sr">: {p.status}</span>
                                </li>
                              ))}
                            </ul>
                          )}
                        </td>
                        <td className="acoes">
                          {s.status === "done" ? (
                            <>
                            {delta.has(s.id) && (
                              <span className="saldo">
                                <span title="Novos e reabertos">
                                  {signed("+", (delta.get(s.id)?.novos ?? 0) + (delta.get(s.id)?.reabertos ?? 0))}
                                  <span className="sr"> novos ou reabertos,</span>
                                </span>{" "}
                                <span className="saiu" title="Corrigidos">
                                  {signed("−", delta.get(s.id)?.corrigidos ?? 0)}
                                  <span className="sr"> corrigidos</span>
                                </span>
                              </span>
                            )}
                            <button
                              type="button"
                              className="texto"
                              aria-expanded={open === s.id}
                              onClick={() => {
                                setOpen(open === s.id ? null : s.id);
                              }}
                            >
                              {open === s.id ? "Fechar" : "Ver alterações"}
                            </button>
                            </>
                          ) : null}
                        </td>
                      </tr>
                      {open === s.id && (
                        <tr className="detalhe">
                          <td colSpan={4}>
                            <ScanChanges org={org.id} scan={s.id} onUnauthorized={onUnauthorized} onNavigate={onNavigate} />
                          </td>
                        </tr>
                      )}
                    </Fragment>
                  ))}
                  {scans.data?.length === 0 && (
                    <tr>
                      <td colSpan={4}>
                        <div className="vazio">Sem scans.</div>
                      </td>
                    </tr>
                  )}
                </tbody>
              </table>
            </TableScroll>
          )}
          {recent > 1 && (
            <p className="rodape-bloco">
              Saldo dos {recent} scans concluídos mais recentes: novos e reabertos (+), corrigidos (−).
            </p>
          )}
        </Block>

        <div className="comandos">
          {canScan && (
            <Block title="Novo scan">
              <form onSubmit={(e) => void create(e)} className="formulario bloco-corpo">
                <label className="campo">
                  Domínio verificado
                  <select
                    value={domainId}
                    onChange={(e) => {
                      setDomainId(e.target.value);
                    }}
                    required
                  >
                    <option value="">—</option>
                    {verified.map((d) => (
                      <option key={d.id} value={d.id}>
                        {d.name}
                      </option>
                    ))}
                  </select>
                </label>
                <label className="campo">
                  Nomes a analisar (dentro do domínio, um por linha)
                  <textarea
                    value={hosts}
                    onChange={(e) => {
                      setHosts(e.target.value);
                    }}
                    rows={4}
                    maxLength={65536}
                    spellCheck={false}
                  />
                </label>
                <label className="campo">
                  Repetir
                  <select
                    value={repeat}
                    onChange={(e) => {
                      const value = e.target.value;
                      setRepeat(value === "diario" || value === "semanal" || value === "mensal" ? value : "");
                    }}
                  >
                    <option value="">não</option>
                    <option value="diario">diário</option>
                    <option value="semanal">semanal</option>
                    <option value="mensal">mensal</option>
                  </select>
                </label>
                <div>
                  <button type="submit">Pedir scan</button>
                </div>
              </form>
            </Block>
          )}
          <Block title="Agendados">
            {schedules.error && <div className="bloco-corpo erro" role="alert">{schedules.error}</div>}
            <TableScroll label="Scans agendados">
              <table>
                <thead>
                  <tr>
                    <th>Domínio</th>
                    <th>Próximo</th>
                    {canScan && (
                      <th>
                        <span className="sr">Ação</span>
                      </th>
                    )}
                  </tr>
                </thead>
                <tbody>
                  {schedules.data?.map((p) => (
                    <tr key={p.id}>
                      <td>
                        <span className="linha-ident">{names.get(p.domain_id) ?? "—"}</span>
                        <span className="sub">
                          {p.enabled ? FREQUENCY[p.frequency] : "parado"}
                          {p.last_result ? ` · ${p.last_result}` : ""}
                        </span>
                      </td>
                      <td className="nowrap">{dayTime(p.next_run)}</td>
                      {canScan && (
                        <td className="acoes">
                          <button
                            type="button"
                            className="texto perigo"
                            onClick={() => {
                              api
                                .deleteSchedule(org.id, p.domain_id)
                                .then(schedules.reload)
                                .catch((err: unknown) => {
                                  setMessage(errorMessage(err));
                                });
                            }}
                          >
                            Remover
                          </button>
                        </td>
                      )}
                    </tr>
                  ))}
                  {schedules.data?.length === 0 && (
                    <tr>
                      <td colSpan={canScan ? 3 : 2}>
                        <div className="vazio">Sem agendamentos.</div>
                      </td>
                    </tr>
                  )}
                </tbody>
              </table>
            </TableScroll>
          </Block>
        </div>
      </div>
    </section>
  );
}
