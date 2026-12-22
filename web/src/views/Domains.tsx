import { useCallback, useState, type SyntheticEvent } from "react";

import { api, type Asset, type Organization, type Scan, type Schedule } from "../api";
import type { Navigate } from "../route";
import { CopyButton, Loading, Notice, PageHeader, Prio, dayTime, plural } from "../ui";
import { errorMessage, useLoad } from "./useLoad";

interface Props {
  org: Organization;
  onUnauthorized: () => void;
  onNavigate: Navigate;
}

const FREQUENCY: Record<string, string> = { diario: "diário", semanal: "semanal", mensal: "mensal" };
const SCAN_STATUS: Record<string, string> = {
  queued: "em fila",
  running: "a correr",
  done: "concluído",
  failed: "falhou",
};

/** Um nome pertence ao domínio se for o próprio ou um subdomínio. */
export function belongsTo(hostname: string, domain: string): boolean {
  return hostname === domain || hostname.endsWith(`.${domain}`);
}

interface FactsProps {
  id: string;
  name: string;
  assets: Asset[] | null;
  scans: Scan[] | null;
  schedules: Schedule[] | null;
  onFindings: () => void;
}

/** O que se sabe de um domínio verificado: nomes, achados, último scan e repetição. */
function Facts({ id, name, assets, scans, schedules, onFindings }: FactsProps) {
  const mine = assets?.filter((a) => belongsTo(a.hostname, name)) ?? [];
  const open = mine.reduce((sum, a) => sum + a.achados_abertos, 0);
  const worst = mine
    .map((a) => a.pior_prioridade)
    .filter((t): t is string => t !== null)
    .sort()
    .at(0);
  const last = scans?.find((s) => s.domain_id === id && !s.retest_of);
  const schedule = schedules?.find((s) => s.domain_id === id);
  return (
    <dl className="factos">
      <div>
        <dt>Nomes no inventário</dt>
        <dd>{assets ? mine.length : "—"}</dd>
      </div>
      <div>
        <dt>Achados em aberto</dt>
        <dd>
          {assets === null ? (
            "—"
          ) : open === 0 ? (
            0
          ) : (
            <>
              <button type="button" className="texto" aria-label={`Ver ${plural(open, "achado", "achados")} de ${name}`} onClick={onFindings}>
                {open}
              </button>{" "}
              {worst && <Prio tier={worst} />}
            </>
          )}
        </dd>
      </div>
      <div>
        <dt>Último scan</dt>
        <dd>
          {scans === null ? "—" : last ? (
            <span className={`estado estado-${last.status}`}>{SCAN_STATUS[last.status] ?? last.status}</span>
          ) : (
            "nenhum"
          )}
        </dd>
      </div>
      <div>
        <dt>Repetição</dt>
        <dd>
          {schedules === null
            ? "—"
            : schedule?.enabled
              ? `${FREQUENCY[schedule.frequency] ?? schedule.frequency}, ${dayTime(schedule.next_run)}`
              : "não agendada"}
        </dd>
      </div>
    </dl>
  );
}

export function Domains({ org, onUnauthorized, onNavigate }: Props) {
  const load = useCallback(() => api.domains(org.id), [org.id]);
  const { data, error, reload } = useLoad(load, onUnauthorized);
  const loadAssets = useCallback(() => api.assets(org.id), [org.id]);
  const loadScans = useCallback(() => api.scans(org.id), [org.id]);
  const loadSchedules = useCallback(() => api.schedules(org.id), [org.id]);
  const assets = useLoad(loadAssets, onUnauthorized);
  const scans = useLoad(loadScans, onUnauthorized);
  const schedules = useLoad(loadSchedules, onUnauthorized);
  const [name, setName] = useState("");
  const [message, setMessage] = useState<string | null>(null);
  const isAdmin = org.role === "admin";

  const add = async (event: SyntheticEvent) => {
    event.preventDefault();
    try {
      await api.addDomain(org.id, name.trim());
      setName("");
      setMessage("Domínio registado. Publique o registo TXT e verifique.");
      reload();
    } catch (err) {
      setMessage(errorMessage(err));
    }
  };

  const verify = async (id: string) => {
    try {
      const result = await api.verifyDomain(org.id, id);
      setMessage(
        result.status === "verified"
          ? "Domínio verificado."
          : "O registo TXT ainda não foi encontrado. Pode demorar alguns minutos.",
      );
      reload();
    } catch (err) {
      setMessage(errorMessage(err));
    }
  };

  const verified = data?.filter((d) => d.status === "verified").length ?? 0;

  return (
    <section aria-labelledby="titulo-dominios">
      <PageHeader
        id="titulo-dominios"
        context="Operação"
        title="Domínios"
        description="Só são analisados domínios cuja posse foi provada com um registo TXT. Os nomes de cada scan têm de pertencer a um domínio verificado."
      />
      {message && <Notice kind="info">{message}</Notice>}
      {error && <Notice kind="erro">{error}</Notice>}
      {isAdmin && (
        <div className="bloco bloco-corpo registo-dominio">
          <form onSubmit={(e) => void add(e)} className="linha fim">
            <label className="campo">
              Novo domínio
              <input
                value={name}
                onChange={(e) => {
                  setName(e.target.value);
                }}
                placeholder="exemplo.pt"
                maxLength={253}
                required
                autoComplete="off"
                spellCheck={false}
              />
            </label>
            <button type="submit">Registar</button>
            <span className="discreto">Depois de registar, publique o TXT indicado e verifique.</span>
          </form>
        </div>
      )}
      <section aria-labelledby="lista-dominios" className="lista-dominios">
        <h2 id="lista-dominios">
          Domínios da organização
          {data && data.length > 0 && (
            <span className="nota">
              {String(verified)} de {String(data.length)} verificados
            </span>
          )}
        </h2>
        {data === null && !error ? (
          <Loading what="os domínios" />
        ) : data?.length === 0 ? (
          <div className="bloco vazio">Sem domínios registados.</div>
        ) : (
          data?.map((d) => (
            <article className={d.status === "verified" ? "bloco dominio" : "bloco dominio pendente"} key={d.id} aria-labelledby={`dominio-${d.id}`}>
              <div className="dominio-topo">
                <h3 className="nome" id={`dominio-${d.id}`}>{d.name}</h3>
                {d.status === "verified" ? (
                  <span className="verificado">verificado</span>
                ) : (
                  <span className="por-verificar">por verificar</span>
                )}
                <span className="espaco" />
                {isAdmin && d.status !== "verified" && (
                  <button type="button" onClick={() => void verify(d.id)}>
                    Verificar
                  </button>
                )}
              </div>
              {d.status === "verified" ? (
                <Facts
                  id={d.id}
                  name={d.name}
                  assets={assets.data}
                  scans={scans.data}
                  schedules={schedules.data}
                  onFindings={() => {
                    onNavigate("achados", { query: d.name });
                  }}
                />
              ) : (
                <>
                <p className="instrucao">
                  Publique este registo na zona DNS do domínio e carregue em Verificar. A propagação pode demorar
                  alguns minutos.
                </p>
                <dl className="zona" aria-label={`Registo TXT a publicar para ${d.name}`}>
                  <dt>Nome</dt>
                  <dd>{d.txt_record_name}</dd>
                  <dd className="copiar">
                    <CopyButton text={d.txt_record_name} label="Copiar nome" />
                  </dd>
                  <dt>Tipo</dt>
                  <dd>TXT</dd>
                  <dd className="copiar" />
                  <dt>Valor</dt>
                  <dd>&quot;{d.txt_record_value}&quot;</dd>
                  <dd className="copiar">
                    <CopyButton text={d.txt_record_value} label="Copiar valor" />
                  </dd>
                </dl>
                </>
              )}
            </article>
          ))
        )}
      </section>
    </section>
  );
}
