import { useCallback, useEffect, useState, type SyntheticEvent } from "react";

import { api, exportUrls, parseHostnames, type Domain, type Organization, type Scan } from "../api";
import { CopyButton, Notice, PageHeader } from "../ui";
import { errorMessage, useLoad } from "./useLoad";

interface Props {
  org: Organization;
  onUnauthorized: () => void;
  onDone: () => void;
}

/** Passo em que a organização está, deduzido dos domínios e dos scans (ADR 0044). */
export type Step = "dominio" | "txt" | "scan" | "a-correr" | "relatorio";

export function currentStep(domains: Domain[], scans: Scan[]): Step {
  if (domains.length === 0) return "dominio";
  if (!domains.some((d) => d.status === "verified")) return "txt";
  if (scans.some((s) => s.status === "done")) return "relatorio";
  if (scans.some((s) => s.status === "queued" || s.status === "running")) return "a-correr";
  return "scan";
}

const ORDER: Step[] = ["dominio", "txt", "scan", "a-correr", "relatorio"];
const LABEL: Record<Step, string> = {
  dominio: "Registar o domínio",
  txt: "Provar que o domínio é seu",
  scan: "Pedir o primeiro scan",
  "a-correr": "Esperar pelo scan",
  relatorio: "Ler o relatório",
};
const POLL_MS = 15_000;
const MAX_POLLS = 40; // 10 minutos com a página aberta

/** Assistente do primeiro scan: do domínio ao relatório executivo, sem sair da página. */
export function PrimeiroScan({ org, onUnauthorized, onDone }: Props) {
  const loadDomains = useCallback(() => api.domains(org.id), [org.id]);
  const loadScans = useCallback(() => api.scans(org.id), [org.id]);
  const domains = useLoad(loadDomains, onUnauthorized);
  const scans = useLoad(loadScans, onUnauthorized);
  const [name, setName] = useState("");
  const [hosts, setHosts] = useState("");
  const [message, setMessage] = useState<string | null>(null);
  const [polls, setPolls] = useState(0);
  const isAdmin = org.role === "admin";
  const canScan = org.role === "analyst" || isAdmin;

  const step =
    domains.data && scans.data ? currentStep(domains.data, scans.data) : null;
  const pending = domains.data?.find((d) => d.status !== "verified");
  const verified = domains.data?.find((d) => d.status === "verified");
  const lastFailed = scans.data?.[0]?.status === "failed" ? scans.data[0] : undefined;

  // Enquanto o TXT propaga ou o scan corre, a página atualiza-se sozinha (com limite).
  const reloadDomains = domains.reload;
  const reloadScans = scans.reload;
  useEffect(() => {
    if ((step !== "txt" && step !== "a-correr") || polls >= MAX_POLLS) return;
    const timer = window.setTimeout(() => {
      setPolls((n) => n + 1);
      if (step === "txt" && pending && isAdmin) {
        api
          .verifyDomain(org.id, pending.id)
          .then(reloadDomains)
          .catch(() => undefined);
      } else {
        reloadScans();
      }
    }, POLL_MS);
    return () => {
      window.clearTimeout(timer);
    };
  }, [step, polls, pending, isAdmin, org.id, reloadDomains, reloadScans]);

  const addDomain = async (event: SyntheticEvent) => {
    event.preventDefault();
    try {
      const created = await api.addDomain(org.id, name.trim());
      setHosts(`${created.name}\nwww.${created.name}`);
      setMessage(null);
      domains.reload();
    } catch (err) {
      setMessage(errorMessage(err));
    }
  };

  const verifyNow = async (id: string) => {
    try {
      const result = await api.verifyDomain(org.id, id);
      setMessage(
        result.status === "verified"
          ? "Domínio verificado."
          : "Ainda não encontrámos o registo. O DNS pode demorar alguns minutos.",
      );
      domains.reload();
    } catch (err) {
      setMessage(errorMessage(err));
    }
  };

  const startScan = async (event: SyntheticEvent) => {
    event.preventDefault();
    if (!verified) return;
    const names = parseHostnames(hosts || `${verified.name}\nwww.${verified.name}`);
    try {
      await api.createScan(org.id, verified.id, names);
      setPolls(0);
      setMessage(null);
      scans.reload();
    } catch (err) {
      setMessage(errorMessage(err));
    }
  };

  const error = domains.error ?? scans.error;
  const urls = exportUrls(org.id);
  return (
    <section aria-labelledby="titulo-inicio" className="assistente">
      <PageHeader
        id="titulo-inicio"
        context="Começar"
        title="Primeiro scan"
        description="Do domínio ao primeiro relatório em cinco passos. O Perímetro só analisa o que a organização provar que é seu."
      />
      <ol className="passos" aria-label="Passos">
        {ORDER.map((s) => (
          <li
            key={s}
            aria-current={s === step ? "step" : undefined}
            className={step && ORDER.indexOf(s) < ORDER.indexOf(step) ? "feito" : ""}
          >
            {LABEL[s]}
          </li>
        ))}
      </ol>
      {message && <Notice kind="info">{message}</Notice>}
      {error && <Notice kind="erro">{error}</Notice>}
      <div className="bloco">
        <div className="bloco-corpo">

      {step === "dominio" &&
        (isAdmin ? (
          <form onSubmit={(e) => void addDomain(e)} className="linha fim">
            <label className="campo">
              Domínio da organização{" "}
              <input
                value={name}
                onChange={(e) => {
                  setName(e.target.value);
                }}
                placeholder="empresa.pt"
                maxLength={253}
                required
                autoComplete="off"
                spellCheck={false}
              />
            </label>
            <button type="submit" className="principal">
              Continuar
            </button>
          </form>
        ) : (
          <p>Um administrador tem de registar o domínio da organização.</p>
        ))}

      {step === "txt" && pending && (
        <div>
          <p>
            Publique este registo no DNS do domínio (no painel do seu fornecedor de DNS). Só
            analisamos domínios cuja posse está provada.
          </p>
          <dl className="zona">
            <dt>Nome</dt>
            <dd>{pending.txt_record_name}</dd>
            <dd className="copiar">
              <CopyButton text={pending.txt_record_name} label="Copiar nome" />
            </dd>
            <dt>Tipo</dt>
            <dd>TXT</dd>
            <dd className="copiar" />
            <dt>Valor</dt>
            <dd>{pending.txt_record_value}</dd>
            <dd className="copiar">
              <CopyButton text={pending.txt_record_value} label="Copiar valor" />
            </dd>
          </dl>
          {isAdmin && (
            <button type="button" onClick={() => void verifyNow(pending.id)}>
              Verificar agora
            </button>
          )}
          <p className="discreto">
            {polls < MAX_POLLS
              ? "Esta página verifica sozinha de 15 em 15 segundos."
              : "Parámos de verificar sozinhos. Use o botão quando o registo estiver publicado."}
          </p>
        </div>
      )}

      {step === "scan" && verified && lastFailed && (
        <p className="erro" role="alert">
          O último scan falhou: {lastFailed.reason || "sem motivo registado"}.
        </p>
      )}
      {step === "scan" && verified && (
        canScan ? (
          <form onSubmit={(e) => void startScan(e)} className="formulario">
            <label className="campo">
              Nomes a analisar (um por linha), dentro de {verified.name}
              <textarea
                rows={4}
                value={hosts || `${verified.name}\nwww.${verified.name}`}
                onChange={(e) => {
                  setHosts(e.target.value);
                }}
                spellCheck={false}
              />
            </label>
            <div>
              <button type="submit" className="principal">
                Começar o scan
              </button>
            </div>
          </form>
        ) : (
          <p>Peça a um analista ou administrador para começar o primeiro scan.</p>
        )
      )}

      {step === "a-correr" && (
        <p>
          O scan está a correr. Costuma demorar entre 5 e 20 minutos, conforme o número de
          nomes e de serviços. Pode fechar esta página: o resultado fica guardado.
        </p>
      )}

      {step === "relatorio" && (
        <div>
          <p>O primeiro scan terminou.</p>
          <p className="linha">
            <a className="botao principal" href={urls.executive}>
              Relatório executivo (PDF)
            </a>
            <button type="button" onClick={onDone}>
              Ver os achados
            </button>
          </p>
        </div>
      )}
        </div>
      </div>
    </section>
  );
}
