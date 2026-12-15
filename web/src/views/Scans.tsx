import { useCallback, useState, type SyntheticEvent } from "react";

import { api, parseHostnames, type Organization } from "../api";
import { ScanChanges } from "./ScanChanges";
import { errorMessage, useLoad } from "./useLoad";

interface Props {
  org: Organization;
  onUnauthorized: () => void;
}

const STATUS: Record<string, string> = {
  queued: "em fila",
  running: "a correr",
  done: "concluído",
  failed: "falhou",
};

export function Scans({ org, onUnauthorized }: Props) {
  const loadScans = useCallback(() => api.scans(org.id), [org.id]);
  const loadDomains = useCallback(() => api.domains(org.id), [org.id]);
  const scans = useLoad(loadScans, onUnauthorized);
  const domains = useLoad(loadDomains, onUnauthorized);
  const [domainId, setDomainId] = useState("");
  const [hosts, setHosts] = useState("");
  const [message, setMessage] = useState<string | null>(null);
  const [open, setOpen] = useState<string | null>(null);
  const canScan = org.role === "analyst" || org.role === "admin";
  const verified = domains.data?.filter((d) => d.status === "verified") ?? [];
  const names = new Map(domains.data?.map((d) => [d.id, d.name]));

  const create = async (event: SyntheticEvent) => {
    event.preventDefault();
    const hostnames = parseHostnames(hosts);
    if (domainId === "" || hostnames.length === 0) {
      setMessage("Escolha um domínio verificado e pelo menos um nome.");
      return;
    }
    try {
      await api.createScan(org.id, domainId, hostnames);
      setHosts("");
      setMessage("Scan pedido. O estado atualiza ao recarregar.");
      scans.reload();
    } catch (err) {
      setMessage(errorMessage(err));
    }
  };

  return (
    <section aria-labelledby="titulo-scans">
      <h2 id="titulo-scans">Scans</h2>
      {message && <p role="status">{message}</p>}
      {scans.error && (
        <p className="erro" role="alert">
          {scans.error}
        </p>
      )}
      {canScan && (
        <form onSubmit={(e) => void create(e)} className="coluna">
          <label>
            Domínio verificado{" "}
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
          <label>
            Nomes a analisar (dentro do domínio, um por linha)
            <textarea
              value={hosts}
              onChange={(e) => {
                setHosts(e.target.value);
              }}
              rows={3}
              maxLength={65536}
              spellCheck={false}
            />
          </label>
          <button type="submit">Pedir scan</button>
        </form>
      )}
      <button type="button" onClick={scans.reload}>
        Recarregar
      </button>
      <table>
        <thead>
          <tr>
            <th>Domínio</th>
            <th>Nomes</th>
            <th>Estado</th>
            <th>Passos</th>
            <th>Alterações</th>
          </tr>
        </thead>
        <tbody>
          {scans.data?.map((s) => (
            <tr key={s.id}>
              <td>{names.get(s.domain_id) ?? "—"}</td>
              <td>{s.hostnames.join(", ")}</td>
              <td>
                {STATUS[s.status] ?? s.status}
                {s.reason && <span className="discreto"> ({s.reason})</span>}
              </td>
              <td>{s.steps.map((p) => `${p.tool}: ${p.status}`).join(" · ") || "—"}</td>
              <td>
                {s.status === "done" ? (
                  <button
                    type="button"
                    aria-expanded={open === s.id}
                    onClick={() => {
                      setOpen(open === s.id ? null : s.id);
                    }}
                  >
                    {open === s.id ? "Fechar" : "Ver"}
                  </button>
                ) : (
                  "—"
                )}
              </td>
            </tr>
          ))}
          {scans.data?.length === 0 && (
            <tr>
              <td colSpan={5}>Sem scans.</td>
            </tr>
          )}
        </tbody>
      </table>
      {open && <ScanChanges org={org.id} scan={open} onUnauthorized={onUnauthorized} />}
    </section>
  );
}
