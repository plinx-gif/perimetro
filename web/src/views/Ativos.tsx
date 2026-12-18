import { useCallback, useState } from "react";

import { ApiError, api, type Asset, type Criticality, type Organization } from "../api";
import { errorMessage, useLoad } from "./useLoad";

const CRITICIDADES: { id: Criticality; nome: string }[] = [
  { id: "alta", nome: "Alta (sobe uma prioridade)" },
  { id: "normal", nome: "Normal" },
  { id: "baixa", nome: "Baixa (desce uma, exceto KEV)" },
];

interface RowProps {
  asset: Asset;
  canEdit: boolean;
  onSave: (hostname: string, criticidade: Criticality, dono: string) => Promise<void>;
}

function Linha({ asset, canEdit, onSave }: RowProps) {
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
      <td className="mono">{asset.hostname}</td>
      <td className="num">{asset.achados_abertos}</td>
      <td>
        {asset.pior_prioridade ? (
          <span className={`prio prio-${asset.pior_prioridade.toLowerCase()}`}>{asset.pior_prioridade}</span>
        ) : (
          "—"
        )}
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
          asset.dono || "—"
        )}
      </td>
      {canEdit && (
        <td>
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

  return (
    <section aria-labelledby="titulo-ativos">
      <h2 id="titulo-ativos">Ativos</h2>
      <p className="discreto">
        A criticidade ajusta a prioridade dos achados de cada nome: alta sobe uma, baixa desce uma
        (nunca em vulnerabilidades exploradas, KEV). O dono aparece nos achados e nos relatórios.
      </p>
      {message && <p role="status">{message}</p>}
      {(error ?? failure) && (
        <p className="erro" role="alert">
          {error ?? failure}
        </p>
      )}
      <table>
        <thead>
          <tr>
            <th>Nome</th>
            <th className="num">Em aberto</th>
            <th>Pior</th>
            <th>Criticidade</th>
            <th>Dono</th>
            {canEdit && <th>Ações</th>}
          </tr>
        </thead>
        <tbody>
          {data?.map((a) => (
            <Linha key={`${a.hostname}|${a.criticidade}|${a.dono}`} asset={a} canEdit={canEdit} onSave={save} />
          ))}
          {data?.length === 0 && (
            <tr>
              <td colSpan={canEdit ? 6 : 5}>Ainda sem ativos: aparecem depois do primeiro scan.</td>
            </tr>
          )}
        </tbody>
      </table>
    </section>
  );
}
