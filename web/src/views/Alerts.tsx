import { useCallback, useState, type SyntheticEvent } from "react";

import { api, type AlertKind, type Organization, type Tier } from "../api";
import { errorMessage, useLoad } from "./useLoad";

interface Props {
  org: Organization;
  onUnauthorized: () => void;
}

const TIERS: { value: Tier; label: string }[] = [
  { value: "P1", label: "Só P1" },
  { value: "P2", label: "P1 e P2" },
  { value: "P3", label: "P1 a P3" },
  { value: "P4", label: "Todos" },
];

const STATUS: Record<string, string> = {
  pendente: "a tentar de novo",
  enviado: "enviado",
  falhou: "falhou",
};

/** Canais de alerta (só administradores). O segredo de um webhook aparece uma vez. */
export function Alerts({ org, onUnauthorized }: Props) {
  const load = useCallback(() => api.alerts(org.id), [org.id]);
  const { data, error, reload } = useLoad(load, onUnauthorized);
  const [kind, setKind] = useState<AlertKind>("webhook");
  const [target, setTarget] = useState("");
  const [tier, setTier] = useState<Tier>("P2");
  const [message, setMessage] = useState<string | null>(null);
  const [secret, setSecret] = useState<string | null>(null);

  const add = async (event: SyntheticEvent) => {
    event.preventDefault();
    setSecret(null);
    try {
      const created = await api.createAlert(org.id, kind, target.trim(), tier);
      setTarget("");
      setSecret(created.segredo);
      setMessage(
        created.segredo
          ? "Webhook criado. Guarde o segredo agora: não volta a ser mostrado."
          : "Canal de email criado.",
      );
      reload();
    } catch (err) {
      setMessage(errorMessage(err));
    }
  };

  const remove = async (id: string) => {
    try {
      await api.deleteAlert(org.id, id);
      setMessage("Canal removido.");
      reload();
    } catch (err) {
      setMessage(errorMessage(err));
    }
  };

  return (
    <section aria-labelledby="titulo-alertas">
      <h2 id="titulo-alertas">Alertas</h2>
      <p className="discreto">
        Quando um scan encontra achados novos ou reabertos, o Perímetro avisa
        estes canais. Os webhooks levam a assinatura HMAC-SHA256 no cabeçalho
        X-Perimetro-Assinatura.
      </p>
      {message && <p role="status">{message}</p>}
      {secret && (
        <p>
          Segredo do webhook: <code data-testid="segredo">{secret}</code>
        </p>
      )}
      {error && (
        <p className="erro" role="alert">
          {error}
        </p>
      )}
      <form onSubmit={(e) => void add(e)} className="linha">
        <label>
          Tipo{" "}
          <select
            value={kind}
            onChange={(e) => {
              setKind(e.target.value === "email" ? "email" : "webhook");
            }}
          >
            <option value="webhook">Webhook</option>
            <option value="email">Email</option>
          </select>
        </label>
        <label>
          Destino{" "}
          <input
            value={target}
            onChange={(e) => {
              setTarget(e.target.value);
            }}
            placeholder={
              kind === "webhook"
                ? "https://hooks.exemplo.pt/…"
                : "seguranca@exemplo.pt"
            }
            maxLength={512}
            required
            autoComplete="off"
            spellCheck={false}
          />
        </label>
        <label>
          Prioridades{" "}
          <select
            value={tier}
            onChange={(e) => {
              const found = TIERS.find((t) => t.value === e.target.value);
              if (found) setTier(found.value);
            }}
          >
            {TIERS.map((t) => (
              <option key={t.value} value={t.value}>
                {t.label}
              </option>
            ))}
          </select>
        </label>
        <button type="submit">Adicionar</button>
      </form>
      <table>
        <thead>
          <tr>
            <th>Tipo</th>
            <th>Destino</th>
            <th>Prioridades</th>
            <th>Último envio</th>
            <th />
          </tr>
        </thead>
        <tbody>
          {data?.map((c) => (
            <tr key={c.id}>
              <td>{c.kind === "webhook" ? "Webhook" : "Email"}</td>
              <td className="quebra">{c.target}</td>
              <td>
                {TIERS.find((t) => t.value === c.min_tier)?.label ?? c.min_tier}
              </td>
              <td>
                {c.last_status
                  ? (STATUS[c.last_status] ?? c.last_status)
                  : "nenhum"}
                {c.last_error ? (
                  <span className="discreto"> ({c.last_error})</span>
                ) : null}
              </td>
              <td>
                <button type="button" onClick={() => void remove(c.id)}>
                  Remover
                </button>
              </td>
            </tr>
          ))}
          {data?.length === 0 && (
            <tr>
              <td colSpan={5}>Ainda não há canais de alerta.</td>
            </tr>
          )}
        </tbody>
      </table>
    </section>
  );
}
