import { useCallback, useState, type SyntheticEvent } from "react";

import { api, type AlertChannel, type AlertKind, type Organization, type Tier } from "../api";
import { TableScroll, Block, CopyButton, Loading, Notice, PageHeader, Prio, TIERS as PRIORITIES } from "../ui";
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

/** Quem é avisado em cada prioridade: mostra de imediato as prioridades sem ninguém. */
function Encaminhamento({ channels }: { channels: AlertChannel[] }) {
  return (
    <dl className="encaminhamento" aria-label="Quem é avisado em cada prioridade">
      {PRIORITIES.map((p) => {
        const told = channels.filter((c) => c.enabled && p.id <= c.min_tier);
        const emails = told.filter((c) => c.kind === "email").length;
        const hooks = told.length - emails;
        return (
          <div key={p.id} className={told.length === 0 ? "ninguem" : undefined}>
            <dt>
              <Prio tier={p.id} /> <span className="nome">{p.name}</span>
            </dt>
            <dd>
              {told.length === 0 ? (
                "ninguém é avisado"
              ) : (
                <>
                  <strong>{told.length}</strong> {told.length === 1 ? "canal" : "canais"}
                  <span className="sub">
                    {[hooks > 0 ? `${String(hooks)} webhook` : "", emails > 0 ? `${String(emails)} email` : ""]
                      .filter(Boolean)
                      .join(" · ")}
                  </span>
                </>
              )}
            </dd>
          </div>
        );
      })}
    </dl>
  );
}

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
      <PageHeader
        id="titulo-alertas"
        context="Configuração"
        title="Alertas"
        description={
          <>
            Quando um scan encontra achados novos ou reabertos, o Perímetro avisa estes canais.
            Os webhooks levam a assinatura HMAC-SHA256 no cabeçalho <code>X-Perimetro-Assinatura</code>.
          </>
        }
      />
      {message && <Notice kind="info">{message}</Notice>}
      {secret && (
        <div className="segredo">
          <strong>Segredo do webhook: mostrado só agora.</strong>
          <code data-testid="segredo">{secret}</code>
          <p className="linha">
            <CopyButton text={secret} label="Copiar segredo" />
            <span className="discreto">Guarde-o no recetor para validar a assinatura.</span>
          </p>
        </div>
      )}
      {error && <Notice kind="erro">{error}</Notice>}
      {data && <Encaminhamento channels={data} />}
      <div className="grelha-operacao">
        <Block title="Canais">
          {data === null && !error ? (
            <Loading what="os canais" />
          ) : (
            <TableScroll label="Canais de alerta">
              <table className="t-canais">
                <thead>
                  <tr>
                    <th>Destino</th>
                    <th>Prioridades</th>
                    <th>Último envio</th>
                    <th>
                      <span className="sr">Ação</span>
                    </th>
                  </tr>
                </thead>
                <tbody>
                  {data?.map((c) => (
                    <tr key={c.id}>
                      <td>
                        <span className="linha-ident quebra">{c.target}</span>
                        <span className="sub">{c.kind === "webhook" ? "Webhook" : "Email"}</span>
                      </td>
                      <td>{TIERS.find((t) => t.value === c.min_tier)?.label ?? c.min_tier}</td>
                      <td>
                        <span className={c.last_status === "falhou" ? "erro" : undefined}>
                          {c.last_status ? (STATUS[c.last_status] ?? c.last_status) : "nenhum"}
                        </span>
                        {c.last_error ? <span className="sub">({c.last_error})</span> : null}
                      </td>
                      <td className="acoes">
                        <button type="button" className="texto perigo" onClick={() => void remove(c.id)}>
                          Remover
                        </button>
                      </td>
                    </tr>
                  ))}
                  {data?.length === 0 && (
                    <tr>
                      <td colSpan={4}>
                        <div className="vazio">Ainda não há canais de alerta.</div>
                      </td>
                    </tr>
                  )}
                </tbody>
              </table>
            </TableScroll>
          )}
        </Block>
        <div className="comandos">
          <Block title="Novo canal">
            <form onSubmit={(e) => void add(e)} className="formulario bloco-corpo">
              <label className="campo">
                Tipo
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
              <label className="campo">
                Destino
                <input
                  value={target}
                  onChange={(e) => {
                    setTarget(e.target.value);
                  }}
                  placeholder={kind === "webhook" ? "https://hooks.exemplo.pt/…" : "seguranca@exemplo.pt"}
                  maxLength={512}
                  required
                  autoComplete="off"
                  spellCheck={false}
                />
              </label>
              <label className="campo">
                Prioridades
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
              <div>
                <button type="submit">Adicionar</button>
              </div>
            </form>
          </Block>
        </div>
      </div>
    </section>
  );
}
