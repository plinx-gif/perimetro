// Peças partilhadas pela lista e pelo painel de análise dos achados.
import { type SyntheticEvent, useState } from "react";

import type { Correction, DecisionKind, Finding, Retest } from "../api";
import { CopyButton } from "../ui";

const ABERTOS = new Set(["aberto", "reaberto"]);

export function isOpen(f: Finding): boolean {
  return ABERTOS.has(f.status);
}

const dia = new Intl.DateTimeFormat("pt-PT", { day: "numeric", month: "short", timeZone: "UTC" });

/** Prazo em texto: a data, e quantos dias de atraso quando já passou. */
export function prazoTexto(f: Finding, agora: number): string {
  if (f.prazo === null) {
    return "—";
  }
  const limite = new Date(f.prazo);
  if (!f.prazo_ultrapassado) {
    return `até ${dia.format(limite)}`;
  }
  const dias = Math.max(1, Math.floor((agora - limite.getTime()) / 86_400_000));
  return `${String(dias)} ${dias === 1 ? "dia" : "dias"} de atraso`;
}

const diaAno = new Intl.DateTimeFormat("pt-PT", {
  day: "numeric",
  month: "short",
  year: "numeric",
  timeZone: "UTC",
});

/** Data ISO (aaaa-mm-dd) a N dias de hoje, para os limites do campo de prazo. */
export function isoDate(agora: number, dias: number): string {
  return new Date(agora + dias * 86_400_000).toISOString().slice(0, 10);
}

/** Porque é que a prioridade difere da do motor (criticidade do ativo, ADR 0045). */
export function contexto(f: Finding): string | null {
  if (f.tier_base === undefined || f.tier_base === f.tier) {
    return null;
  }
  const subiu = f.tier < f.tier_base;
  return `${subiu ? "Subiu" : "Desceu"} de ${f.tier_base}: ativo de criticidade ${f.criticidade ?? "?"}`;
}

/** Decisão em vigor em texto curto: tipo, prazo e quem aprovou. */
export function decisaoTexto(f: Finding): string | null {
  const d = f.decisao;
  if (!d) {
    return null;
  }
  const prazo = d.expira_em === null ? "" : ` até ${diaAno.format(new Date(d.expira_em))}`;
  const quem = d.decidido_por === null ? "" : ` · ${d.decidido_por}`;
  return `${d.tipo === "risco_aceite" ? "aceite" : "falso positivo"}${prazo}${quem}`;
}

export const RESULTADO: Record<Retest["resultado"], string> = {
  em_curso: "re-teste em curso",
  corrigido: "re-teste: corrigido",
  continua: "re-teste: continua",
  inconclusivo: "re-teste inconclusivo",
};

const PLATAFORMA: Record<Correction["receitas"][number]["plataforma"], string> = {
  caddy: "Caddy",
  nginx: "nginx",
  apache: "Apache",
  dns: "DNS (zona)",
  geral: "Passos",
};

export const ESTADO: Record<string, string> = {
  aberto: "aberto",
  reaberto: "reaberto",
  corrigido: "corrigido",
  risco_aceite: "risco aceite",
  falso_positivo: "falso positivo",
};

/** A correção pronta: o que fazer e a configuração por servidor, para copiar. */
export function Correcao({ correction }: { correction: Correction | null }) {
  if (!correction) {
    return <p>Ainda não há receita para este achado. A evidência está no relatório técnico (PDF).</p>;
  }
  return (
    <div className="correcao">
      <h4>{correction.titulo}</h4>
      {correction.receitas.map((r) => (
        <div className="receita" key={r.plataforma}>
          <p className="linha">
            <strong>{PLATAFORMA[r.plataforma]}</strong>
            <span className="tipo">{r.comando ? "comandos" : r.plataforma === "geral" ? "" : "configuração"}</span>
            <span className="espaco" />
            {r.plataforma !== "geral" && <CopyButton text={r.texto} />}
          </p>
          {r.plataforma === "geral" ? (
            <p className="passos-texto">{r.texto}</p>
          ) : (
            <pre tabIndex={0} aria-label={`Configuração para ${PLATAFORMA[r.plataforma]}`}>
              {r.texto}
            </pre>
          )}
        </div>
      ))}
      {correction.nota && <p className="nota-final">{correction.nota}</p>}
    </div>
  );
}

interface DecisionFormProps {
  finding: Finding;
  agora: number;
  onSubmit: (tipo: DecisionKind, justificacao: string, expiraEm: string | null) => Promise<void>;
  onCancel: () => void;
}

/** Aceitar o risco (com prazo, até 1 ano) ou marcar falso positivo, sempre com justificação. */
export function DecisionForm({ finding, agora, onSubmit, onCancel }: DecisionFormProps) {
  const [tipo, setTipo] = useState<DecisionKind>("risco_aceite");
  const [justificacao, setJustificacao] = useState("");
  const [expira, setExpira] = useState(() => isoDate(agora, 90));
  const [busy, setBusy] = useState(false);

  async function submit(e: SyntheticEvent) {
    e.preventDefault();
    setBusy(true);
    try {
      await onSubmit(tipo, justificacao.trim(), tipo === "risco_aceite" ? expira : null);
    } finally {
      setBusy(false);
    }
  }

  return (
    <form className="decisao" onSubmit={(e) => void submit(e)} aria-label={`Decisão sobre ${finding.cve ?? finding.rule ?? "achado"}`}>
      <fieldset className="linha">
        <legend>Decisão</legend>
        <label>
          <input type="radio" name="tipo" checked={tipo === "risco_aceite"} onChange={() => { setTipo("risco_aceite"); }} />
          Aceitar o risco
        </label>
        <label>
          <input type="radio" name="tipo" checked={tipo === "falso_positivo"} onChange={() => { setTipo("falso_positivo"); }} />
          Falso positivo
        </label>
        {tipo === "risco_aceite" && (
          <label className="linha">
            Volta a abrir em
            <input
              type="date"
              required
              min={isoDate(agora, 1)}
              max={isoDate(agora, 365)}
              value={expira}
              onChange={(e) => { setExpira(e.target.value); }}
            />
          </label>
        )}
      </fieldset>
      <label className="campo">
        Justificação (fica no registo de auditoria)
        <textarea
          required
          minLength={10}
          maxLength={2000}
          rows={3}
          value={justificacao}
          onChange={(e) => { setJustificacao(e.target.value); }}
        />
      </label>
      <div className="linha">
        <button type="submit" disabled={busy || justificacao.trim().length < 10}>
          Registar decisão
        </button>
        <button type="button" className="texto" onClick={onCancel}>
          Cancelar
        </button>
      </div>
    </form>
  );
}

/** Quão certa é a deteção, em palavras (os valores são os do motor de priorização). */
export function confiancaTexto(confidence: string): string {
  const texts: Record<string, string> = {
    potencial: "por confirmar",
    detetado: "versão identificada",
    validado: "validado com prova",
  };
  return texts[confidence] ?? confidence;
}
