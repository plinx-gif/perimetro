// Componentes de apresentação do painel (ADR 0051). Sem estado de negócio: recebem
// dados já carregados e devolvem marcação com as classes do design system.
import { useState, type ReactNode } from "react";

export const TIERS = [
  { id: "P1", name: "Urgente" },
  { id: "P2", name: "Alta" },
  { id: "P3", name: "Média" },
  { id: "P4", name: "Baixa" },
] as const;

export type TierId = (typeof TIERS)[number]["id"];

export function isTier(value: string): value is TierId {
  return TIERS.some((t) => t.id === value);
}

/** Cabeçalho de página: contexto, título, descrição e ações à direita. */
export function PageHeader({
  id,
  context,
  title,
  description,
  actions,
}: {
  id: string;
  context?: ReactNode;
  title: string;
  description?: ReactNode;
  actions?: ReactNode;
}) {
  return (
    <header className="pagina-topo">
      <div className="titulos">
        {context && <span className="contexto-pagina">{context}</span>}
        <h1 id={id}>{title}</h1>
        {description && <p className="descricao">{description}</p>}
      </div>
      {actions && <div className="acoes">{actions}</div>}
    </header>
  );
}

/** Tabela que desliza na horizontal dentro do bloco, em vez de alargar a página. */
export function TableScroll({
  label,
  children,
  className,
}: {
  label: string;
  children: ReactNode;
  className?: string;
}) {
  return (
    // Em ecrãs estreitos a tabela desliza dentro do bloco: tem de receber foco para o teclado a deslizar.
    <div className={className ? `tabela ${className}` : "tabela"} role="region" aria-label={label} tabIndex={0}>
      {children}
    </div>
  );
}

/** Bloco de dados com título; o corpo decide o próprio espaçamento. */
export function Block({
  title,
  note,
  aside,
  children,
  className,
  labelId,
}: {
  title: string;
  note?: ReactNode;
  aside?: ReactNode;
  children: ReactNode;
  className?: string;
  labelId?: string;
}) {
  return (
    <section className={`bloco${className ? ` ${className}` : ""}`} aria-labelledby={labelId}>
      <div className="bloco-topo">
        <h2 id={labelId}>{title}</h2>
        {note && <span className="nota">{note}</span>}
        {aside && (
          <>
            <span className="espaco" />
            {aside}
          </>
        )}
      </div>
      {children}
    </section>
  );
}

/** Prioridade: quadrado de cor e texto P1 a P4 (a cor nunca vai sozinha). */
export function Prio({ tier }: { tier: string }) {
  return <span className={`prio prio-${tier.toLowerCase()}`}>{tier}</span>;
}

/** Barra segmentada em SVG: larguras por atributos (a CSP proíbe estilos inline). */
export function DistBar({ counts, label }: { counts: { id: string; n: number }[]; label: string }) {
  const total = counts.reduce((sum, c) => sum + c.n, 0);
  const parts = counts.filter((c) => c.n > 0);
  const gap = 0.4;
  const usable = 100 - gap * Math.max(parts.length - 1, 0);
  const rects = parts.map((c, i) => {
    const before = parts.slice(0, i).reduce((sum, p) => sum + p.n, 0);
    return { id: c.id, x: (usable * before) / total + gap * i, width: (usable * c.n) / total };
  });
  return (
    <svg className="barra" viewBox="0 0 100 10" preserveAspectRatio="none" role="img" aria-label={label}>
      {rects.map((r) => (
        <rect key={r.id} className={`fundo-${r.id.toLowerCase()}`} x={r.x} y={0} width={r.width} height={10} />
      ))}
    </svg>
  );
}

/** Barra por prioridades à escala de um máximo comum, para comparar linhas de uma tabela. */
export function StackBar({ counts, max }: { counts: { id: string; n: number }[]; max: number }) {
  const parts = counts.filter((c) => c.n > 0);
  return (
    <svg viewBox="0 0 100 8" preserveAspectRatio="none" aria-hidden="true" focusable="false">
      <rect className="fundo-vazio" x={0} y={0} width={100} height={8} />
      {parts.map((c, i) => {
        const before = parts.slice(0, i).reduce((sum, p) => sum + p.n, 0);
        return (
          <rect
            key={c.id}
            className={`fundo-${c.id.toLowerCase()}`}
            x={(100 * before) / max}
            y={0}
            width={Math.max((100 * c.n) / max - 0.6, 0.6)}
            height={8}
          />
        );
      })}
    </svg>
  );
}

/** Barra horizontal simples (decorativa: o valor está sempre escrito ao lado). */
export function Meter({ value, max, tone }: { value: number; max: number; tone: string }) {
  const width = max > 0 ? Math.max((100 * value) / max, value > 0 ? 1.5 : 0) : 0;
  return (
    <svg viewBox="0 0 100 8" preserveAspectRatio="none" aria-hidden="true" focusable="false">
      <rect className="fundo-vazio" x={0} y={0} width={100} height={8} />
      {width > 0 && <rect className={`fundo-${tone}`} x={0} y={0} width={width} height={8} />}
    </svg>
  );
}

/** Mensagem de estado (sucesso/informação) ou de erro. */
export function Notice({ kind, children }: { kind: "info" | "erro"; children: ReactNode }) {
  if (kind === "erro") {
    return (
      <p className="aviso erro" role="alert">
        <span>{children}</span>
      </p>
    );
  }
  return (
    <p className="aviso" role="status">
      {children}
    </p>
  );
}

export function Loading({ what }: { what: string }) {
  return (
    <p className="a-carregar" role="status">
      A carregar {what}…
    </p>
  );
}

/** Botão de copiar para a área de transferência, com confirmação no próprio botão. */
export function CopyButton({ text, label = "Copiar" }: { text: string; label?: string }) {
  const [copied, setCopied] = useState(false);
  return (
    <button
      type="button"
      className="texto"
      onClick={() => {
        navigator.clipboard.writeText(text).then(
          () => {
            setCopied(true);
          },
          () => {
            setCopied(false);
          },
        );
      }}
    >
      {copied ? "Copiado" : label}
    </button>
  );
}

const dia = new Intl.DateTimeFormat("pt-PT", { day: "numeric", month: "short", timeZone: "UTC" });
const diaHora = new Intl.DateTimeFormat("pt-PT", {
  day: "numeric",
  month: "short",
  hour: "2-digit",
  minute: "2-digit",
});

export function shortDay(iso: string): string {
  return dia.format(new Date(iso));
}

const diaAno = new Intl.DateTimeFormat("pt-PT", {
  day: "numeric",
  month: "short",
  year: "numeric",
  timeZone: "UTC",
});

export function longDay(iso: string): string {
  return diaAno.format(new Date(iso));
}

/** Nome do ativo com a porta, quando a há. */
export function where(f: { hostname: string; port: number | null }): string {
  return f.port === null ? f.hostname : `${f.hostname}:${String(f.port)}`;
}

export function dayTime(iso: string): string {
  return diaHora.format(new Date(iso));
}

export const decimal = new Intl.NumberFormat("pt-PT", {
  minimumFractionDigits: 1,
  maximumFractionDigits: 1,
});

export function plural(n: number, one: string, many: string): string {
  return `${String(n)} ${n === 1 ? one : many}`;
}
