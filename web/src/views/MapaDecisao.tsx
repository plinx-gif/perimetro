import type { Finding } from "../api";
import { decimal, plural, where } from "../ui";

const W = 400;
const H = 270;
const LEFT = 34;
const RIGHT = 10;
const TOP = 12;
const BOTTOM = 40;
// EPSS em escala logarítmica: quase todas as CVE estão abaixo de 10 %.
const MIN_EPSS = 0.001;

function x(epss: number): number {
  const v = Math.log10(Math.max(epss, MIN_EPSS) / MIN_EPSS) / 3;
  return LEFT + v * (W - LEFT - RIGHT);
}
function y(cvss: number): number {
  return TOP + (1 - cvss / 10) * (H - TOP - BOTTOM);
}

/** CVE em aberto por probabilidade de exploração e gravidade, com os limites do motor. */
export function MapaDecisao({ open, onOpen }: { open: Finding[]; onOpen: (id: string) => void }) {
  const cves = open.filter((f) => f.cve !== null);
  const points = cves.filter(
    (f): f is Finding & { epss: number; cvss: number } => typeof f.epss === "number" && typeof f.cvss === "number",
  );
  if (points.length === 0) {
    return (
      <div className="vazio">
        <strong>Sem CVE com EPSS e CVSS.</strong>
        {cves.length > 0
          ? "As CVE em aberto ainda não têm estes sinais."
          : "Os achados em aberto são de configuração, não de CVE."}
      </div>
    );
  }
  const kev = points.filter((f) => f.kev).length;
  const likely = points.filter((f) => f.epss >= 0.1).length;
  // Os KEV desenham-se por último, para ficarem por cima.
  const ordered = [...points].sort((a, b) => Number(a.kev ?? false) - Number(b.kev ?? false));
  return (
    <figure className="mapa">
      <svg
        viewBox={`0 0 ${String(W)} ${String(H)}`}
        role="img"
        aria-label={`${plural(points.length, "CVE", "CVE")} por EPSS e CVSS: ${String(likely)} com EPSS de 10 % ou mais, ${String(kev)} no KEV. A lista completa está em Achados.`}
      >
        <rect className="zona-p2" x={x(0.1)} y={TOP} width={x(1) - x(0.1)} height={y(0) - TOP} />
        {[0, 2.5, 5, 7.5, 10].map((v) => (
          <line key={v} className="grelha" x1={LEFT} x2={W - RIGHT} y1={y(v)} y2={y(v)} />
        ))}
        {[0, 5, 10].map((v) => (
          <text key={v} x={LEFT - 6} y={y(v) + 4} textAnchor="end">
            {v}
          </text>
        ))}
        <line className="limite" x1={LEFT} x2={x(0.1)} y1={y(7)} y2={y(7)} />
        <line className="limite" x1={x(0.1)} x2={x(0.1)} y1={TOP} y2={y(0)} />
        <text className="forte" x={x(0.1) + 6} y={y(0) - 8}>
          EPSS ≥ 10 %
        </text>
        <text className="forte" x={LEFT + 6} y={y(7) + 15}>
          CVSS ≥ 7
        </text>
        {[0.001, 0.01, 0.1, 1].map((v) => (
          <text key={v} x={x(v)} y={H - BOTTOM + 16} textAnchor={v === 0.001 ? "start" : v === 1 ? "end" : "middle"}>
            {v === 0.001 ? "≤ 0,1 %" : `${String(v * 100)} %`}
          </text>
        ))}
        <text x={(LEFT + W - RIGHT) / 2} y={H - 4} textAnchor="middle">
          EPSS, probabilidade de exploração em 30 dias
        </text>
        {ordered.map((f) => (
          // Atalho para o rato; com o teclado, os mesmos achados abrem-se na fila e na lista.
          <g
            key={f.id}
            className={f.kev ? "ponto kev-sim" : "ponto"}
            onClick={() => {
              onOpen(f.id);
            }}
          >
            <title>{`${f.cve ?? ""} em ${where(f)}: EPSS ${decimal.format(f.epss * 100)} %, CVSS ${decimal.format(f.cvss)}${f.kev ? ", KEV" : ""}`}</title>
            <circle className="alvo" cx={x(f.epss)} cy={y(f.cvss)} r={12} />
            {f.kev ? (
              <rect x={x(f.epss) - 5} y={y(f.cvss) - 5} width={10} height={10} />
            ) : (
              <circle cx={x(f.epss)} cy={y(f.cvss)} r={4.5} />
            )}
          </g>
        ))}
      </svg>
      <figcaption>
        <span className="chave-kev">KEV, sempre P1</span>
        <span className="chave-cve">outras CVE</span>
        {cves.length > points.length && (
          <span>{plural(cves.length - points.length, "CVE sem estes sinais", "CVE sem estes sinais")}</span>
        )}
      </figcaption>
    </figure>
  );
}
