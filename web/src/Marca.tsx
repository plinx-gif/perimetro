// Marca do Perímetro (ADR 0032): um quadrado aberto num canto (o perímetro) e um ponto
// do lado de fora (o que ficou exposto). Desenhada com os mesmos retângulos do PDF.
export function Marca() {
  return (
    <span className="marca">
      <svg viewBox="0 -1.5 11.5 11.5" aria-hidden="true" focusable="false">
        <rect x="0" y="0" width="1.4" height="10" fill="currentColor" />
        <rect x="0" y="8.6" width="10" height="1.4" fill="currentColor" />
        <rect x="8.6" y="4.5" width="1.4" height="5.5" fill="currentColor" />
        <rect x="0" y="0" width="5.5" height="1.4" fill="currentColor" />
        <rect className="ponto" x="8.2" y="-1.2" width="3" height="3" />
      </svg>
      <span>Perímetro</span>
    </span>
  );
}
