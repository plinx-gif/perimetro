// Pré-visualização do painel com dados FICTÍCIOS, só para rever o design localmente.
// Não faz parte da imagem nem do build: serve web/dist e responde à API com dados
// gerados aqui. Uso: (cd web && npm run build) && node tools/painel-preview/servidor.mjs
// ou, dentro de web/, npm run demo. Abrir http://127.0.0.1:8787/?volume=normal
// (também: vazio, primeiro, grande).
import { createServer } from "node:http";
import { readFile } from "node:fs/promises";
import { extname, join, normalize } from "node:path";
import { fileURLToPath } from "node:url";

const DIST = fileURLToPath(new URL("../../web/dist/", import.meta.url));
const PORT = Number(process.env.PORT ?? 8787);
const ORG = "0b9c2f9e-6a4b-4c51-9a8f-1f2e3d4c5b6a";
const DOM = "0b9c2f9e-6a4b-4c51-9a8f-00000000d001";
const DOM2 = "0b9c2f9e-6a4b-4c51-9a8f-00000000d002";
// Datas relativas ao dia de hoje, para os prazos baterem certo com o relógio do browser.
const NOW = Date.now();
const day = 86_400_000;
const iso = (t) => new Date(t).toISOString();
const id = (n) => `0b9c2f9e-6a4b-4c51-9a8f-${String(n).padStart(12, "0")}`;

const BASE = [
  ["P1", 97.5, "CVE-2024-3400", null, "vpn.exemplo.pt", 443, "Equipa de rede", true, 0.943, 10.0],
  ["P1", 93.1, "CVE-2023-4966", null, "acesso.exemplo.pt", 443, "Equipa de rede", true, 0.971, 9.4],
  ["P1", 88.0, null, "git-config", "www.exemplo.pt", 443, "Loja online", false, null, null],
  ["P2", 81.2, "CVE-2024-6387", null, "ssh.exemplo.pt", 22, "", false, 0.412, 8.1],
  ["P1", 74.0, "CVE-2023-44487", null, "loja.exemplo.pt", 443, "Loja online", true, 0.944, 7.5],
  ["P2", 70.5, null, "software-fim-de-vida", "mail.exemplo.pt", 443, "Serviços internos", false, null, null],
  ["P2", 66.0, null, "dns-dmarc-em-falta", "exemplo.pt", null, "", false, null, null],
  ["P3", 55.0, null, "servico-exposto-redis", "cache.exemplo.pt", 6379, "", false, null, null],
  ["P3", 48.2, "CVE-2023-25690", null, "portal.exemplo.pt", 443, "Clientes", false, 0.087, 9.8],
  ["P3", 41.0, "CVE-2023-38709", null, "portal.exemplo.pt", 443, "Clientes", false, 0.012, 7.3],
  ["P3", 40.0, null, "http-hsts-em-falta", "loja.exemplo.pt", 443, "Loja online", false, null, null],
  ["P3", 40.0, null, "tls-versao-antiga", "mail.exemplo.pt", 443, "Serviços internos", false, null, null],
  ["P3", 35.5, null, "dns-spf-permissivo", "exemplo.pt", null, "", false, null, null],
  ["P4", 20.5, null, "tls-certificado-a-expirar", "mail.exemplo.pt", 443, "Serviços internos", false, null, null],
  ["P4", 18.4, "CVE-2023-48795", null, "ssh.exemplo.pt", 22, "", false, 0.048, 5.9],
  ["P4", 15.0, null, "http-csp-em-falta", "www.exemplo.pt", 443, "Loja online", false, null, null],
  ["P4", 12.0, null, "dns-caa-em-falta", "exemplo.pt", null, "", false, null, null],
];
const DEADLINE = { P1: 3, P2: 7, P3: 30, P4: 90 };

function findings(volume) {
  if (volume === "vazio" || volume === "primeiro") return [];
  const rows = BASE.map((b, i) => ({ b, i }));
  if (volume === "grande") {
    for (let n = 0; n < 160; n++) {
      const src = BASE[(n * 7) % BASE.length];
      rows.push({ b: [src[0], Math.max(5, src[1] - (n % 9)), src[2], src[3], `h${String(n).padStart(3, "0")}.exemplo.pt`, src[5], n % 3 ? "Operações" : "", src[7], src[8], src[9]], i: 100 + n });
    }
  }
  // A mesma ordem da API: prioridade e, dentro dela, pontuação.
  rows.sort((x, y) => x.b[0].localeCompare(y.b[0]) || y.b[1] - x.b[1]);
  return rows.map(({ b: [tier, score, cve, rule, host, port, dono, kev, epss, cvss], i }) => {
    const status = rule === "tls-certificado-a-expirar" && i < 100 ? "corrigido" : rule === "dns-caa-em-falta" && i < 100 ? "risco_aceite" : cve === "CVE-2024-6387" && i < 100 ? "reaberto" : "aberto";
    const opened = NOW - ((i * 5) % 40) * day - 2 * day;
    const due = opened + DEADLINE[tier] * day;
    const open = status === "aberto" || status === "reaberto";
    return {
      id: id(1000 + i), cve, rule, tier, score, confidence: cve === null ? "validado" : i % 3 === 1 ? "potencial" : "detetado", status,
      hostname: host, port, aberto_desde: iso(opened), prazo: open ? iso(due) : null,
      prazo_ultrapassado: open && due < NOW,
      reteste: i === 2 ? { scan_id: id(9), estado: "done", resultado: "continua" } : null,
      tier_base: rule === "http-hsts-em-falta" ? "P4" : tier, criticidade: dono === "Loja online" ? "alta" : "normal", dono,
      decisao: status === "risco_aceite" ? { tipo: "risco_aceite", justificacao: "Servidor sai de produção em janeiro.", decidido_por: "ana@exemplo.pt", decidido_em: iso(NOW - 3 * day), expira_em: iso(NOW + 40 * day) } : null,
      kev, epss, cvss,
    };
  });
}

function assets(volume) {
  const f = findings(volume).filter((x) => x.status === "aberto" || x.status === "reaberto");
  const names = [...new Set(findings(volume).map((x) => x.hostname)), "api.exemplo.pt", "static.exemplo.pt"];
  if (volume === "vazio" || volume === "primeiro") return [];
  return names.map((h) => {
    const mine = f.filter((x) => x.hostname === h);
    const worst = mine.map((x) => x.tier).sort()[0] ?? null;
    const any = findings(volume).find((x) => x.hostname === h);
    return { hostname: h, criticidade: any?.criticidade ?? "normal", dono: any?.dono ?? "", achados_abertos: mine.length, pior_prioridade: worst };
  });
}

function scans(volume) {
  if (volume === "vazio") return [];
  if (volume === "primeiro") return [{ id: id(1), domain_id: DOM, status: "running", reason: "", hostnames: ["exemplo.pt", "www.exemplo.pt"], steps: [{ tool: "dnsx", status: "ok", reason: "" }, { tool: "naabu", status: "a correr", reason: "" }] }];
  const steps = [["dnsx", "ok"], ["naabu", "ok"], ["httpx", "ok"], ["nuclei", "ok"], ["tlscheck", "ok"]].map(([tool, status]) => ({ tool, status, reason: "" }));
  return [
    { id: id(2), domain_id: DOM, status: "running", reason: "", hostnames: ["loja.exemplo.pt"], retest_of: id(1009), steps: steps.slice(0, 2) },
    { id: id(3), domain_id: DOM, status: "done", reason: "", hostnames: ["exemplo.pt", "www.exemplo.pt", "loja.exemplo.pt", "vpn.exemplo.pt", "acesso.exemplo.pt", "mail.exemplo.pt", "ssh.exemplo.pt"], steps },
    { id: id(4), domain_id: DOM2, status: "failed", reason: "o resolver não respondeu", hostnames: ["portal.exemplo.com"], steps: [{ tool: "dnsx", status: "failed", reason: "timeout" }] },
    ...HISTORY.slice(1).map((_, i) => ({ id: id(20 + i), domain_id: DOM, status: "done", reason: "", hostnames: ["exemplo.pt", "www.exemplo.pt", "loja.exemplo.pt", "mail.exemplo.pt"], steps })),
  ];
}

// Novos, corrigidos e reabertos de cada scan concluído, do mais recente para o mais antigo.
const HISTORY = [[2, 1, 1], [1, 4, 0], [3, 2, 0], [0, 5, 0], [4, 1, 1], [1, 3, 0], [2, 6, 0], [5, 2, 0], [3, 0, 0], [11, 0, 0]];
const scanChanges = (n) => ({ scan_id: id(20 + n - 1), novos: HISTORY[n][0], corrigidos: HISTORY[n][1], reabertos: HISTORY[n][2], changes: [] });

const RECIPES = {
  "http-hsts-em-falta": { titulo: "Ativar HSTS em loja.exemplo.pt", nota: "Comece com max-age=300 e suba para um ano depois de confirmar que todos os subdomínios têm HTTPS.", receitas: [
    { plataforma: "nginx", texto: 'add_header Strict-Transport-Security "max-age=31536000; includeSubDomains" always;', comando: false },
    { plataforma: "caddy", texto: 'header Strict-Transport-Security "max-age=31536000; includeSubDomains"', comando: false },
    { plataforma: "geral", texto: "1. Aplique num ambiente de teste.\n2. Confirme o cabeçalho com curl -I.\n3. Aplique em produção.", comando: false },
  ] },
  "dns-dmarc-em-falta": { titulo: "Publicar DMARC em exemplo.pt", nota: "Passe a p=quarantine depois de rever os relatórios de duas semanas.", receitas: [
    { plataforma: "dns", texto: '_dmarc.exemplo.pt. 3600 IN TXT "v=DMARC1; p=none; rua=mailto:dmarc@exemplo.pt"', comando: false },
  ] },
  cve: { titulo: "Atualizar para a versão corrigida do fabricante", nota: "", receitas: [
    { plataforma: "geral", texto: "1. Confirme a versão instalada e a versão corrigida no aviso do fabricante.\n2. Atualize primeiro num ambiente de teste.\n3. Peça um re-teste no Perímetro para fechar o achado.", comando: false },
  ] },
};
// Provas fictícias, com a forma que a API devolve (valores sensíveis já mascarados).
function evidence(f) {
  const at = `https://${f.hostname}${f.port && f.port !== 443 ? `:${f.port}` : ""}`;
  if (f.rule === "git-config") {
    return [["Teste", "Git Config - Detect"], ["Template do nuclei", "git-config"], ["Gravidade no template", "medium"],
      ["Endereço testado", `${at}/.git/config`], ["Extraído (mascarado)", "http… (54 car.)", "depl… (31 car.)"], ["Etiquetas", "config", "git", "exposure"]];
  }
  if (f.cve) {
    return [["Teste", `${f.cve} - Detect`], ["Template do nuclei", f.cve], ["Endereço testado", `${at}/`], ["Etiquetas", "cve", "kev"]];
  }
  return [["Verificação", f.rule], ["Observado", "o cabeçalho ou parâmetro esperado não foi encontrado na resposta"]];
}
const hasEvidence = (f) => f.port !== null && f.confidence === "validado";

function detail(path) {
  const found = findings(volume).find((f) => path.endsWith(`/findings/${f.id}`));
  if (!found) return null;
  return { ...found, first_seen: found.aberto_desde, last_seen: iso(NOW - 3 * 3_600_000), correcao: RECIPES[found.rule ?? "cve"] ?? null, tem_prova: hasEvidence(found) };
}

const compliance = (volume) => findings(volume).length === 0 ? [] : [
  ["ISO 27001", "A.8.8", "Gestão de vulnerabilidades técnicas", 8, "P1"], ["ISO 27001", "A.5.7", "Informação sobre ameaças", 3, "P1"],
  ["ISO 27001", "A.8.4", "Acesso ao código-fonte", 1, "P1"], ["ISO 27001", "A.8.12", "Prevenção de fuga de dados", 1, "P1"],
  ["ISO 27001", "A.8.9", "Gestão da configuração", 4, "P1"], ["ISO 27001", "A.5.14", "Transferência de informação", 2, "P2"],
  ["ISO 27001", "A.8.21", "Segurança dos serviços de rede", 4, "P2"], ["ISO 27001", "A.8.20", "Segurança de redes", 1, "P3"],
  ["ISO 27001", "A.8.22", "Segregação de redes", 1, "P3"], ["ISO 27001", "A.8.24", "Utilização de criptografia", 2, "P3"],
  ["ISO 27001", "A.8.25", "Ciclo de vida de desenvolvimento seguro", 1, "P4"],
  ["NIS2", "21.º(2)(e)", "", 9, "P1"], ["NIS2", "21.º(2)(i)", "", 1, "P1"], ["NIS2", "21.º(2)(g)", "", 4, "P2"],
  ["NIS2", "21.º(2)(j)", "", 3, "P2"], ["NIS2", "21.º(2)(a)", "", 1, "P3"], ["NIS2", "21.º(2)(h)", "", 2, "P3"],
].map(([referencial, controlo, titulo, achados_abertos, pior_prioridade]) => ({ referencial, controlo, titulo, achados_abertos, pior_prioridade }));

const domains = (volume) =>
  volume === "vazio" ? [] : [
    { id: DOM, name: "exemplo.pt", status: "verified", txt_record_name: "_perimetro.exemplo.pt", txt_record_value: "perimetro-verificacao=9f2c1e7a4b" },
    { id: DOM2, name: "exemplo.com", status: "pending", txt_record_name: "_perimetro.exemplo.com", txt_record_value: "perimetro-verificacao=31d8aa02c6" },
  ];

const ROUTES = {
  "/auth/session": () => ({ autenticado: true }),
  "/api/v1/me": () => ({ email: "ana@exemplo.pt", organizations: [{ id: ORG, name: "Exemplo, Lda.", role: "admin" }] }),
  [`/api/v1/orgs/${ORG}/findings?limit=500`]: findings,
  [`/api/v1/orgs/${ORG}/assets`]: assets,
  [`/api/v1/orgs/${ORG}/scans`]: scans,
  [`/api/v1/orgs/${ORG}/domains`]: domains,
  [`/api/v1/orgs/${ORG}/schedules`]: (v) => v === "vazio" ? [] : [{ id: id(7), domain_id: DOM, frequency: "semanal", hostnames: ["exemplo.pt"], enabled: true, next_run: iso(NOW + 2 * day), last_run: iso(NOW - 5 * day), last_result: "concluído" }],
  [`/api/v1/orgs/${ORG}/alerts`]: () => [
    { id: id(8), kind: "webhook", target: "https://hooks.exemplo.pt/seguranca/perimetro", min_tier: "P2", enabled: true, last_status: "enviado", last_error: null },
    { id: id(9), kind: "email", target: "seguranca@exemplo.pt", min_tier: "P1", enabled: true, last_status: "falhou", last_error: "o servidor SMTP recusou (550)" },
  ],
  [`/api/v1/orgs/${ORG}/scans/${id(3)}/changes`]: () => ({ scan_id: id(3), novos: 2, corrigidos: 1, reabertos: 1, changes: [
    { kind: "novo", finding_id: id(1000), cve: "CVE-2024-3400", rule: null, tier: "P1", hostname: "vpn.exemplo.pt", port: 443 },
    { kind: "novo", finding_id: id(1006), cve: null, rule: "dns-dmarc-em-falta", tier: "P2", hostname: "exemplo.pt", port: null },
    { kind: "reaberto", finding_id: id(1003), cve: "CVE-2024-6387", rule: null, tier: "P2", hostname: "ssh.exemplo.pt", port: 22 },
    { kind: "corrigido", finding_id: id(1012), cve: null, rule: "tls-certificado-a-expirar", tier: "P4", hostname: "mail.exemplo.pt", port: 443 },
  ] }),
  ...Object.fromEntries(HISTORY.slice(1).map((_, i) => [`/api/v1/orgs/${ORG}/scans/${id(20 + i)}/changes`, () => scanChanges(i + 1)])),
  [`/api/v1/orgs/${ORG}/compliance`]: compliance,
};

const TYPES = { ".html": "text/html; charset=utf-8", ".js": "text/javascript", ".css": "text/css", ".woff2": "font/woff2", ".svg": "image/svg+xml" };
let volume = "normal";

createServer(async (req, res) => {
  const url = new URL(req.url ?? "/", "http://x");
  if (url.pathname === "/" && url.searchParams.has("volume")) volume = url.searchParams.get("volume");
  const key = url.pathname + (url.search && url.pathname.endsWith("/findings") ? url.search : "");
  const route = ROUTES[key];
  if (route) {
    res.writeHead(200, { "content-type": "application/json" });
    res.end(JSON.stringify(route(volume)));
    return;
  }
  if (req.method === "POST" && url.pathname.endsWith("/evidence")) {
    const f = detail(url.pathname.slice(0, -"/evidence".length));
    res.writeHead(f?.tem_prova ? 200 : 409, { "content-type": "application/json" });
    res.end(JSON.stringify(f?.tem_prova
      ? { campos: evidence(f).map(([nome, ...valores]) => ({ nome, valores })) }
      : { detail: "este achado não tem prova guardada (apagada ao fim de 90 dias)" }));
    return;
  }
  const found = detail(url.pathname);
  if (found) {
    res.writeHead(200, { "content-type": "application/json" });
    res.end(JSON.stringify(found));
    return;
  }
  if (url.pathname.startsWith("/api/") || url.pathname.startsWith("/auth/")) {
    res.writeHead(404, { "content-type": "application/json" });
    res.end(JSON.stringify({ detail: "pré-visualização: rota sem dados" }));
    return;
  }
  const path = normalize(join(DIST, url.pathname === "/" ? "index.html" : url.pathname));
  if (!path.startsWith(DIST)) { res.writeHead(403); res.end(); return; }
  try {
    const data = await readFile(path);
    res.writeHead(200, { "content-type": TYPES[extname(path)] ?? "application/octet-stream" });
    res.end(data);
  } catch {
    res.writeHead(404);
    res.end();
  }
}).listen(PORT, "127.0.0.1", () => {
  console.log(`Pré-visualização em http://127.0.0.1:${PORT}/?volume=normal`);
});
