// Nome legível de cada regra sem CVE e o risco em causa. Só apresentação: a regra, a
// prioridade e a receita de correção vêm da API. Uma regra desconhecida mostra o seu id.

export interface RuleText {
  title: string;
  risk: string;
}

const RULES: Record<string, RuleText> = {
  "git-config": {
    title: "Repositório .git acessível no site",
    risk: "Permite descarregar o código-fonte e o histórico, muitas vezes com credenciais lá dentro.",
  },
  "source-map-exposto": {
    title: "Source maps publicados",
    risk: "Revelam o código original do site, com nomes internos e comentários.",
  },
  "software-fim-de-vida": {
    title: "Software em fim de vida",
    risk: "O fabricante já não publica correções: a próxima vulnerabilidade fica por resolver.",
  },
  "dominio-a-expirar": {
    title: "Domínio quase a expirar",
    risk: "Se expirar, o site e o email param e qualquer pessoa pode registar o nome.",
  },
  "origem-exposta": {
    title: "Servidor de origem acessível sem passar pela proteção",
    risk: "Quem conhecer o endereço contorna a WAF ou a CDN e ataca o servidor diretamente.",
  },
  produto_borda_kev: {
    title: "Equipamento de fronteira de uma família já explorada",
    risk: "VPN, firewalls e gateways com vulnerabilidades exploradas são a porta de entrada habitual do ransomware.",
  },
  "fuga-credenciais": {
    title: "Contas da organização em fugas de dados",
    risk: "Palavras-passe reutilizadas permitem entrar com credenciais válidas.",
  },
  "tls-versao-antiga": {
    title: "TLS 1.0 ou 1.1 ainda aceite",
    risk: "São versões obsoletas, com ataques conhecidos à confidencialidade da ligação.",
  },
  "tls-certificado-expirado": {
    title: "Certificado expirado",
    risk: "Os browsers mostram um aviso e os utilizadores habituam-se a ignorá-lo.",
  },
  "tls-certificado-a-expirar": {
    title: "Certificado quase a expirar",
    risk: "Quando expirar, o serviço fica com avisos de segurança ou deixa de responder a clientes.",
  },
  "tls-certificado-autoassinado": {
    title: "Certificado autoassinado",
    risk: "O cliente não consegue distinguir o servidor verdadeiro de um intermediário.",
  },
  "tls-nome-nao-coincide": {
    title: "Certificado emitido para outro nome",
    risk: "A identidade do servidor não é confirmada e o browser recusa a ligação.",
  },
  "http-hsts-em-falta": {
    title: "HSTS em falta",
    risk: "A primeira visita pode ser feita em HTTP e intercetada numa rede não confiável.",
  },
  "http-csp-em-falta": {
    title: "Política de conteúdos (CSP) em falta",
    risk: "Se houver uma falha de XSS, nada limita o que o script injetado pode fazer.",
  },
  "dns-spf-em-falta": {
    title: "SPF em falta",
    risk: "Qualquer servidor pode enviar email em nome do domínio.",
  },
  "dns-spf-permissivo": {
    title: "SPF demasiado permissivo",
    risk: "O registo existe, mas não diz aos recetores para recusarem remetentes não autorizados.",
  },
  "dns-spf-sem-all": {
    title: "SPF sem regra final",
    risk: "Os servidores que não constam da lista ficam sem tratamento definido.",
  },
  "dns-spf-varios-registos": {
    title: "Vários registos SPF",
    risk: "Os recetores tratam o SPF como inválido e a proteção deixa de contar.",
  },
  "dns-spf-demasiadas-consultas": {
    title: "SPF com demasiadas consultas DNS",
    risk: "Acima de dez consultas o SPF falha e o email legítimo pode ser recusado.",
  },
  "dns-dmarc-em-falta": {
    title: "DMARC em falta",
    risk: "É possível falsificar o domínio em campanhas de phishing sem que a empresa o saiba.",
  },
  "dns-dmarc-sem-protecao": {
    title: "DMARC só em observação",
    risk: "O email falsificado é registado, mas continua a ser entregue.",
  },
  "dns-dmarc-parcial": {
    title: "DMARC aplicado só a parte do email",
    risk: "A percentagem não coberta continua a poder ser falsificada.",
  },
  "dns-dmarc-sem-relatorios": {
    title: "DMARC sem relatórios",
    risk: "Não há forma de saber quem está a enviar email em nome do domínio.",
  },
  "dns-dkim-nao-encontrado": {
    title: "DKIM não encontrado",
    risk: "Sem assinatura, o recetor não confirma que a mensagem não foi alterada.",
  },
  "dns-mta-sts-em-falta": {
    title: "MTA-STS em falta",
    risk: "A cifra do email entre servidores pode ser retirada por um intermediário.",
  },
  "dns-dnssec-inativo": {
    title: "DNSSEC inativo",
    risk: "As respostas DNS do domínio não são assinadas e podem ser forjadas.",
  },
  "dns-caa-em-falta": {
    title: "CAA em falta",
    risk: "Qualquer autoridade pode emitir certificados para o domínio.",
  },
  "dns-subdominio-takeover": {
    title: "Subdomínio que pode ser tomado",
    risk: "Aponta para um serviço que já não existe: quem o registar controla o subdomínio.",
  },
  "dns-cname-pendente": {
    title: "CNAME para um destino que não existe",
    risk: "Se o destino voltar a ser registado por terceiros, o subdomínio passa a ser deles.",
  },
  "dns-cname-dominio-livre": {
    title: "CNAME para um domínio por registar",
    risk: "Quem registar esse domínio passa a controlar o conteúdo do subdomínio.",
  },
  "dns-parecido-registado": {
    title: "Domínio parecido registado por terceiros",
    risk: "Pode ser usado para enganar clientes ou colaboradores.",
  },
  "dns-parecido-com-email": {
    title: "Domínio parecido com email ativo",
    risk: "Está preparado para enviar e receber email: é um sinal forte de phishing.",
  },
};

export function ruleText(rule: string): RuleText | null {
  if (Object.hasOwn(RULES, rule)) {
    return RULES[rule] ?? null;
  }
  if (rule.startsWith("servico-exposto-")) {
    return {
      title: `Serviço interno exposto: ${rule.slice("servico-exposto-".length)}`,
      risk: "Este serviço foi feito para redes internas; aberto à Internet, fica a um passo do acesso aos dados.",
    };
  }
  if (rule.startsWith("segredo-")) {
    return {
      title: `Chave exposta no código do site: ${rule.slice("segredo-".length)}`,
      risk: "Quem a encontrar usa o serviço em nome da organização até a chave ser revogada.",
    };
  }
  return null;
}

/** Título do achado: a CVE, o nome legível da regra ou, em último caso, o id da regra. */
export function findingTitle(f: { cve: string | null; rule: string | null }): string {
  if (f.cve !== null) return f.cve;
  if (f.rule === null) return "—";
  return ruleText(f.rule)?.title ?? f.rule;
}
