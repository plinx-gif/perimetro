# Perímetro

Gestão da superfície de ataque externa (EASM) open-source para PME. Descobre os ativos
expostos de um domínio verificado, identifica serviços e versões e prioriza o que corrigir
primeiro com base em exploração real (CISA KEV), probabilidade de exploração (FIRST EPSS)
e gravidade (CVSS).

> Estado: **Fase 1a** (núcleo de segurança). Ainda não há API, interface nem workers.
> Use apenas contra domínios que controla e com autorização do titular.

## Princípios

- **Só domínios verificados.** Um registo TXT prova o controlo do DNS; os testes ativos
  exigem ainda prova de que o IP é do cliente (PTR confirmado ou bloco declarado).
- **Nenhum scanner decide o próprio alvo.** O Orquestrador gera um plano de execução
  assinado (Ed25519, validade máxima de 2 h, nonce contra replay). Os workers só têm a
  chave pública.
- **Sem privilégios.** naabu em connect scan e Nmap com `-sT`: nenhum contentor precisa de
  `NET_RAW`. Ferramentas executadas sem shell, com ambiente vazio e timeouts rígidos.
- **A saída dos alvos é não confiável.** XML com DTD proibido, texto sem controlos ANSI
  nem bidi, CSV protegido contra injeção de fórmulas, resultados fora do plano recusados.
- **Prioridade explicável.** Escalões por regras (KEV nunca desce de P1) e uma justificação
  em linguagem simples para cada achado.

## Estrutura

```
src/perimetro/core/       domínio, verificação TXT, política de rede, plano assinado, sanitização
src/perimetro/scanners/   construção de comandos, runner isolado, parser do Nmap
src/perimetro/intel/      feeds KEV/EPSS validados e motor de priorização
deploy/nftables/          regras de egress da zona de scan
docs/                     modelo de ameaças, ADR, plano de fases
```

## Desenvolvimento

```bash
python3 -m venv .venv && . .venv/bin/activate
pip install -e '.[dev]'
pytest                      # testes
ruff check . && ruff format --check .
mypy                        # tipagem estrita
bandit -c pyproject.toml -r src
pip-audit
```

## Licença

AGPL-3.0-only. Ver [LICENSE](LICENSE) e [SECURITY.md](SECURITY.md).
