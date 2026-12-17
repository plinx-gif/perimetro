# ADR 0033: KEV e EPSS em produção, equipamento de borda e alertas sem scan

- Estado: Aceite (17/12/2026).

## Contexto
O README promete a ordem "primeiro KEV, depois EPSS, depois CVSS" desde a fase 1a, e o
`intel/feeds.py` valida os dois feeds com cuidado. Mas, na v1.1.0, nada os descarregava,
nada os guardava e o processador corria sempre com `NoIntel()`. A coluna KEV dos
relatórios ficava vazia e o EPSS nunca entrava na prioridade. Era uma promessa de
produto por cumprir, não uma falha de segurança.

Havia ainda uma lacuna de cobertura. O KEV só se cruzava quando um template do nuclei
devolvia uma CVE. Um FortiGate, um Ivanti Connect Secure ou um Exchange identificados
pelo nmap, sem template que confirme a falha, não davam achado nenhum. É exatamente o
equipamento por onde entram o ransomware e o roubo de VPN nas PME.

## Decisão
1. Serviço novo `intel` (zona core), com um papel próprio na BD, `perimetro_intel`, e
   uma rede de saída só sua (`feeds`). Não tem a KEK, nem o broker, nem acesso aos
   workers. Descarrega o KEV da CISA e o EPSS a cada 6 horas (configurável).
2. Os feeds ficam num esquema próprio, `perimetro_intel`, fora do esquema dos tenants.
   Só o papel do intel os escreve; a aplicação lê. Uma API ou um processador
   comprometidos não conseguem envenenar as prioridades de todos os clientes.
3. A descarga segue as regras dos webhooks (ADR 0018): só `https` na 443, nome
   resolvido uma vez, todos os endereços públicos, ligação presa ao IP validado, sem
   redirecionamentos, sem proxy do ambiente, sem compressão negociada e com teto de
   64 MB. O EPSS em `.gz` é descomprimido com o mesmo teto (bomba de descompressão).
4. Um feed só substitui o anterior se passar a validação completa: esquema estrito,
   contagem coerente, nenhuma queda anómala de entradas e versão nunca mais antiga do
   que a guardada. Se falhar, a versão anterior fica em uso e o outro feed segue.
5. Instalações sem Internet importam os feeds de ficheiros
   (`python -m perimetro.intel.service importar-kev|importar-epss FICHEIRO`), com as
   mesmas validações. `PERIMETRO_INTEL_OFFLINE=1` desliga as descargas.
6. Equipamento de borda (`intel/edge.py`): um catálogo curto e revisto à mão de 22
   produtos (firewalls e VPN, Exchange e SharePoint, vCenter e ESXi, NAS, webmail,
   acesso remoto). O produto identificado pelo nmap (produto, versão, CPE) ou pelo
   httpx (servidor, título, tecnologias) é cruzado com as entradas do KEV do mesmo
   fabricante e produto. Resultado: o achado `produto_borda_kev`, um por serviço.
   - Confiança sempre `potencial`: o KEV não traz intervalos de versões e um banner
     pode mentir. O achado pede confirmação da versão.
   - P1 se alguma CVE do produto entrou no KEV nos últimos 30 dias; P2 se alguma é
     usada em ransomware; P3 nos outros casos.
   - Sem provas guardadas: o produto e a versão já estão no serviço e as CVE vão na
     justificação.
   - Expressões sem repetições aninhadas e texto cortado a 512 caracteres: o banner
     vem do alvo.
7. Reavaliação sem scan (`intel/reevaluate.py`). Depois de cada atualização, o intel
   percorre as organizações (função `perimetro.intel_orgs()`, só ids) e, sob RLS:
   - recalcula KEV, EPSS, prioridade e justificação dos achados por CVE abertos;
   - cria ou atualiza o achado do produto de borda dos serviços vistos nos últimos 30
     dias;
   - nunca mexe em achados corrigidos, com risco aceite ou falsos positivos. O papel do
     intel nem tem permissão para mudar o estado de um achado (permissões por coluna).
8. Alertas no próprio dia. Cada achado que passa a P1 por causa de uma versão do KEV
   fica em `intel_events`, e cada canal ativo recebe uma entrega dessa versão
   (`alert_deliveries.intel_version`; uma entrega é de um scan ou de uma versão do
   KEV, nunca das duas). O alerta lista os achados e a justificação, sem provas.

## Consequências
- Um FortiGate exposto passa a P1 no dia em que a CISA acrescenta uma CVE do FortiOS,
  mesmo que o próximo scan seja só daqui a uma semana.
- O processador abre uma ligação a mais (3 em vez de 2) para ler os feeds fora da
  transação do tenant. O catálogo KEV (cerca de 1850 entradas) fica em memória e só é
  relido quando a versão muda, verificada no máximo uma vez por minuto.
- Instalações anteriores sem o segredo `postgres_intel` continuam a arrancar: o papel é
  criado sem login e o processador funciona como antes, sem feeds.

## Riscos residuais
- Os feeds não têm assinatura. A defesa é o TLS para a origem oficial e a validação de
  sanidade; uma CISA comprometida, ou uma CA que emita um certificado falso para
  `www.cisa.gov`, podem mudar prioridades dentro dos limites da validação.
- A rede `feeds` tem saída sem filtro por porta no anfitrião; o limite de porta 443 e
  de IP público está no código, como na rede `alerts`.
- O catálogo de produtos de borda é mantido à mão. Produtos fora dele só entram por
  template do nuclei. Os nomes do KEV mudam com o tempo; o teste
  `tests/test_edge.py` fixa os nomes reais de dezembro de 2026.
- A reavaliação só vê o produto guardado no serviço (nmap e servidor HTTP). Um produto
  identificado apenas pelo título da página só é cruzado no scan.

## Prova
- `tests/test_edge.py`: catálogo contra nomes reais do KEV, banners de cada produto,
  servidores comuns que não são de borda, escalões, banner hostil, gzip e data do EPSS.
- `tests/test_intel_db.py` (PostgreSQL real): só o papel do intel escreve os feeds, o
  BFF nem os lê, o intel não muda estados nem lê chaves; versões antigas recusadas;
  cache do KEV; P1 e alerta no próprio dia sem scan, sem duplicados; decisões de
  pessoas respeitadas; isolamento entre organizações; descarga recusada para destinos
  internos.
- `tests/test_processor.py`: FortiGate pelo nmap dá P1 `potencial`; nmap e httpx dão
  um só achado; sem feeds, nada.
- `deploy/tests/intel_e2e.sh` (contentores reais): importação sem rede, versão antiga
  recusada, a aplicação lê mas não escreve, o intel não chega à zona de scan.
