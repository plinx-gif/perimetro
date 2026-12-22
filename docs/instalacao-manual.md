# Instalação manual, com um IdP próprio

Para a maioria dos casos, use o [instalador](instalacao-rapida.md), que também aceita um IdP
externo. Este guia faz os mesmos passos à mão.

É preciso um IdP OIDC com MFA e um cliente confidencial para o painel. A configuração de
referência para Keycloak está em [docs/idp.md](idp.md).

```bash
sudo bash deploy/scripts/host_prereqs.sh             # ativa o br_netfilter
sudo python3 deploy/scripts/init_secrets.py secrets  # gera os segredos, um por serviço
# Substituir secrets/oidc_client_secret.txt pelo segredo do cliente criado no IdP.
sudo nft -f deploy/nftables/scan-egress.nft          # regras de saída da zona de scan

export PERIMETRO_SITE=perimetro.exemplo.pt
export PERIMETRO_PUBLIC_ORIGIN=https://perimetro.exemplo.pt
export PERIMETRO_ACME_EMAIL=seguranca@exemplo.pt
export PERIMETRO_OIDC_ISSUER=https://idp.exemplo.pt/realms/perimetro
export PERIMETRO_OIDC_JWKS_URL=$PERIMETRO_OIDC_ISSUER/protocol/openid-connect/certs
export PERIMETRO_OIDC_CLIENT_ID=perimetro-painel
docker compose -f deploy/compose.yaml up -d --build

# Criar a primeira organização e o seu administrador (sub do utilizador no IdP):
docker compose -f deploy/compose.yaml run --rm --entrypoint python processor \
  -I -m perimetro.db.cli create-org "Empresa" "$PERIMETRO_OIDC_ISSUER" "<sub>"
# Acrescentar membros (admin, analyst ou viewer) com o id que o comando anterior imprime:
docker compose -f deploy/compose.yaml run --rm --entrypoint python processor \
  -I -m perimetro.db.cli add-member "<org_id>" "$PERIMETRO_OIDC_ISSUER" "<sub>" viewer
```
