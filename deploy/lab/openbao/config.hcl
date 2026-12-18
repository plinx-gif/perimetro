# OpenBao do laboratório em modo servidor (não dev): selado no arranque, init e unseal
# pelo teste, TLS 1.3 com o certificado da CA do laboratório. Armazenamento raft (1 nó) em tmpfs.
storage "raft" {
  path    = "/openbao/file"
  node_id = "kms-lab-1"
}

listener "tcp" {
  address         = "0.0.0.0:8200"
  tls_cert_file   = "/etc/lab/tls/kms.crt"
  tls_key_file    = "/etc/lab/tls/kms.key"
  tls_min_version = "tls13"
}

api_addr     = "https://kms.lab.invalid:8200"
cluster_addr = "https://127.0.0.1:8201"
ui           = false
