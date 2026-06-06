ui = true

storage "file" {
  path = "/home/user/pam-sim/vault-data"
}

listener "tcp" {
  address       = "127.0.0.1:8200"
  tls_cert_file = "/home/user/pam-sim/vault-config/certs/vault.crt"
  tls_key_file  = "/home/user/pam-sim/vault-config/certs/vault.key"
}

api_addr          = "https://127.0.0.1:8200"
default_lease_ttl = "1h"
max_lease_ttl     = "8h"
