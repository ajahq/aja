settings {
  passkey {
    rp_id                   = "aja.example.com"
    approval_origins        = ["https://approve.aja.example.com"]
    allow_backup_eligible   = false
  }

  bundle_approval {
    count  = 2
    groups = ["admins"]
  }

  bundle_max_age = "720h"
}

issuer "infra" {
  public_key = "ed25519:gcgP77pTLXc0hZ876GgyzsjL1EwoVJHv8C8Hqh6DxSE"
}

auth "sso" { type = "oidc" }
auth "passkeys" { type = "passkey" }
auth "agents" { type = "agentkey" }

target "ssh" {
  type   = "ssh"
  issuer = "infra"
}

target "aws" {
  type   = "aws"
  issuer = "infra"
}
