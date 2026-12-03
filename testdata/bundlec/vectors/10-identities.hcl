entity "ci" {
  kind = "agent"
  owner = "bob"
  groups = ["ci"]

  credential "runner" {
    type        = "ed25519"
    public_key  = "ed25519:AbK444Z1mgy_ycVQUZzTGtQcBXaprkytI9zZ5HQpnHE"
  }
}

entity "carol" {
  kind = "human"
  groups = ["ops"]
}

entity "bob" {
  kind = "human"
  groups = ["ops", "admins"]

  credential "key" {
    type        = "passkey"
    alg         = "EdDSA"
    public_key  = "spki:MCowBQYDK2VwAyEAQrf7r2GljSvyOaVqQqprBHWYMmC4fNUkSQH9W08d2_8"
    webauthn_id = "Ym9iLWtleS1jcmVk"
  }

  alias "sso" {
    subject = "bob-sub"
  }
}

entity "assistant" {
  kind = "agent"
  owner = "alice"
  groups = ["agents"]

  credential "vm" {
    type        = "ed25519"
    public_key  = "ed25519:irLhKw6yE0DBQdpRLwDOyiYMgAcdc_nYBPV6zcM28Gg"
  }
}

entity "alice" {
  kind = "human"
  groups = ["admins"]

  credential "phone" {
    type        = "passkey"
    alg         = "ES256"
    public_key  = "spki:MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEaKdmp_U3fBgQlNTjJvL25GVpIrvIQbXbwdroLRumwGXEFRcT85LeSSOZE-6LUQdzSR8gRzvETtRadJaDZL7pdw"
    webauthn_id = "YWxpY2UtcGhvbmUtY3JlZA"
  }

  alias "sso" {
    subject = "alice-sub"
  }
}

group "ops" {}

group "ci" {
  policies = ["ci"]
}

group "agents" {
  policies = ["agent-base", "guard", "prod-review"]
}

group "admins" {}
