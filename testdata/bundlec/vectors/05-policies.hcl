policy "prod-review" {
  path "aws/accounts/prod/*" {
    decision = "approve"
    approval {
      groups      = ["ops"]
    }
  }
}

policy "guard" {
  path "ssh/hosts/bastion/*" {
    decision = "deny"
  }

  path "aws/accounts/+/roles/admin/*" {
    decision = "deny"
  }
}

policy "ci" {
  path "aws/accounts/dev/roles/deploy/assume" {
    decision = "approve"
    approval {
      groups      = ["ops"]
      allow_owner = false
    }
  }
}

policy "agent-base" {
  path "ssh/hosts/+/certificate" {
    decision = "allow"
    param "login" {
      equals = "readonly"
    }
    param "permit_port_forwarding" {
      equals = false
    }
    param "ttl_seconds" {
      max = 1800
    }
  }

  path "ssh/hosts/+/certificate" {
    decision = "approve"
    param "ttl_seconds" {
      max = 14400
    }
    approval {
      groups      = ["admins"]
    }
  }

  path "aws/accounts/+/roles/readonly/assume" {
    decision = "allow"
    param "actions" {
      each_glob = ["s3:Get*", "s3:List*"]
    }
    param "ttl_seconds" {
      max = 900
    }
  }

  path "aws/accounts/+/roles/+/assume" {
    decision = "approve"
    approval {
      groups      = ["admins"]
      window      = "10m"
    }
  }
}
