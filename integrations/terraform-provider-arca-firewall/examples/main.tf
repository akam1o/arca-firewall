terraform {
  required_providers {
    # Built from this repository and installed with a development override;
    # see ../README.md.
    arca = {
      source = "local/arca"
    }
  }
}

provider "arca" {
  endpoint = "https://127.0.0.1:9445"
  username = "terraform"
  password = var.arca_password
  # ca_cert = "/etc/ssl/certs/arca-firewall-ca.pem"
}

variable "arca_password" {
  type      = string
  sensitive = true
}

resource "arca_firewall_config" "main" {
  format = "json"
  comment = "terraform apply"
  configuration = jsonencode({
    schema_version = 1
    hostname       = "fw1"
    zones          = ["trust", "untrust"]
    interfaces     = { eth1 = "trust", eth2 = "untrust" }
    policies = [
      {
        name             = "allow-web"
        from_zone        = "trust"
        to_zone          = "untrust"
        protocol         = "tcp"
        destination_port = 443
        action           = "permit"
      }
    ]
    flow = {
      session_limit   = 100000
      tcp_established = 3600
      tcp_unreplied   = 30
      udp_timeout     = 30
      icmp_timeout    = 30
    }
  })
}

data "arca_firewall_config" "running" {
  format = "json"
}
