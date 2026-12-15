provider "aws" {
  region = "us-east-1"
  # ruleid: relacel.terraform.hardcoded-credentials.literal-secret
  access_key = "AKIAIOSFODNN7EXAMPLE"
  # ruleid: relacel.terraform.hardcoded-credentials.literal-secret
  secret_key = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"
}

variable "db_password" {
  type = string
  # ruleid: relacel.terraform.hardcoded-credentials.secret-variable-default
  default = "Sup3rS3cret-2024"
}

# ---------- Storage ----------

resource "aws_s3_bucket" "assets" {
  bucket = "acme-public-assets"
}

resource "aws_s3_bucket_acl" "assets" {
  bucket = aws_s3_bucket.assets.id
  # ruleid: relacel.terraform.iac-public-access.s3-public-acl
  acl = "public-read"
}

resource "aws_s3_bucket_public_access_block" "assets" {
  bucket                  = aws_s3_bucket.assets.id
  # ruleid: relacel.terraform.iac-public-access.s3-block-public-off
  block_public_acls       = false
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

resource "aws_s3_bucket_versioning" "assets" {
  bucket = aws_s3_bucket.assets.id
  versioning_configuration {
    # ruleid: relacel.terraform.iac-versioning-disabled.bucket-versioning-off
    status = "Suspended"
  }
}

resource "google_storage_bucket_iam_member" "public_read" {
  bucket = "acme-reports"
  role   = "roles/storage.objectViewer"
  # ruleid: relacel.terraform.iac-public-access.gcp-public-member
  member = "allUsers"
}

resource "azurerm_storage_account" "logs" {
  name                     = "acmelogs"
  resource_group_name      = "rg-prod"
  location                 = "westeurope"
  account_tier             = "Standard"
  account_replication_type = "LRS"
  # ruleid: relacel.terraform.iac-insecure-transport.https-not-enforced
  https_traffic_only_enabled = false
  # ruleid: relacel.terraform.iac-public-access.azure-storage-public
  allow_nested_items_to_be_public = true
  # ruleid: relacel.terraform.iac-insecure-transport.weak-tls-policy
  min_tls_version = "TLS1_0"
}

resource "azurerm_storage_container" "exports" {
  name                 = "exports"
  storage_account_name = azurerm_storage_account.logs.name
  # ruleid: relacel.terraform.iac-public-access.azure-storage-public
  container_access_type = "blob"
}

# ruleid: relacel.terraform.iac-encryption-disabled.ebs-unencrypted
resource "aws_ebs_volume" "data" {
  availability_zone = "us-east-1a"
  size              = 100
}

resource "aws_efs_file_system" "shared" {
  creation_token = "shared"
  # ruleid: relacel.terraform.iac-encryption-disabled.storage-encryption-off
  encrypted = false
}

# ---------- Databases ----------

# ruleid: relacel.terraform.iac-encryption-disabled.rds-unencrypted
resource "aws_db_instance" "main" {
  identifier        = "main"
  engine            = "postgres"
  instance_class    = "db.t3.medium"
  allocated_storage = 50
  username          = "app"
  # ruleid: relacel.terraform.hardcoded-credentials.literal-secret
  password = "Pr0duction-Passw0rd"
  # ruleid: relacel.terraform.iac-public-access.database-public
  publicly_accessible = true
}

resource "google_sql_database_instance" "reports" {
  name             = "reports"
  database_version = "POSTGRES_15"
  settings {
    tier = "db-custom-2-7680"
    ip_configuration {
      # ruleid: relacel.terraform.iac-insecure-transport.https-not-enforced
      ssl_mode = "ALLOW_UNENCRYPTED_AND_ENCRYPTED"
      authorized_networks {
        name = "anywhere"
        # ruleid: relacel.terraform.iac-open-ingress.gcp-world-open
        value = "0.0.0.0/0"
      }
    }
  }
}

# ---------- Network ----------

resource "aws_security_group" "bastion" {
  name   = "bastion"
  vpc_id = "vpc-0abc"

  # ruleid: relacel.terraform.iac-open-ingress.aws-security-group-world
  ingress {
    from_port   = 22
    to_port     = 22
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }

  ingress {
    from_port   = 443
    to_port     = 443
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }
}

resource "aws_security_group_rule" "rdp" {
  type              = "ingress"
  from_port         = 3389
  to_port           = 3389
  protocol          = "tcp"
  security_group_id = aws_security_group.bastion.id
  # ruleid: relacel.terraform.iac-open-ingress.aws-security-group-world
  cidr_blocks = ["0.0.0.0/0"]
}

resource "google_compute_firewall" "ssh" {
  name    = "allow-ssh"
  network = "default"
  allow {
    protocol = "tcp"
    ports    = ["22"]
  }
  # ruleid: relacel.terraform.iac-open-ingress.gcp-world-open
  source_ranges = ["0.0.0.0/0"]
}

resource "azurerm_network_security_rule" "ssh" {
  name                        = "allow-ssh"
  priority                    = 100
  direction                   = "Inbound"
  access                      = "Allow"
  protocol                    = "Tcp"
  source_port_range           = "*"
  destination_port_range      = "22"
  # ruleid: relacel.terraform.iac-open-ingress.azure-nsg-world
  source_address_prefix       = "*"
  destination_address_prefix  = "*"
  resource_group_name         = "rg-prod"
  network_security_group_name = "nsg-prod"
}

resource "aws_lb_listener" "web" {
  load_balancer_arn = "arn:aws:elasticloadbalancing:us-east-1:111122223333:loadbalancer/app/web/abc"
  port              = 80
  # ruleid: relacel.terraform.iac-insecure-transport.http-listener
  protocol = "HTTP"
  default_action {
    type             = "forward"
    target_group_arn = "arn:aws:elasticloadbalancing:us-east-1:111122223333:targetgroup/web/abc"
  }
}

resource "aws_lb_listener" "web_tls" {
  load_balancer_arn = "arn:aws:elasticloadbalancing:us-east-1:111122223333:loadbalancer/app/web/abc"
  port              = 443
  protocol          = "HTTPS"
  # ruleid: relacel.terraform.iac-insecure-transport.weak-tls-policy
  ssl_policy      = "ELBSecurityPolicy-2016-08"
  certificate_arn = "arn:aws:acm:us-east-1:111122223333:certificate/abc"
  default_action {
    type             = "forward"
    target_group_arn = "arn:aws:elasticloadbalancing:us-east-1:111122223333:targetgroup/web/abc"
  }
}

resource "aws_lb" "web" {
  name               = "web"
  load_balancer_type = "application"
  access_logs {
    bucket = "acme-lb-logs"
    # ruleid: relacel.terraform.iac-logging-disabled.logging-turned-off
    enabled = false
  }
}

# ---------- Logging ----------

resource "aws_cloudtrail" "main" {
  name           = "main"
  s3_bucket_name = "acme-trail"
  # ruleid: relacel.terraform.iac-logging-disabled.logging-turned-off
  enable_logging = false
}

# ruleid: relacel.terraform.iac-logging-disabled.eks-control-plane-logs
resource "aws_eks_cluster" "main" {
  name     = "main"
  role_arn = "arn:aws:iam::111122223333:role/eks"
  vpc_config {
    subnet_ids = ["subnet-1", "subnet-2"]
  }
}

# ---------- Containers ----------

resource "aws_ecs_task_definition" "app" {
  family = "app"
  # ruleid: relacel.terraform.iac-host-namespace.host-namespace
  network_mode = "host"
  container_definitions = jsonencode([
    {
      name = "app"
      # ruleid: relacel.terraform.iac-unpinned-image.container-image
      image = "acme/app:latest"
      # ruleid: relacel.terraform.iac-privileged.container-privileged
      privileged = true
      # ruleid: relacel.terraform.iac-root-user.container-root
      user = "root"
    }
  ])
}

resource "kubernetes_deployment_v1" "worker" {
  metadata {
    name = "worker"
  }
  spec {
    template {
      metadata {
        labels = { app = "worker" }
      }
      spec {
        # ruleid: relacel.terraform.iac-host-namespace.host-namespace
        host_pid = true
        container {
          name = "worker"
          # ruleid: relacel.terraform.iac-unpinned-image.container-image
          image = "busybox"
          security_context {
            # ruleid: relacel.terraform.iac-privileged.container-privileged
            allow_privilege_escalation = true
            # ruleid: relacel.terraform.iac-root-user.container-root
            run_as_user = 0
          }
        }
      }
    }
  }
}

# ---------- Identity ----------

resource "aws_iam_policy" "admin" {
  name = "everything"
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      # ruleid: relacel.terraform.iac-iam-wildcard.aws-admin-policy
      {
        Effect   = "Allow"
        Action   = "*"
        Resource = "*"
      }
    ]
  })
}

data "aws_iam_policy_document" "ops" {
  # ruleid: relacel.terraform.iac-iam-wildcard.aws-admin-policy
  statement {
    actions   = ["*"]
    resources = ["*"]
  }
}

resource "google_project_iam_member" "ci" {
  project = "acme-prod"
  # ruleid: relacel.terraform.iac-iam-wildcard.broad-role
  role   = "roles/owner"
  member = "serviceAccount:ci@acme-prod.iam.gserviceaccount.com"
}
