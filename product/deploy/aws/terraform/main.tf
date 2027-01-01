# PaySec Review on AWS: EC2 (Docker Compose) + Amazon RDS PostgreSQL + internal ALB.
# Everything stays inside the bank's VPC. Admin access is through SSM Session Manager (no SSH, no public IP).

terraform {
  required_version = ">= 1.5"
  required_providers {
    aws    = { source = "hashicorp/aws", version = "~> 5.40" }
    random = { source = "hashicorp/random", version = "~> 3.6" }
  }
}

provider "aws" {
  region = var.region
  default_tags { tags = var.tags }
}

data "aws_caller_identity" "me" {}

data "aws_ssm_parameter" "al2023" {
  name = "/aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-x86_64"
}

# ---------------- secrets ----------------
resource "random_password" "db" {
  length  = 32
  special = false
}

resource "random_password" "admin" {
  length  = 24
  special = false
}

resource "aws_kms_key" "paysec" {
  description         = "${var.name} data encryption"
  enable_key_rotation = true
}

resource "aws_secretsmanager_secret" "env" {
  name_prefix = "${var.name}-env-"
  kms_key_id  = aws_kms_key.paysec.arn
}

resource "aws_secretsmanager_secret_version" "env" {
  secret_id = aws_secretsmanager_secret.env.id
  secret_string = jsonencode(merge({
    COMPOSE_PROFILES      = ""
    DATABASE_URL          = "postgresql+psycopg://paysec:${random_password.db.result}@${aws_db_instance.paysec.address}:5432/paysec?sslmode=require"
    PAYSEC_ADMIN_PASSWORD = random_password.admin.result
    PAYSEC_BIND           = "0.0.0.0"
    PAYSEC_SECURE_COOKIE  = "1"
    PAYSEC_PROXY_HOPS     = "1" # the load balancer, so the audit log shows the person's own address
    PAYSEC_DEMO           = var.demo_mode ? "1" : "0"
    PAYSEC_SCAN_SOURCE    = "/srv/code-to-scan"
  }, var.extra_env))
}

# ---------------- package bucket ----------------
resource "aws_s3_bucket" "pkg" {
  bucket_prefix = "${var.name}-package-"
  force_destroy = true
}

resource "aws_s3_bucket_public_access_block" "pkg" {
  bucket                  = aws_s3_bucket.pkg.id
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

resource "aws_s3_bucket_server_side_encryption_configuration" "pkg" {
  bucket = aws_s3_bucket.pkg.id
  rule {
    apply_server_side_encryption_by_default {
      sse_algorithm     = "aws:kms"
      kms_master_key_id = aws_kms_key.paysec.arn
    }
  }
}

resource "aws_s3_bucket_versioning" "pkg" {
  bucket = aws_s3_bucket.pkg.id
  versioning_configuration { status = "Enabled" }
}

resource "aws_s3_bucket_logging" "pkg" {
  bucket        = aws_s3_bucket.pkg.id
  target_bucket = var.access_log_bucket
  target_prefix = "${var.name}/package/"
}

resource "aws_s3_object" "pkg" {
  bucket = aws_s3_bucket.pkg.id
  key    = "paysec-review-product.zip"
  source = var.package_file
  etag   = filemd5(var.package_file)
}

# ---------------- network ----------------
resource "aws_security_group" "alb" {
  name_prefix = "${var.name}-alb-"
  description = "PaySec load balancer"
  vpc_id      = var.vpc_id
  ingress {
    description = "HTTPS from allowed networks"
    from_port   = 443
    to_port     = 443
    protocol    = "tcp"
    cidr_blocks = var.allowed_cidrs
  }
  egress {
    description = "To the PaySec host only"
    from_port   = 8080
    to_port     = 8080
    protocol    = "tcp"
    cidr_blocks = [data.aws_vpc.this.cidr_block]
  }
}

data "aws_vpc" "this" {
  id = var.vpc_id
}

resource "aws_security_group" "app" {
  name_prefix = "${var.name}-app-"
  description = "PaySec host"
  vpc_id      = var.vpc_id
  ingress {
    description     = "Web app from the load balancer only"
    from_port       = 8080
    to_port         = 8080
    protocol        = "tcp"
    security_groups = [aws_security_group.alb.id]
  }
  egress {
    description = "HTTPS out (SSM, S3, Secrets Manager, image pulls, Git hosts)"
    from_port   = 443
    to_port     = 443
    protocol    = "tcp"
    cidr_blocks = var.outbound_https_cidrs
  }
  egress {
    description = "PostgreSQL to RDS"
    from_port   = 5432
    to_port     = 5432
    protocol    = "tcp"
    cidr_blocks = [data.aws_vpc.this.cidr_block]
  }
}

resource "aws_security_group" "db" {
  name_prefix = "${var.name}-db-"
  description = "PaySec database"
  vpc_id      = var.vpc_id
  ingress {
    description     = "PostgreSQL from the PaySec host only"
    from_port       = 5432
    to_port         = 5432
    protocol        = "tcp"
    security_groups = [aws_security_group.app.id]
  }
}

# ---------------- database ----------------
resource "aws_db_subnet_group" "paysec" {
  name_prefix = "${var.name}-"
  subnet_ids  = var.private_subnet_ids
}

resource "aws_db_parameter_group" "paysec" {
  name_prefix = "${var.name}-pg16-"
  family      = "postgres16"
  parameter {
    name  = "rds.force_ssl"
    value = "1"
  }
}

resource "aws_db_instance" "paysec" {
  identifier_prefix            = "${var.name}-"
  engine                       = "postgres"
  engine_version               = "16"
  instance_class               = var.db_instance_class
  allocated_storage            = 50
  max_allocated_storage        = 500
  storage_encrypted            = true
  iam_database_authentication_enabled = true # allows it; PaySec itself signs in with the password from Secrets Manager
  kms_key_id                   = aws_kms_key.paysec.arn
  db_name                      = "paysec"
  username                     = "paysec"
  password                     = random_password.db.result
  db_subnet_group_name         = aws_db_subnet_group.paysec.name
  parameter_group_name         = aws_db_parameter_group.paysec.name
  vpc_security_group_ids       = [aws_security_group.db.id]
  publicly_accessible          = false
  multi_az                     = var.db_multi_az
  backup_retention_period      = 14
  deletion_protection          = true
  skip_final_snapshot          = false
  final_snapshot_identifier    = "${var.name}-final-${formatdate("YYYYMMDDhhmm", timestamp())}"
  copy_tags_to_snapshot        = true
  auto_minor_version_upgrade   = true
  performance_insights_enabled = true
  performance_insights_kms_key_id = aws_kms_key.paysec.arn
  lifecycle { ignore_changes = [final_snapshot_identifier] }
}

# ---------------- host ----------------
resource "aws_iam_role" "host" {
  name_prefix = "${var.name}-host-"
  assume_role_policy = jsonencode({
    Version   = "2012-10-17"
    Statement = [{ Effect = "Allow", Principal = { Service = "ec2.amazonaws.com" }, Action = "sts:AssumeRole" }]
  })
}

resource "aws_iam_role_policy_attachment" "ssm" {
  role       = aws_iam_role.host.name
  policy_arn = "arn:aws:iam::aws:policy/AmazonSSMManagedInstanceCore"
}

resource "aws_iam_role_policy" "host" {
  role = aws_iam_role.host.id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      { Effect = "Allow", Action = ["secretsmanager:GetSecretValue"], Resource = [aws_secretsmanager_secret.env.arn] },
      { Effect = "Allow", Action = ["s3:GetObject"], Resource = ["${aws_s3_bucket.pkg.arn}/*"] },
      { Effect = "Allow", Action = ["kms:Decrypt"], Resource = [aws_kms_key.paysec.arn] },
    ]
  })
}

resource "aws_iam_instance_profile" "host" {
  name_prefix = "${var.name}-host-"
  role        = aws_iam_role.host.name
}

resource "aws_instance" "host" {
  ami                    = data.aws_ssm_parameter.al2023.value
  instance_type          = var.instance_type
  subnet_id              = var.private_subnet_ids[0]
  vpc_security_group_ids = [aws_security_group.app.id]
  iam_instance_profile   = aws_iam_instance_profile.host.name
  monitoring             = true
  user_data_replace_on_change = true
  user_data = templatefile("${path.module}/user-data.sh.tftpl", {
    region     = var.region
    secret_arn = aws_secretsmanager_secret.env.arn
    bucket     = aws_s3_bucket.pkg.id
    key        = aws_s3_object.pkg.key
    etag       = aws_s3_object.pkg.etag
  })
  metadata_options {
    http_tokens   = "required" # IMDSv2 only
    http_endpoint = "enabled"
  }
  root_block_device {
    volume_size = var.disk_gb
    volume_type = "gp3"
    encrypted   = true
    kms_key_id  = aws_kms_key.paysec.arn
  }
  tags       = { Name = "${var.name}-host" }
  depends_on = [aws_secretsmanager_secret_version.env, aws_iam_role_policy.host]
}

# ---------------- internal load balancer ----------------
resource "aws_lb" "paysec" {
  name_prefix                = substr(var.name, 0, 6)
  internal                   = true
  load_balancer_type         = "application"
  subnets                    = var.private_subnet_ids
  security_groups            = [aws_security_group.alb.id]
  drop_invalid_header_fields = true
  idle_timeout               = 300
}

resource "aws_lb_target_group" "app" {
  name_prefix = substr(var.name, 0, 6)
  port        = 8080
  protocol    = "HTTP"
  vpc_id      = var.vpc_id
  health_check {
    path    = "/api/health"
    matcher = "200"
  }
}

resource "aws_lb_target_group_attachment" "app" {
  target_group_arn = aws_lb_target_group.app.arn
  target_id        = aws_instance.host.id
  port             = 8080
}

resource "aws_lb_listener" "https" {
  load_balancer_arn = aws_lb.paysec.arn
  port              = 443
  protocol          = "HTTPS"
  ssl_policy        = "ELBSecurityPolicy-TLS13-1-2-2021-06"
  certificate_arn   = var.acm_certificate_arn
  default_action {
    type             = "forward"
    target_group_arn = aws_lb_target_group.app.arn
  }
}
