variable "region" {
  type    = string
  default = "us-east-1"
}

variable "name" {
  description = "Prefix for every resource"
  type        = string
  default     = "paysec"
}

variable "vpc_id" {
  description = "Existing VPC to deploy into"
  type        = string
}

variable "private_subnet_ids" {
  description = "At least two private subnets in different AZs (for the internal ALB and RDS). They need outbound internet through a NAT gateway or proxy for the first build, unless you use your own image mirror."
  type        = list(string)
}

variable "allowed_cidrs" {
  description = "Networks allowed to reach the PaySec web app through the internal load balancer (e.g. the bank's corporate range)"
  type        = list(string)
}

variable "outbound_https_cidrs" {
  description = "Where the PaySec host may connect out to over HTTPS. Best: your outbound proxy or VPC endpoints. No default, so that open internet access is a choice someone made."
  type        = list(string)
}

variable "access_log_bucket" {
  description = "Your existing S3 bucket for access logs (most banks have a central one). It must allow the S3 logging service to write to it."
  type        = string
}

variable "acm_certificate_arn" {
  description = "ACM certificate for the PaySec host name (e.g. paysec.bank.internal)"
  type        = string
}

variable "instance_type" {
  type    = string
  default = "m6i.xlarge" # 4 vCPU, 16 GB
}

variable "disk_gb" {
  type    = number
  default = 100
}

variable "db_instance_class" {
  type    = string
  default = "db.t4g.medium"
}

variable "db_multi_az" {
  type    = bool
  default = false # set true for production
}

variable "package_file" {
  description = "Path to the PaySec Review package zip on the machine running terraform"
  type        = string
  default     = "../../../../paysec-review-product.zip"
}

variable "demo_mode" {
  description = "Seed demo people for every role and the SamplePay app. Never for production."
  type        = bool
  default     = false
}

variable "extra_env" {
  description = "Extra settings for .env (SSO, Jira, ServiceNow, Splunk, Sentinel, Git). Values are stored in Secrets Manager."
  type        = map(string)
  default     = {}
  sensitive   = true
}

variable "tags" {
  type    = map(string)
  default = { Application = "PaySec Review" }
}
