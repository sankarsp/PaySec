output "url" {
  description = "Point your internal DNS name (the one on the ACM certificate) at this load balancer"
  value       = "https://${aws_lb.paysec.dns_name}"
}

output "instance_id" {
  value = aws_instance.host.id
}

output "admin_console" {
  description = "Open a shell on the host without SSH"
  value       = "aws ssm start-session --target ${aws_instance.host.id} --region ${var.region}"
}

output "settings_secret_arn" {
  description = "Secrets Manager secret holding .env, including the first admin password (PAYSEC_ADMIN_PASSWORD)"
  value       = aws_secretsmanager_secret.env.arn
}

output "database_endpoint" {
  value = aws_db_instance.paysec.address
}
