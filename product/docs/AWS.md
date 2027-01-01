# Running PaySec Review on AWS

Everything is created in the bank's **own AWS account and VPC**. Code, findings and the database stay there, and nothing goes to SP Sankar.

| Option | Good for | What you get |
|---|---|---|
| **A. Terraform: EC2 + RDS** (`deploy/aws/terraform`) | Trials and most teams. About 30 minutes. | One EC2 host running Docker Compose (app + sealed scanner), Amazon RDS PostgreSQL, internal ALB with your ACM certificate, Secrets Manager, KMS, SSM access |
| **B. Amazon EKS** (`deploy/aws/eks`) | Banks already running EKS | App and sealed scanner pods, EFS shared storage, internal ALB, RDS |

## A. Terraform: EC2 + RDS

```
VPC (existing, private subnets only)
 ├─ Internal ALB :443 (ACM cert, TLS 1.2/1.3 policy)  ← allowed_cidrs only
 │    └─ EC2 host :8080  (Amazon Linux 2023, IMDSv2, encrypted gp3, no public IP, no SSH)
 │         ├─ app       (web app + API)
 │         └─ scanner   (no network, read-only code)
 ├─ Amazon RDS PostgreSQL 16 (encrypted with KMS, SSL forced, 14-day backups, deletion protection)
 ├─ Secrets Manager: all settings incl. DB and admin passwords
 └─ S3 (private, KMS-encrypted): the PaySec package
```

**You need:** Terraform 1.5+, AWS credentials with rights to create these resources, an existing VPC with two private subnets in different AZs and outbound internet through NAT (for the first image build and SSM), and an ACM certificate for the host name you'll use (for example `paysec.bank.internal`).

1. Put the package zip (`paysec-review-product.zip`) next to the `product` folder, or set `package_file`.
2. `cd deploy/aws/terraform && cp terraform.tfvars.example terraform.tfvars`, then edit the VPC, subnets, allowed networks, certificate, access-log bucket, and where the host may connect out (`outbound_https_cidrs`, usually your proxy).
3. `terraform init && terraform plan`, then `terraform apply`.
4. Point your internal DNS name at the `url` output (ALB DNS name).
5. Get the first admin password from the Secrets Manager secret in `settings_secret_arn` (key `PAYSEC_ADMIN_PASSWORD`). Sign in, then add people or set up SSO.
6. Install the licence:
   `aws ssm start-session --target <instance_id>`, then
   `sudo docker compose -f /opt/paysec/product/docker-compose.yml cp /path/licence.json app:/data/licence.json && sudo docker compose -f /opt/paysec/product/docker-compose.yml restart app`

**Scanning code on AWS:** use **Git repository** (set `PAYSEC_GIT_TOKEN` and `PAYSEC_GIT_HOSTS` in `extra_env`), **Upload code (.zip)**, or copy code to `/srv/code-to-scan` on the host and scan `/scan/<folder>`.

**Updating:** replace the zip and run `terraform apply`. The host is rebuilt from the new package. The database is kept in RDS.

**Cost (us-east-1, on-demand, rough):** m6i.xlarge about $140/month, db.t4g.medium single-AZ about $55/month (Multi-AZ about $110), internal ALB about $20/month, plus storage. Stop the EC2 instance between trial sessions to save most of it.

**Removing:** RDS has deletion protection. Turn it off in `main.tf` first, then `terraform destroy`. A final snapshot is kept.

## B. Amazon EKS

`deploy/aws/eks/paysec.yaml` has the app, the sealed scanner pod with a deny-all NetworkPolicy, an EFS-backed shared volume, a Service and an internal ALB Ingress.

1. Push the image to ECR: `docker build -t <account>.dkr.ecr.<region>.amazonaws.com/paysec-review:1.5.2 . && docker push …`
2. Install the **EFS CSI driver** (StorageClass `efs-sc`) and the **AWS Load Balancer Controller**. Make sure network policies are enforced (VPC CNI network policy agent, or Calico). Without it, the scanner pod isn't sealed.
3. Create an RDS PostgreSQL 16 database (as in option A) and a `.env` containing at least `DATABASE_URL=postgresql+psycopg://paysec:<pw>@<rds-endpoint>:5432/paysec?sslmode=require` and `PAYSEC_ADMIN_PASSWORD`.
4. `kubectl create namespace paysec && kubectl -n paysec create secret generic paysec-env --from-env-file=.env` (or sync from Secrets Manager with the Secrets Store CSI driver).
5. Replace `<ECR_IMAGE>` and `<ACM_CERT_ARN>` in the manifest, then `kubectl apply -f deploy/aws/eks/paysec.yaml`.

## Same product, different settings

| Setting | Any computer | AWS |
|---|---|---|
| Database | SQLite (start script) or bundled PostgreSQL (Docker) | Amazon RDS PostgreSQL |
| Scans | In-process (start script) or sealed scanner (Docker) | Sealed scanner |
| Code arrives by | Folder, upload, Git, sample | Git, upload, sample, or folder on the host |
| Sign-in | Demo people or local accounts | Local accounts or SSO (Entra ID, Okta) |
| Backups | Nightly dump (Docker) | RDS automated backups and snapshots |
