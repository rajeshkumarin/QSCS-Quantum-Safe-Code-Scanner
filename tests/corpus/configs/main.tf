resource "aws_lb_listener" "legacy" {  # QSCS-EXPECT[PQC016,PQC008]
  load_balancer_arn = aws_lb.main.arn
  port              = 443
  protocol          = "HTTPS"
}

resource "aws_lb_listener" "modern" {
  port       = 443
  protocol   = "HTTPS"
  ssl_policy = "ELBSecurityPolicy-TLS13-1-2-Res-PQ-2025-09"
}

resource "aws_lb_listener" "classic" {
  protocol   = "HTTPS"
  ssl_policy = "ELBSecurityPolicy-TLS13-1-2-2021-06"  # QSCS-EXPECT[PQC016]
}

resource "tls_private_key" "ca" {
  algorithm = "RSA"  # QSCS-EXPECT[PQC001]
  rsa_bits  = 4096
}

resource "aws_kms_key" "sign" {
  customer_master_key_spec = "ECC_NIST_P256"  # QSCS-EXPECT[PQC002]
}

resource "aws_kms_key" "pq" {
  customer_master_key_spec = "ML_DSA_65"  # QSCS-EXPECT[PQC010]
}

resource "google_compute_ssl_policy" "old" {
  min_tls_version = "TLS_1_0"  # QSCS-EXPECT[PQC008]
}
