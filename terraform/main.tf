# PLANTED VULN-7: an S3 bucket anyone on the internet can read.
#
# This file is NEVER applied. It exists so the IaC scanner (Checkov, Phase 2)
# has a realistic cloud misconfiguration to catch. Problems planted here:
#   - Public access block disabled, so the bucket can be made public
#   - Bucket policy grants s3:GetObject to "*" (everyone)
#   - No server-side encryption, no versioning, no access logging

terraform {
  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "~> 5.0"
    }
  }
}

provider "aws" {
  region = "eu-west-1"
}

resource "aws_s3_bucket" "notes_exports" {
  bucket = "vulnnotes-exports-demo"
}

resource "aws_s3_bucket_public_access_block" "notes_exports" {
  bucket                  = aws_s3_bucket.notes_exports.id
  block_public_acls       = false
  block_public_policy     = false
  ignore_public_acls      = false
  restrict_public_buckets = false
}

resource "aws_s3_bucket_policy" "public_read" {
  bucket = aws_s3_bucket.notes_exports.id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Sid       = "PublicRead"
      Effect    = "Allow"
      Principal = "*"
      Action    = "s3:GetObject"
      Resource  = "${aws_s3_bucket.notes_exports.arn}/*"
    }]
  })
}
