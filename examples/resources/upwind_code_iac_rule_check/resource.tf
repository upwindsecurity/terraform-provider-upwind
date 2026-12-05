# One Rego check of a custom IaC rule. A rule holds up to 10 checks, each on
# exactly one platform.
resource "upwind_code_iac_rule_check" "public_acl" {
  rule_id     = upwind_code_iac_rule.public_buckets.id
  name        = "Bucket ACL is public"
  description = "Flags S3 buckets whose ACL grants public read access."
  platforms   = ["terraform"]

  rego = <<-REGO
    deny contains res if {
      some bucket in input.aws.s3.buckets
      bucket.acl.value == "public-read"
      res := result.new("Bucket is public", bucket.acl)
    }
  REGO
}
