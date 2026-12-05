# A custom IaC rule. Its Rego checks are separate upwind_code_iac_rule_check resources.
resource "upwind_code_iac_rule" "public_buckets" {
  name        = "S3 buckets must not be public"
  description = "Public buckets expose data to anyone on the internet."
  severity    = "high"

  scope = {
    exclusions = {
      file_paths     = ["modules/legacy/**"]
      resource_names = ["*-public-site"]
    }
  }
}
