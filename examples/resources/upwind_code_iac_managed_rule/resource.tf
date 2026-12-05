# Settings on an Upwind-managed IaC rule. Only the attributes set here are
# managed. Destroying this resource leaves the rule as it is.
resource "upwind_code_iac_managed_rule" "imdsv1" {
  rule_id  = "AWS-0000"
  status   = "enabled"
  severity = "critical"
}
