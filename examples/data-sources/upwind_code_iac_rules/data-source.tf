# Find Upwind-managed rules by name, to manage them with
# upwind_code_iac_managed_rule.
data "upwind_code_iac_rules" "imdsv1" {
  max_results = 10

  filters = [
    {
      field    = "managed_by"
      operator = "eq"
      value    = ["upwind"]
    },
    {
      field    = "name"
      operator = "contains"
      value    = ["IMDSv1"]
    },
  ]
}

resource "upwind_code_iac_managed_rule" "imdsv1" {
  rule_id  = data.upwind_code_iac_rules.imdsv1.rules[0].rule_id
  severity = "critical"
}
