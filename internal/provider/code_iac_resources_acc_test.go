package provider

import (
	"context"
	"fmt"
	"testing"

	"github.com/hashicorp/terraform-plugin-testing/helper/resource"
	"github.com/hashicorp/terraform-plugin-testing/plancheck"
	"github.com/hashicorp/terraform-plugin-testing/terraform"

	"github.com/upwindsecurity/terraform-provider-upwind/internal/client"
)

const testAccIacRego = `deny contains res if {
  some bucket in input.aws.s3.buckets
  bucket.acl.value == "public-read"
  res := result.new("Bucket is public", bucket.acl)
}`

// Custom rule plus one check: create, empty re-plan, import, update (scope removed), destroy.
func TestAccCodeIacRuleAndCheck(t *testing.T) {
	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { testAccPreCheck(t) },
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		CheckDestroy: testAccCheckDestroyed(t, "upwind_code_iac_rule",
			func(c *client.Client, rs *terraform.ResourceState) error {
				_, err := c.GetIacRule(context.Background(), rs.Primary.ID)
				return err
			}),
		Steps: []resource.TestStep{
			{
				Config: testAccIacRuleConfig("high", `scope = { exclusions = { file_paths = ["modules/legacy/**"] } }`),
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckResourceAttr("upwind_code_iac_rule.test", "status", "enabled"),
					resource.TestCheckResourceAttr("upwind_code_iac_rule.test", "scope.exclusions.file_paths.#", "1"),
					resource.TestCheckNoResourceAttr("upwind_code_iac_rule.test", "scope.exclusions.resource_kinds"),
					resource.TestCheckResourceAttrSet("upwind_code_iac_rule_check.test", "id"),
					resource.TestCheckResourceAttrSet("upwind_code_iac_rule_check.test", "validation.status"),
					resource.TestCheckResourceAttr("upwind_code_iac_rule_check.test", "cloud_provider", "aws"),
				),
			},
			// The framework already re-plans after each step and fails on a non-empty plan: that covers
			// a server-rewritten rego, or [] read back against an unset list.
			{ResourceName: "upwind_code_iac_rule.test", ImportState: true, ImportStateVerify: true,
				ImportStateVerifyIgnore: []string{"last_modifier_id", "update_time"}},
			{ResourceName: "upwind_code_iac_rule_check.test", ImportState: true, ImportStateVerify: true,
				ImportStateIdFunc: func(s *terraform.State) (string, error) {
					rs := s.RootModule().Resources["upwind_code_iac_rule_check.test"]
					return rs.Primary.Attributes["rule_id"] + "/" + rs.Primary.ID, nil
				},
				ImportStateVerifyIgnore: []string{"last_modifier_id", "update_time", "validation"}},
			{
				Config: testAccIacRuleConfig("critical", ""),
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckResourceAttr("upwind_code_iac_rule.test", "severity", "critical"),
					resource.TestCheckNoResourceAttr("upwind_code_iac_rule.test", "scope"),
				),
			},
			// Descriptions set and the rego edited in place: the check keeps its id.
			{
				Config: testAccIacRuleFullConfig(`description = "rule desc"`, `description = "check desc"`, "terraform", testAccIacRego2),
				ConfigPlanChecks: resource.ConfigPlanChecks{PreApply: []plancheck.PlanCheck{
					plancheck.ExpectResourceAction("upwind_code_iac_rule_check.test", plancheck.ResourceActionUpdate),
				}},
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckResourceAttr("upwind_code_iac_rule.test", "description", "rule desc"),
					resource.TestCheckResourceAttr("upwind_code_iac_rule_check.test", "description", "check desc"),
				),
			},
			// Descriptions removed again.
			{
				Config: testAccIacRuleFullConfig("", "", "terraform", testAccIacRego2),
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckNoResourceAttr("upwind_code_iac_rule.test", "description"),
					resource.TestCheckNoResourceAttr("upwind_code_iac_rule_check.test", "description"),
				),
			},
			// A platform change cannot be an update: the check is replaced.
			{
				Config: testAccIacRuleFullConfig("", "", "cloudformation", testAccIacRego2),
				ConfigPlanChecks: resource.ConfigPlanChecks{PreApply: []plancheck.PlanCheck{
					plancheck.ExpectResourceAction("upwind_code_iac_rule_check.test", plancheck.ResourceActionDestroyBeforeCreate),
				}},
			},
		},
	})
}

func testAccIacRuleConfig(severity, scope string) string {
	return fmt.Sprintf(`
resource "upwind_code_iac_rule" "test" {
  name     = "tf-acc-test-iac-rule"
  severity = %q
  %s
}

resource "upwind_code_iac_rule_check" "test" {
  rule_id   = upwind_code_iac_rule.test.id
  platforms = ["terraform"]
  rego      = %q
}
`, severity, scope, testAccIacRego)
}

const testAccIacRego2 = `deny contains res if {
  some bucket in input.aws.s3.buckets
  bucket.acl.value == "public-read-write"
  res := result.new("Bucket is publicly writable", bucket.acl)
}`

func testAccIacRuleFullConfig(ruleDesc, checkDesc, platform, rego string) string {
	return fmt.Sprintf(`
resource "upwind_code_iac_rule" "test" {
  name     = "tf-acc-test-iac-rule"
  severity = "critical"
  %s
}

resource "upwind_code_iac_rule_check" "test" {
  rule_id   = upwind_code_iac_rule.test.id
  platforms = [%q]
  rego      = %q
  %s
}
`, ruleDesc, platform, rego, checkDesc)
}

// A built-in rule is set to the values it already holds, because destroy cannot put it back.
func TestAccCodeIacManagedRule(t *testing.T) {
	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { testAccPreCheck(t) },
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		Steps: []resource.TestStep{{
			Config: `
data "upwind_code_iac_rules" "builtin" {
  max_results = 1
  filters = [{ field = "managed_by", operator = "eq", value = ["upwind"] }]
}

data "upwind_code_iac_rules" "many" {
  max_results = 150
}

resource "upwind_code_iac_managed_rule" "test" {
  rule_id  = data.upwind_code_iac_rules.builtin.rules[0].rule_id
  severity = data.upwind_code_iac_rules.builtin.rules[0].severity
  status   = data.upwind_code_iac_rules.builtin.rules[0].status
}
`,
			Check: resource.ComposeAggregateTestCheckFunc(
				resource.TestCheckResourceAttr("data.upwind_code_iac_rules.builtin", "rules.0.managed_by", "upwind"),
				resource.TestCheckResourceAttrPair("upwind_code_iac_managed_rule.test", "severity",
					"data.upwind_code_iac_rules.builtin", "rules.0.severity"),
				resource.TestCheckNoResourceAttr("upwind_code_iac_managed_rule.test", "scope"),
				// More than one page: a single limit=150 request is rejected by the API.
				resource.TestCheckResourceAttr("data.upwind_code_iac_rules.many", "rules.#", "150"),
			),
		}, {
			// Import records only the rule, so the managed attributes cannot match the state.
			ResourceName: "upwind_code_iac_managed_rule.test", ImportState: true, ImportStateVerify: true,
			ImportStateVerifyIgnore: []string{"severity", "status"},
		}},
	})
}
