package provider

import (
	"context"
	"testing"

	"github.com/hashicorp/terraform-plugin-framework/types"

	"github.com/upwindsecurity/terraform-provider-upwind/internal/client"
)

// A managed rule must never write, or report, an attribute the configuration leaves out.
func TestManagedRule_OnlyConfiguredAttributes(t *testing.T) {
	ctx := context.Background()
	cfg := codeIacManagedRuleResourceModel{
		RuleID:   types.StringValue("IAC-RULE-1"),
		Status:   types.StringValue("disabled"),
		Severity: types.StringNull(),
	}

	req, diags := managedRuleToAPI(ctx, cfg)
	if diags.HasError() {
		t.Fatalf("diags: %v", diags)
	}
	if req.Status == nil || *req.Status != "disabled" || req.Severity != nil || req.Scope != nil {
		t.Errorf("request sends unmanaged fields or drops managed ones: %+v", req)
	}

	rule := &client.IacRule{RuleID: "IAC-RULE-1", Status: "disabled", Severity: "critical",
		Scope: &client.IacRuleScope{Exclusions: &client.IacRuleExclusions{FilePaths: []string{"x/**"}}}}
	m, diags := managedRuleToModel(ctx, rule, cfg)
	if diags.HasError() {
		t.Fatalf("diags: %v", diags)
	}
	if m.Status.ValueString() != "disabled" || !m.Severity.IsNull() || m.Scope != nil {
		t.Errorf("state reports unmanaged attributes: %+v", m)
	}
}
