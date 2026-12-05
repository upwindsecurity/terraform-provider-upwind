package provider

import (
	"context"
	"testing"

	"github.com/hashicorp/terraform-plugin-framework/types"

	"github.com/upwindsecurity/terraform-provider-upwind/internal/client"
)

// The API returns all three exclusion lists, [] when unset; state must keep the shape the HCL used.
func TestIacScopeToModel(t *testing.T) {
	ctx := context.Background()
	strs := func(v ...string) types.Set { s, _ := types.SetValueFrom(ctx, types.StringType, v); return s }
	null := types.SetNull(types.StringType)
	apiScope := func(files ...string) *client.IacRuleScope {
		return &client.IacRuleScope{Exclusions: &client.IacRuleExclusions{
			FilePaths: files, ResourceKinds: []string{}, ResourceNames: []string{}}}
	}

	cases := []struct {
		name  string
		api   *client.IacRuleScope
		prior *codeIacRuleScopeModel
		want  *codeIacRuleScopeModel
	}{
		{"unset stays unset", apiScope(), nil, nil},
		{"scope = {} survives", apiScope(), &codeIacRuleScopeModel{}, &codeIacRuleScopeModel{}},
		{"one list set, the others stay null", apiScope("a/**"),
			&codeIacRuleScopeModel{Exclusions: &codeIacRuleExclusionsModel{FilePaths: strs("a/**"), ResourceKinds: null, ResourceNames: null}},
			&codeIacRuleScopeModel{Exclusions: &codeIacRuleExclusionsModel{FilePaths: strs("a/**"), ResourceKinds: null, ResourceNames: null}}},
		{"an explicit [] stays []", apiScope(),
			&codeIacRuleScopeModel{Exclusions: &codeIacRuleExclusionsModel{FilePaths: strs(), ResourceKinds: null, ResourceNames: null}},
			&codeIacRuleScopeModel{Exclusions: &codeIacRuleExclusionsModel{FilePaths: strs(), ResourceKinds: null, ResourceNames: null}}},
		{"import with patterns builds the object", apiScope("a/**"), nil,
			&codeIacRuleScopeModel{Exclusions: &codeIacRuleExclusionsModel{FilePaths: strs("a/**"), ResourceKinds: null, ResourceNames: null}}},
		{"patterns added in the console show as drift", apiScope("a/**"), &codeIacRuleScopeModel{},
			&codeIacRuleScopeModel{Exclusions: &codeIacRuleExclusionsModel{FilePaths: strs("a/**"), ResourceKinds: null, ResourceNames: null}}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, diags := iacScopeToModel(ctx, tc.api, tc.prior)
			if diags.HasError() {
				t.Fatalf("diags: %v", diags)
			}
			if !scopeEqual(got, tc.want) {
				t.Errorf("got %+v, want %+v", got, tc.want)
			}
		})
	}
}

func scopeEqual(a, b *codeIacRuleScopeModel) bool {
	if a == nil || b == nil {
		return a == b
	}
	if a.Exclusions == nil || b.Exclusions == nil {
		return a.Exclusions == b.Exclusions
	}
	x, y := a.Exclusions, b.Exclusions
	return x.FilePaths.Equal(y.FilePaths) && x.ResourceKinds.Equal(y.ResourceKinds) && x.ResourceNames.Equal(y.ResourceNames)
}

// Every removed exclusion must go out as [] so the PATCH, which replaces the scope, clears it.
func TestIacScopeToAPI_NeverSendsNull(t *testing.T) {
	got, diags := iacScopeToAPI(context.Background(), nil)
	if diags.HasError() {
		t.Fatalf("diags: %v", diags)
	}
	ex := got.Exclusions
	if ex.FilePaths == nil || ex.ResourceKinds == nil || ex.ResourceNames == nil {
		t.Errorf("a nil list marshals as null: %+v", ex)
	}
}

func TestIacCheckToModel_DescriptionNullEmpty(t *testing.T) {
	ctx := context.Background()
	check := &client.IacCheck{CheckID: "C-1", RuleID: "R-1", Platforms: []string{"terraform"}}
	m, diags := iacCheckToModel(ctx, check, codeIacRuleCheckResourceModel{Description: types.StringNull()})
	if diags.HasError() {
		t.Fatalf("diags: %v", diags)
	}
	if !m.Description.IsNull() || m.Services.IsNull() || m.Validation.IsNull() {
		t.Errorf("description should be null, services and validation known: %+v", m)
	}
}
