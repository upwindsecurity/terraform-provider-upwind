package provider

import (
	"context"
	"fmt"

	"github.com/hashicorp/terraform-plugin-framework-validators/stringvalidator"
	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/planmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/stringdefault"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/stringplanmodifier"
	"github.com/hashicorp/terraform-plugin-framework/schema/validator"
	"github.com/hashicorp/terraform-plugin-framework/types"

	"github.com/upwindsecurity/terraform-provider-upwind/internal/client"
)

var (
	_ resource.Resource                = &CodeIacRuleResource{}
	_ resource.ResourceWithConfigure   = &CodeIacRuleResource{}
	_ resource.ResourceWithImportState = &CodeIacRuleResource{}
)

// iacBetaNote heads the docs of every IaC type while the API behind them is in beta.
const iacBetaNote = "~> **Beta:** the Custom IaC Rules API is in beta and may change before general availability.\n\n"

var iacSeverities = []string{"low", "medium", "high", "critical"}

func NewCodeIacRuleResource() resource.Resource {
	return &CodeIacRuleResource{}
}

// CodeIacRuleResource implements upwind_code_iac_rule: a custom IaC rule, without its checks.
type CodeIacRuleResource struct {
	client *client.Client
}

type codeIacRuleResourceModel struct {
	ID             types.String           `tfsdk:"id"`
	Name           types.String           `tfsdk:"name"`
	Description    types.String           `tfsdk:"description"`
	Severity       types.String           `tfsdk:"severity"`
	Status         types.String           `tfsdk:"status"`
	Scope          *codeIacRuleScopeModel `tfsdk:"scope"`
	CreatorID      types.String           `tfsdk:"creator_id"`
	LastModifierID types.String           `tfsdk:"last_modifier_id"`
	CreateTime     types.String           `tfsdk:"create_time"`
	UpdateTime     types.String           `tfsdk:"update_time"`
}

type codeIacRuleScopeModel struct {
	Exclusions *codeIacRuleExclusionsModel `tfsdk:"exclusions"`
}

type codeIacRuleExclusionsModel struct {
	FilePaths     types.Set `tfsdk:"file_paths"`
	ResourceKinds types.Set `tfsdk:"resource_kinds"`
	ResourceNames types.Set `tfsdk:"resource_names"`
}

func (r *CodeIacRuleResource) Metadata(ctx context.Context, req resource.MetadataRequest, resp *resource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_code_iac_rule"
}

func (r *CodeIacRuleResource) Schema(ctx context.Context, req resource.SchemaRequest, resp *resource.SchemaResponse) {
	patterns := func(desc string) schema.SetAttribute {
		return schema.SetAttribute{Optional: true, ElementType: types.StringType, MarkdownDescription: desc}
	}
	resp.Schema = schema.Schema{
		MarkdownDescription: iacBetaNote + "Manages a custom IaC rule: a named group of Rego checks that Upwind code scans run on " +
			"IaC files. Add checks with `upwind_code_iac_rule_check`. By default an organization holds up to 100 " +
			"custom rules.\n\n" +
			"Requires the Code permissions `ListIacRules`, `CreateIacRule`, `UpdateIacRule` and `DeleteIacRule` (Editor role).",
		Attributes: map[string]schema.Attribute{
			"id": schema.StringAttribute{
				Computed:            true,
				MarkdownDescription: "The rule's `rule_id`.",
				PlanModifiers:       []planmodifier.String{stringplanmodifier.UseStateForUnknown()},
			},
			"name": schema.StringAttribute{
				Required:            true,
				MarkdownDescription: "The name of this rule.",
			},
			"description": schema.StringAttribute{
				Optional:            true,
				MarkdownDescription: "The description of this rule.",
			},
			"severity": schema.StringAttribute{
				Required:            true,
				MarkdownDescription: "The severity of this rule's findings: `low`, `medium`, `high` or `critical`.",
				Validators:          []validator.String{stringvalidator.OneOf(iacSeverities...)},
			},
			"status": schema.StringAttribute{
				Optional:            true,
				Computed:            true,
				Default:             stringdefault.StaticString("enabled"),
				MarkdownDescription: "`enabled` or `disabled`. Scans skip a disabled rule. Defaults to `enabled`.",
				Validators:          []validator.String{stringvalidator.OneOf("enabled", "disabled")},
			},
			"scope": schema.SingleNestedAttribute{
				Optional:            true,
				MarkdownDescription: "The files and resources this rule ignores: a finding that matches any exclusion is not reported.",
				Attributes: map[string]schema.Attribute{
					"exclusions": schema.SingleNestedAttribute{
						Optional:            true,
						MarkdownDescription: "The patterns of the files and resources this rule ignores.",
						Attributes: map[string]schema.Attribute{
							"file_paths":     patterns("Glob patterns matched against the finding's file path, case-sensitive."),
							"resource_kinds": patterns("Resource types or glob patterns, case-insensitive."),
							"resource_names": patterns("Resource names or glob patterns, case-insensitive."),
						},
					},
				},
			},
			"creator_id": schema.StringAttribute{
				Computed:            true,
				MarkdownDescription: "The email or API client ID that created this rule.",
				PlanModifiers:       []planmodifier.String{stringplanmodifier.UseStateForUnknown()},
			},
			// No UseStateForUnknown on the two below: a write to the rule or any of its checks changes them.
			"last_modifier_id": schema.StringAttribute{
				Computed:            true,
				MarkdownDescription: "The email or API client ID that last modified this rule or its checks.",
			},
			"create_time": schema.StringAttribute{
				Computed:            true,
				MarkdownDescription: "ISO8601 timestamp when the rule was created.",
				PlanModifiers:       []planmodifier.String{stringplanmodifier.UseStateForUnknown()},
			},
			"update_time": schema.StringAttribute{
				Computed:            true,
				MarkdownDescription: "ISO8601 timestamp when the rule or its checks were last updated.",
			},
		},
	}
}

func (r *CodeIacRuleResource) Configure(ctx context.Context, req resource.ConfigureRequest, resp *resource.ConfigureResponse) {
	if req.ProviderData == nil {
		return
	}
	c, ok := req.ProviderData.(*client.Client)
	if !ok {
		resp.Diagnostics.AddError("Unexpected provider data",
			fmt.Sprintf("expected *client.Client, got %T. This is a provider bug.", req.ProviderData))
		return
	}
	r.client = c
}

func (r *CodeIacRuleResource) Create(ctx context.Context, req resource.CreateRequest, resp *resource.CreateResponse) {
	var plan codeIacRuleResourceModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	if resp.Diagnostics.HasError() {
		return
	}
	scope, diags := iacScopeToAPI(ctx, plan.Scope)
	resp.Diagnostics.Append(diags...)
	if resp.Diagnostics.HasError() {
		return
	}

	rule, err := r.client.CreateIacRule(ctx, client.CreateIacRuleRequest{
		Name:        plan.Name.ValueString(),
		Description: plan.Description.ValueString(),
		Severity:    plan.Severity.ValueString(),
		Scope:       scope,
		Status:      plan.Status.ValueString(),
	})
	if err != nil {
		resp.Diagnostics.AddError("Error creating IaC rule", err.Error())
		return
	}
	// The create response's create_time can be a second off what reads return; store what reads return.
	if got, err := r.client.GetIacRule(ctx, rule.RuleID); err == nil {
		rule = got
	}
	r.setState(ctx, rule, plan, &resp.State, &resp.Diagnostics)
}

func (r *CodeIacRuleResource) Read(ctx context.Context, req resource.ReadRequest, resp *resource.ReadResponse) {
	var state codeIacRuleResourceModel
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() {
		return
	}

	rule, err := r.client.GetIacRule(ctx, state.ID.ValueString())
	if err != nil {
		if client.IsNotFound(err) {
			logGoneFromState(ctx, state.ID.ValueString())
			resp.State.RemoveResource(ctx)
			return
		}
		resp.Diagnostics.AddError("Error reading IaC rule", err.Error())
		return
	}
	// Reachable only through import: a built-in rule cannot be renamed or deleted, so this resource cannot own it.
	if rule.ManagedBy == "upwind" {
		resp.Diagnostics.AddError("Built-in IaC rule",
			fmt.Sprintf("%s is a built-in rule. upwind_code_iac_rule manages custom rules only.", rule.RuleID))
		return
	}
	r.setState(ctx, rule, state, &resp.State, &resp.Diagnostics)
}

func (r *CodeIacRuleResource) Update(ctx context.Context, req resource.UpdateRequest, resp *resource.UpdateResponse) {
	var plan, state codeIacRuleResourceModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() {
		return
	}
	scope, diags := iacScopeToAPI(ctx, plan.Scope)
	resp.Diagnostics.Append(diags...)
	if resp.Diagnostics.HasError() {
		return
	}

	name, severity, status := plan.Name.ValueString(), plan.Severity.ValueString(), plan.Status.ValueString()
	updateReq := client.UpdateIacRuleRequest{
		RuleID:   state.ID.ValueString(),
		Name:     &name,
		Severity: &severity,
		Status:   &status,
		Scope:    scope, // always sent: PATCH replaces the scope, so a removed exclusion must go as [].
	}
	// A removed description is null in the plan; send "" so the API clears it rather than keeping it.
	if !plan.Description.IsNull() || !state.Description.IsNull() {
		desc := plan.Description.ValueString()
		updateReq.Description = &desc
	}

	rule, err := r.client.UpdateIacRule(ctx, updateReq)
	if err != nil {
		resp.Diagnostics.AddError("Error updating IaC rule", err.Error())
		return
	}
	r.setState(ctx, rule, plan, &resp.State, &resp.Diagnostics)
}

func (r *CodeIacRuleResource) Delete(ctx context.Context, req resource.DeleteRequest, resp *resource.DeleteResponse) {
	var state codeIacRuleResourceModel
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() {
		return
	}
	id := state.ID.ValueString()
	err := r.client.DeleteIacRule(ctx, id)
	if err == nil || client.IsNotFound(err) {
		return
	}
	// The bulk delete's status for an unknown ID is not documented; a 404 on the GET settles it.
	if _, getErr := r.client.GetIacRule(ctx, id); client.IsNotFound(getErr) {
		return
	}
	resp.Diagnostics.AddError("Error deleting IaC rule", err.Error())
}

func (r *CodeIacRuleResource) ImportState(ctx context.Context, req resource.ImportStateRequest, resp *resource.ImportStateResponse) {
	resource.ImportStatePassthroughID(ctx, path.Root("id"), req, resp)
}

func (r *CodeIacRuleResource) setState(ctx context.Context, rule *client.IacRule, prior codeIacRuleResourceModel, state interface {
	Set(context.Context, any) diag.Diagnostics
}, diags *diag.Diagnostics) {
	m, d := iacRuleToModel(ctx, rule, prior)
	diags.Append(d...)
	if diags.HasError() {
		return
	}
	diags.Append(state.Set(ctx, m)...)
}

// iacRuleToModel maps an API rule to state. prior (plan or state) keeps an unset optional null when the API returns "" or [].
func iacRuleToModel(ctx context.Context, rule *client.IacRule, prior codeIacRuleResourceModel) (codeIacRuleResourceModel, diag.Diagnostics) {
	m := codeIacRuleResourceModel{
		ID:             types.StringValue(rule.RuleID),
		Name:           types.StringValue(rule.Name),
		Severity:       types.StringValue(rule.Severity),
		Status:         types.StringValue(rule.Status),
		CreatorID:      types.StringValue(rule.CreatorID),
		LastModifierID: types.StringValue(rule.LastModifierID),
		CreateTime:     types.StringValue(rule.CreateTime),
		UpdateTime:     types.StringValue(rule.UpdateTime),
		Description:    types.StringValue(rule.Description),
	}
	if rule.Description == "" && prior.Description.IsNull() {
		m.Description = types.StringNull()
	}
	scope, diags := iacScopeToModel(ctx, rule.Scope, prior.Scope)
	m.Scope = scope
	return m, diags
}

// iacScopeToAPI always returns a full scope with non-nil lists, so an update clears what the config removed.
func iacScopeToAPI(ctx context.Context, m *codeIacRuleScopeModel) (*client.IacRuleScope, diag.Diagnostics) {
	var diags diag.Diagnostics
	ex := &client.IacRuleExclusions{FilePaths: []string{}, ResourceKinds: []string{}, ResourceNames: []string{}}
	if m != nil && m.Exclusions != nil {
		for set, dst := range map[*types.Set]*[]string{
			&m.Exclusions.FilePaths:     &ex.FilePaths,
			&m.Exclusions.ResourceKinds: &ex.ResourceKinds,
			&m.Exclusions.ResourceNames: &ex.ResourceNames,
		} {
			if !set.IsNull() && !set.IsUnknown() {
				diags.Append(set.ElementsAs(ctx, dst, false)...)
			}
		}
	}
	return &client.IacRuleScope{Exclusions: ex}, diags
}

// iacScopeToModel maps the API scope, which always lists all three exclusions ([] when unset), onto prior's shape:
// an empty list stays null unless prior held it, so state matches the HCL that produced it.
func iacScopeToModel(ctx context.Context, api *client.IacRuleScope, prior *codeIacRuleScopeModel) (*codeIacRuleScopeModel, diag.Diagnostics) {
	var ex client.IacRuleExclusions
	if api != nil && api.Exclusions != nil {
		ex = *api.Exclusions
	}
	var priorEx *codeIacRuleExclusionsModel
	if prior != nil {
		priorEx = prior.Exclusions
	}
	if len(ex.FilePaths)+len(ex.ResourceKinds)+len(ex.ResourceNames) == 0 {
		switch {
		case prior == nil:
			return nil, nil
		case priorEx == nil:
			return &codeIacRuleScopeModel{}, nil
		}
	}

	var diags diag.Diagnostics
	toSet := func(vals []string, held func(*codeIacRuleExclusionsModel) types.Set) types.Set {
		if len(vals) == 0 && (priorEx == nil || held(priorEx).IsNull()) {
			return types.SetNull(types.StringType)
		}
		set, d := types.SetValueFrom(ctx, types.StringType, vals)
		diags.Append(d...)
		return set
	}
	return &codeIacRuleScopeModel{Exclusions: &codeIacRuleExclusionsModel{
		FilePaths:     toSet(ex.FilePaths, func(m *codeIacRuleExclusionsModel) types.Set { return m.FilePaths }),
		ResourceKinds: toSet(ex.ResourceKinds, func(m *codeIacRuleExclusionsModel) types.Set { return m.ResourceKinds }),
		ResourceNames: toSet(ex.ResourceNames, func(m *codeIacRuleExclusionsModel) types.Set { return m.ResourceNames }),
	}}, diags
}
