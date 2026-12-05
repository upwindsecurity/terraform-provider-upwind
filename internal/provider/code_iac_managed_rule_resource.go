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
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/stringplanmodifier"
	"github.com/hashicorp/terraform-plugin-framework/schema/validator"
	"github.com/hashicorp/terraform-plugin-framework/types"

	"github.com/upwindsecurity/terraform-provider-upwind/internal/client"
)

var (
	_ resource.Resource                = &CodeIacManagedRuleResource{}
	_ resource.ResourceWithConfigure   = &CodeIacManagedRuleResource{}
	_ resource.ResourceWithImportState = &CodeIacManagedRuleResource{}
)

func NewCodeIacManagedRuleResource() resource.Resource {
	return &CodeIacManagedRuleResource{}
}

// CodeIacManagedRuleResource implements upwind_code_iac_managed_rule. It never creates or deletes a rule.
type CodeIacManagedRuleResource struct {
	client *client.Client
}

// Optional only, never Computed: an unset attribute is not managed, so it stays null whatever the server holds.
type codeIacManagedRuleResourceModel struct {
	ID       types.String           `tfsdk:"id"`
	RuleID   types.String           `tfsdk:"rule_id"`
	Severity types.String           `tfsdk:"severity"`
	Status   types.String           `tfsdk:"status"`
	Scope    *codeIacRuleScopeModel `tfsdk:"scope"`
}

func (r *CodeIacManagedRuleResource) Metadata(ctx context.Context, req resource.MetadataRequest, resp *resource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_code_iac_managed_rule"
}

func (r *CodeIacManagedRuleResource) Schema(ctx context.Context, req resource.SchemaRequest, resp *resource.SchemaResponse) {
	patterns := func(desc string) schema.SetAttribute {
		return schema.SetAttribute{Optional: true, ElementType: types.StringType, MarkdownDescription: desc}
	}
	resp.Schema = schema.Schema{
		MarkdownDescription: iacBetaNote + "Manages the current organization-specific settings of an existing Upwind-managed IaC rule. " +
			"Only the attributes set in configuration are managed; the others are left as they are.\n\n" +
			"~> **Destroy does not reset the rule.** Destroying this resource, or removing an attribute from it, removes " +
			"it from Terraform state but does not reset or modify the rule, because the API does not currently expose " +
			"the managed rule's default values or a reset operation. The rule keeps the last values Terraform applied.\n\n" +
			"Import records only the rule: the first plan after it shows every configured attribute as a change, " +
			"even one that already holds that value, and the first apply writes them.\n\n" +
			"Requires the Code permissions `ListIacRules` and `UpdateIacRule` (Editor role).",
		Attributes: map[string]schema.Attribute{
			"id": schema.StringAttribute{
				Computed:            true,
				MarkdownDescription: "Same as `rule_id`.",
				PlanModifiers:       []planmodifier.String{stringplanmodifier.UseStateForUnknown()},
			},
			"rule_id": schema.StringAttribute{
				Required:            true,
				MarkdownDescription: "The `rule_id` of an Upwind-managed IaC rule. Find it with the `upwind_code_iac_rules` data source.",
				PlanModifiers:       []planmodifier.String{stringplanmodifier.RequiresReplace()},
			},
			"severity": schema.StringAttribute{
				Optional:            true,
				MarkdownDescription: "The severity of this rule's findings: `low`, `medium`, `high` or `critical`. Omit to leave it unmanaged.",
				Validators:          []validator.String{stringvalidator.OneOf(iacSeverities...)},
			},
			"status": schema.StringAttribute{
				Optional:            true,
				MarkdownDescription: "`enabled` or `disabled`. Scans skip a disabled rule. Omit to leave it unmanaged.",
				Validators:          []validator.String{stringvalidator.OneOf("enabled", "disabled")},
			},
			"scope": schema.SingleNestedAttribute{
				Optional: true,
				MarkdownDescription: "The files and resources this rule ignores. When set, it **replaces** the rule's whole scope. " +
					"Omit to leave it unmanaged.",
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
		},
	}
}

func (r *CodeIacManagedRuleResource) Configure(ctx context.Context, req resource.ConfigureRequest, resp *resource.ConfigureResponse) {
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

func (r *CodeIacManagedRuleResource) Create(ctx context.Context, req resource.CreateRequest, resp *resource.CreateResponse) {
	var plan codeIacManagedRuleResourceModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	if resp.Diagnostics.HasError() {
		return
	}
	rule, err := r.client.GetIacRule(ctx, plan.RuleID.ValueString())
	if err != nil {
		resp.Diagnostics.AddError("Error reading IaC rule", err.Error())
		return
	}
	if rule.ManagedBy != "upwind" {
		resp.Diagnostics.AddError("Not an Upwind-managed IaC rule",
			fmt.Sprintf("%s is a custom rule. Manage it with upwind_code_iac_rule.", rule.RuleID))
		return
	}
	r.apply(ctx, plan, rule, &resp.State, &resp.Diagnostics)
}

func (r *CodeIacManagedRuleResource) Read(ctx context.Context, req resource.ReadRequest, resp *resource.ReadResponse) {
	var state codeIacManagedRuleResourceModel
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() {
		return
	}
	rule, err := r.client.GetIacRule(ctx, state.RuleID.ValueString())
	if err != nil {
		if client.IsNotFound(err) {
			logGoneFromState(ctx, state.RuleID.ValueString())
			resp.State.RemoveResource(ctx)
			return
		}
		resp.Diagnostics.AddError("Error reading IaC rule", err.Error())
		return
	}
	// Reachable through import: a custom rule belongs to upwind_code_iac_rule, and two resources would overwrite each other.
	if rule.ManagedBy != "upwind" {
		resp.Diagnostics.AddError("Not an Upwind-managed IaC rule",
			fmt.Sprintf("%s is a custom rule. Manage it with upwind_code_iac_rule.", rule.RuleID))
		return
	}
	m, diags := managedRuleToModel(ctx, rule, state)
	resp.Diagnostics.Append(diags...)
	if !resp.Diagnostics.HasError() {
		resp.Diagnostics.Append(resp.State.Set(ctx, m)...)
	}
}

func (r *CodeIacManagedRuleResource) Update(ctx context.Context, req resource.UpdateRequest, resp *resource.UpdateResponse) {
	var plan codeIacManagedRuleResourceModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	if resp.Diagnostics.HasError() {
		return
	}
	r.apply(ctx, plan, nil, &resp.State, &resp.Diagnostics)
}

// Delete only forgets the rule; see the schema description for why.
func (r *CodeIacManagedRuleResource) Delete(ctx context.Context, req resource.DeleteRequest, resp *resource.DeleteResponse) {
	var state codeIacManagedRuleResourceModel
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	resp.Diagnostics.AddWarning("IaC rule left unchanged",
		fmt.Sprintf("%s was removed from Terraform state only. It keeps the settings Terraform last applied; "+
			"the API cannot reset an Upwind-managed rule to its defaults.", state.RuleID.ValueString()))
}

func (r *CodeIacManagedRuleResource) ImportState(ctx context.Context, req resource.ImportStateRequest, resp *resource.ImportStateResponse) {
	resource.ImportStatePassthroughID(ctx, path.Root("rule_id"), req, resp)
	resp.Diagnostics.Append(resp.State.SetAttribute(ctx, path.Root("id"), req.ID)...)
}

// apply sends the managed attributes, if any, and writes state. rule is the current rule when the caller already has it.
func (r *CodeIacManagedRuleResource) apply(ctx context.Context, plan codeIacManagedRuleResourceModel, rule *client.IacRule,
	state interface {
		Set(context.Context, any) diag.Diagnostics
	}, diags *diag.Diagnostics) {
	updateReq, d := managedRuleToAPI(ctx, plan)
	diags.Append(d...)
	if diags.HasError() {
		return
	}
	var err error
	switch {
	case updateReq.Severity != nil || updateReq.Status != nil || updateReq.Scope != nil:
		rule, err = r.client.UpdateIacRule(ctx, updateReq)
	case rule == nil: // nothing managed any more, so there is nothing to send: PATCH needs a field.
		rule, err = r.client.GetIacRule(ctx, plan.RuleID.ValueString())
	}
	if err != nil {
		diags.AddError("Error updating IaC rule", err.Error())
		return
	}
	m, d := managedRuleToModel(ctx, rule, plan)
	diags.Append(d...)
	if !diags.HasError() {
		diags.Append(state.Set(ctx, m)...)
	}
}

// managedRuleToAPI sends only what the configuration sets.
func managedRuleToAPI(ctx context.Context, m codeIacManagedRuleResourceModel) (client.UpdateIacRuleRequest, diag.Diagnostics) {
	req := client.UpdateIacRuleRequest{RuleID: m.RuleID.ValueString()}
	if !m.Severity.IsNull() {
		v := m.Severity.ValueString()
		req.Severity = &v
	}
	if !m.Status.IsNull() {
		v := m.Status.ValueString()
		req.Status = &v
	}
	var diags diag.Diagnostics
	if m.Scope != nil {
		req.Scope, diags = iacScopeToAPI(ctx, m.Scope)
	}
	return req, diags
}

// managedRuleToModel reports the server's value only for attributes prior (plan or state) manages.
func managedRuleToModel(ctx context.Context, rule *client.IacRule, prior codeIacManagedRuleResourceModel) (codeIacManagedRuleResourceModel, diag.Diagnostics) {
	m := codeIacManagedRuleResourceModel{
		ID:       types.StringValue(rule.RuleID),
		RuleID:   types.StringValue(rule.RuleID),
		Severity: types.StringNull(),
		Status:   types.StringNull(),
	}
	if !prior.Severity.IsNull() {
		m.Severity = types.StringValue(rule.Severity)
	}
	if !prior.Status.IsNull() {
		m.Status = types.StringValue(rule.Status)
	}
	var diags diag.Diagnostics
	if prior.Scope != nil {
		m.Scope, diags = iacScopeToModel(ctx, rule.Scope, prior.Scope)
	}
	return m, diags
}
