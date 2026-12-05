package provider

import (
	"context"
	"fmt"
	"strings"

	"github.com/hashicorp/terraform-plugin-framework-validators/setvalidator"
	"github.com/hashicorp/terraform-plugin-framework-validators/stringvalidator"
	"github.com/hashicorp/terraform-plugin-framework/attr"
	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/planmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/setplanmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/stringplanmodifier"
	"github.com/hashicorp/terraform-plugin-framework/schema/validator"
	"github.com/hashicorp/terraform-plugin-framework/types"

	"github.com/upwindsecurity/terraform-provider-upwind/internal/client"
)

var (
	_ resource.Resource                = &CodeIacRuleCheckResource{}
	_ resource.ResourceWithConfigure   = &CodeIacRuleCheckResource{}
	_ resource.ResourceWithImportState = &CodeIacRuleCheckResource{}
)

var iacPlatforms = []string{"terraform", "cloudformation", "azure_resource_manager", "kubernetes", "docker"}

func NewCodeIacRuleCheckResource() resource.Resource {
	return &CodeIacRuleCheckResource{}
}

// CodeIacRuleCheckResource implements upwind_code_iac_rule_check: one Rego check of a custom IaC rule.
type CodeIacRuleCheckResource struct {
	client *client.Client
}

type codeIacRuleCheckResourceModel struct {
	ID             types.String `tfsdk:"id"`
	RuleID         types.String `tfsdk:"rule_id"`
	Name           types.String `tfsdk:"name"`
	Description    types.String `tfsdk:"description"`
	Platforms      types.Set    `tfsdk:"platforms"`
	Rego           types.String `tfsdk:"rego"`
	CloudProvider  types.String `tfsdk:"cloud_provider"`
	Services       types.Set    `tfsdk:"services"`
	Validation     types.Object `tfsdk:"validation"`
	CreatorID      types.String `tfsdk:"creator_id"`
	LastModifierID types.String `tfsdk:"last_modifier_id"`
	CreateTime     types.String `tfsdk:"create_time"`
	UpdateTime     types.String `tfsdk:"update_time"`
}

var iacValidationType = map[string]attr.Type{
	"status":        types.StringType,
	"reason":        types.StringType,
	"validate_time": types.StringType,
}

func (r *CodeIacRuleCheckResource) Metadata(ctx context.Context, req resource.MetadataRequest, resp *resource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_code_iac_rule_check"
}

func (r *CodeIacRuleCheckResource) Schema(ctx context.Context, req resource.SchemaRequest, resp *resource.SchemaResponse) {
	resp.Schema = schema.Schema{
		MarkdownDescription: iacBetaNote + "Manages one Rego check of a custom IaC rule (`upwind_code_iac_rule`). By default a rule holds up to 10 checks.\n\n" +
			"Requires the Code permissions `ListIacRules` and `UpdateIacRule` (Editor role): the API authorizes every check " +
			"write as an update of its rule.",
		Attributes: map[string]schema.Attribute{
			"id": schema.StringAttribute{
				Computed:            true,
				MarkdownDescription: "The check's `check_id`.",
				PlanModifiers:       []planmodifier.String{stringplanmodifier.UseStateForUnknown()},
			},
			"rule_id": schema.StringAttribute{
				Required:            true,
				MarkdownDescription: "The `id` of the custom rule this check belongs to.",
				PlanModifiers:       []planmodifier.String{stringplanmodifier.RequiresReplace()},
			},
			"name": schema.StringAttribute{
				Optional: true,
				Computed: true,
				MarkdownDescription: "The name of this check. Defaults to the rule's name and platform. Removing it after it was set keeps " +
					"the last name rather than restoring the default.",
				PlanModifiers: []planmodifier.String{stringplanmodifier.UseStateForUnknown()},
			},
			"description": schema.StringAttribute{
				Optional:            true,
				MarkdownDescription: "The description of this check.",
			},
			"platforms": schema.SetAttribute{
				Required:    true,
				ElementType: types.StringType,
				MarkdownDescription: "The platform this check runs on, as a list of exactly one: `terraform`, `cloudformation`, " +
					"`azure_resource_manager`, `kubernetes` (includes Helm charts) or `docker`. Changing it replaces the check.",
				Validators: []validator.Set{
					setvalidator.SizeBetween(1, 1),
					setvalidator.ValueStringsAre(stringvalidator.OneOf(iacPlatforms...)),
				},
				PlanModifiers: []planmodifier.Set{setplanmodifier.RequiresReplace()},
			},
			"rego": schema.StringAttribute{
				Required: true,
				MarkdownDescription: "The Rego policy of this check, without a package or metadata header. It can read at most " +
					"one cloud provider.",
			},
			// Derived from the Rego, so these change whenever it does.
			"cloud_provider": schema.StringAttribute{
				Computed:            true,
				MarkdownDescription: "The cloud provider this check targets.",
			},
			"services": schema.SetAttribute{
				Computed:            true,
				ElementType:         types.StringType,
				MarkdownDescription: "The cloud services this check targets.",
			},
			"validation": schema.SingleNestedAttribute{
				Computed:            true,
				MarkdownDescription: "The validation state of this check. Scans skip an `invalid` check until it is edited.",
				Attributes: map[string]schema.Attribute{
					"status":        schema.StringAttribute{Computed: true, MarkdownDescription: "`untested`, `passing`, `not_evaluated` or `invalid`."},
					"reason":        schema.StringAttribute{Computed: true, MarkdownDescription: "The reason for the status."},
					"validate_time": schema.StringAttribute{Computed: true, MarkdownDescription: "ISO8601 timestamp of the last validation."},
				},
			},
			"creator_id": schema.StringAttribute{
				Computed:            true,
				MarkdownDescription: "The email or API client ID that created this check.",
				PlanModifiers:       []planmodifier.String{stringplanmodifier.UseStateForUnknown()},
			},
			"last_modifier_id": schema.StringAttribute{
				Computed:            true,
				MarkdownDescription: "The email or API client ID that last modified this check.",
			},
			"create_time": schema.StringAttribute{
				Computed:            true,
				MarkdownDescription: "ISO8601 timestamp when the check was created.",
				PlanModifiers:       []planmodifier.String{stringplanmodifier.UseStateForUnknown()},
			},
			"update_time": schema.StringAttribute{
				Computed:            true,
				MarkdownDescription: "ISO8601 timestamp when the check was last updated.",
			},
		},
	}
}

func (r *CodeIacRuleCheckResource) Configure(ctx context.Context, req resource.ConfigureRequest, resp *resource.ConfigureResponse) {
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

func (r *CodeIacRuleCheckResource) Create(ctx context.Context, req resource.CreateRequest, resp *resource.CreateResponse) {
	var plan codeIacRuleCheckResourceModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	if resp.Diagnostics.HasError() {
		return
	}
	var platforms []string
	resp.Diagnostics.Append(plan.Platforms.ElementsAs(ctx, &platforms, false)...)
	if resp.Diagnostics.HasError() {
		return
	}
	createReq := client.CreateIacCheckRequest{
		Description: plan.Description.ValueString(),
		Platforms:   platforms,
		Rego:        plan.Rego.ValueString(),
	}
	if !plan.Name.IsUnknown() {
		createReq.Name = plan.Name.ValueString()
	}
	check, err := r.client.CreateIacCheck(ctx, plan.RuleID.ValueString(), createReq)
	if err != nil {
		resp.Diagnostics.AddError("Error creating IaC check", err.Error())
		return
	}
	// The create response's create_time can be a second off what reads return; store what reads return.
	if got, err := r.client.GetIacCheck(ctx, plan.RuleID.ValueString(), check.CheckID); err == nil {
		check = got
	}
	setIacCheckState(ctx, check, plan, &resp.State, &resp.Diagnostics)
}

func (r *CodeIacRuleCheckResource) Read(ctx context.Context, req resource.ReadRequest, resp *resource.ReadResponse) {
	var state codeIacRuleCheckResourceModel
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() {
		return
	}
	check, err := r.client.GetIacCheck(ctx, state.RuleID.ValueString(), state.ID.ValueString())
	if err != nil {
		if client.IsNotFound(err) {
			logGoneFromState(ctx, state.ID.ValueString())
			resp.State.RemoveResource(ctx)
			return
		}
		resp.Diagnostics.AddError("Error reading IaC check", err.Error())
		return
	}
	setIacCheckState(ctx, check, state, &resp.State, &resp.Diagnostics)
}

func (r *CodeIacRuleCheckResource) Update(ctx context.Context, req resource.UpdateRequest, resp *resource.UpdateResponse) {
	var plan, state codeIacRuleCheckResourceModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() {
		return
	}
	name, rego := plan.Name.ValueString(), plan.Rego.ValueString()
	updateReq := client.UpdateIacCheckRequest{CheckID: state.ID.ValueString(), Name: &name, Rego: &rego}
	// A removed description is null in the plan; send "" so the API clears it rather than keeping it.
	if !plan.Description.IsNull() || !state.Description.IsNull() {
		desc := plan.Description.ValueString()
		updateReq.Description = &desc
	}
	check, err := r.client.UpdateIacCheck(ctx, state.RuleID.ValueString(), updateReq)
	if err != nil {
		resp.Diagnostics.AddError("Error updating IaC check", err.Error())
		return
	}
	setIacCheckState(ctx, check, plan, &resp.State, &resp.Diagnostics)
}

func (r *CodeIacRuleCheckResource) Delete(ctx context.Context, req resource.DeleteRequest, resp *resource.DeleteResponse) {
	var state codeIacRuleCheckResourceModel
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() {
		return
	}
	ruleID, checkID := state.RuleID.ValueString(), state.ID.ValueString()
	err := r.client.DeleteIacCheck(ctx, ruleID, checkID)
	if err == nil || client.IsNotFound(err) {
		return
	}
	// The bulk delete's status for an unknown ID is not documented; not finding the check settles it.
	if _, getErr := r.client.GetIacCheck(ctx, ruleID, checkID); client.IsNotFound(getErr) {
		return
	}
	resp.Diagnostics.AddError("Error deleting IaC check", err.Error())
}

// ImportState takes "<rule_id>/<check_id>": the check's routes all sit under its rule.
func (r *CodeIacRuleCheckResource) ImportState(ctx context.Context, req resource.ImportStateRequest, resp *resource.ImportStateResponse) {
	ruleID, checkID, ok := strings.Cut(req.ID, "/")
	if !ok || ruleID == "" || checkID == "" {
		resp.Diagnostics.AddError("Invalid import ID", fmt.Sprintf("expected <rule_id>/<check_id>, got %q", req.ID))
		return
	}
	resp.Diagnostics.Append(resp.State.SetAttribute(ctx, path.Root("rule_id"), ruleID)...)
	resp.Diagnostics.Append(resp.State.SetAttribute(ctx, path.Root("id"), checkID)...)
}

func setIacCheckState(ctx context.Context, check *client.IacCheck, prior codeIacRuleCheckResourceModel, state interface {
	Set(context.Context, any) diag.Diagnostics
}, diags *diag.Diagnostics) {
	m, d := iacCheckToModel(ctx, check, prior)
	diags.Append(d...)
	if diags.HasError() {
		return
	}
	if check.Validation != nil && check.Validation.Status == "invalid" {
		diags.AddWarning("IaC check is invalid",
			fmt.Sprintf("Scans skip check %s until it is edited: %s", check.CheckID, check.Validation.Reason))
	}
	diags.Append(state.Set(ctx, m)...)
}

func iacCheckToModel(ctx context.Context, check *client.IacCheck, prior codeIacRuleCheckResourceModel) (codeIacRuleCheckResourceModel, diag.Diagnostics) {
	var diags diag.Diagnostics
	m := codeIacRuleCheckResourceModel{
		ID:             types.StringValue(check.CheckID),
		RuleID:         types.StringValue(check.RuleID),
		Name:           types.StringValue(check.Name),
		Description:    types.StringValue(check.Description),
		Rego:           types.StringValue(check.Rego),
		CloudProvider:  types.StringValue(check.CloudProvider),
		CreatorID:      types.StringValue(check.CreatorID),
		LastModifierID: types.StringValue(check.LastModifierID),
		CreateTime:     types.StringValue(check.CreateTime),
		UpdateTime:     types.StringValue(check.UpdateTime),
	}
	if check.RuleID == "" { // keep the configured parent if the response leaves it out
		m.RuleID = prior.RuleID
	}
	if check.Description == "" && prior.Description.IsNull() {
		m.Description = types.StringNull()
	}

	var d diag.Diagnostics
	m.Platforms, d = types.SetValueFrom(ctx, types.StringType, check.Platforms)
	diags.Append(d...)
	m.Services, d = types.SetValueFrom(ctx, types.StringType, nonNil(check.Services))
	diags.Append(d...)

	v := client.IacCheckValidation{}
	if check.Validation != nil {
		v = *check.Validation
	}
	m.Validation, d = types.ObjectValue(iacValidationType, map[string]attr.Value{
		"status":        types.StringValue(v.Status),
		"reason":        types.StringValue(v.Reason),
		"validate_time": types.StringValue(v.ValidateTime),
	})
	diags.Append(d...)
	return m, diags
}

func nonNil(s []string) []string {
	if s == nil {
		return []string{}
	}
	return s
}
