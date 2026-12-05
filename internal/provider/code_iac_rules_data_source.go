package provider

import (
	"context"
	"fmt"

	"github.com/hashicorp/terraform-plugin-framework-validators/int64validator"
	"github.com/hashicorp/terraform-plugin-framework-validators/stringvalidator"
	"github.com/hashicorp/terraform-plugin-framework/datasource"
	"github.com/hashicorp/terraform-plugin-framework/datasource/schema"
	"github.com/hashicorp/terraform-plugin-framework/schema/validator"
	"github.com/hashicorp/terraform-plugin-framework/types"

	"github.com/upwindsecurity/terraform-provider-upwind/internal/client"
)

var (
	_ datasource.DataSource              = &CodeIacRulesDataSource{}
	_ datasource.DataSourceWithConfigure = &CodeIacRulesDataSource{}
)

func NewCodeIacRulesDataSource() datasource.DataSource {
	return &CodeIacRulesDataSource{}
}

// CodeIacRulesDataSource implements upwind_code_iac_rules: built-in and custom rules, without their checks.
type CodeIacRulesDataSource struct {
	client *client.Client
}

type codeIacRulesDataSourceModel struct {
	Filters    []iacRuleFilterModel `tfsdk:"filters"`
	PageSize   types.Int64          `tfsdk:"page_size"`
	MaxResults types.Int64          `tfsdk:"max_results"`
	Truncated  types.Bool           `tfsdk:"truncated"`
	Rules      []iacRuleItemModel   `tfsdk:"rules"`
}

type iacRuleFilterModel struct {
	Field    types.String `tfsdk:"field"`
	Operator types.String `tfsdk:"operator"`
	Value    types.List   `tfsdk:"value"`
}

type iacRuleItemModel struct {
	RuleID         types.String `tfsdk:"rule_id"`
	Name           types.String `tfsdk:"name"`
	Description    types.String `tfsdk:"description"`
	Severity       types.String `tfsdk:"severity"`
	Status         types.String `tfsdk:"status"`
	ManagedBy      types.String `tfsdk:"managed_by"`
	Platforms      types.List   `tfsdk:"platforms"`
	CreatorID      types.String `tfsdk:"creator_id"`
	LastModifierID types.String `tfsdk:"last_modifier_id"`
	CreateTime     types.String `tfsdk:"create_time"`
	UpdateTime     types.String `tfsdk:"update_time"`
}

func (d *CodeIacRulesDataSource) Metadata(ctx context.Context, req datasource.MetadataRequest, resp *datasource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_code_iac_rules"
}

func (d *CodeIacRulesDataSource) Schema(ctx context.Context, req datasource.SchemaRequest, resp *datasource.SchemaResponse) {
	str := func(desc string) schema.StringAttribute {
		return schema.StringAttribute{Computed: true, MarkdownDescription: desc}
	}
	attrs := paginationAttributes("rules")
	pageSize := attrs["page_size"].(schema.Int64Attribute)
	pageSize.Validators = []validator.Int64{int64validator.Between(1, client.IacRulesMaxPageSize)}
	pageSize.MarkdownDescription += " At most 100."
	attrs["page_size"] = pageSize
	resp.Schema = schema.Schema{
		MarkdownDescription: iacBetaNote + "Reads IaC rules, built-in and custom, optionally filtered, without their checks. Use it to " +
			"find the `rule_id` of an Upwind-managed rule for `upwind_code_iac_managed_rule`. Requires the Code permission `ListIacRules` (Reader role)." +
			collectionStateWarning,
		Attributes: mergeAttributes(attrs, map[string]schema.Attribute{
			"filters": schema.ListNestedAttribute{
				Optional:            true,
				MarkdownDescription: "Conditions to filter by. Omit to return every rule. Multiple filters are combined by the API.",
				NestedObject: schema.NestedAttributeObject{
					Attributes: map[string]schema.Attribute{
						"field": schema.StringAttribute{
							Required: true,
							MarkdownDescription: "One of `rule_id`, `name`, `severity`, `platforms`, `status`, `managed_by`, " +
								"`creator_id`, `last_modifier_id`, `create_time`, `update_time`.",
						},
						"operator": schema.StringAttribute{
							Required: true,
							MarkdownDescription: "`eq` or `in` on every field. `name` also takes `contains`; `severity` also " +
								"takes `gte` and `lte`, compared by rank; `create_time` and `update_time` take `eq`, `gte` and `lte` only.",
							Validators: []validator.String{stringvalidator.OneOf("eq", "in", "contains", "gte", "lte")},
						},
						"value": schema.ListAttribute{
							Required:            true,
							ElementType:         types.StringType,
							MarkdownDescription: "Values to compare against.",
						},
					},
				},
			},
			"rules": schema.ListNestedAttribute{
				Computed:            true,
				MarkdownDescription: "The matching rules, oldest first.",
				NestedObject: schema.NestedAttributeObject{
					Attributes: map[string]schema.Attribute{
						"rule_id":          str("The unique identifier of this rule."),
						"name":             str("The name of this rule."),
						"description":      str("The description of this rule."),
						"severity":         str("`low`, `medium`, `high` or `critical`."),
						"status":           str("`enabled` or `disabled`."),
						"managed_by":       str("`upwind` for a built-in rule, `organization` for a custom one."),
						"creator_id":       str("Who created this rule, or `Upwind`."),
						"last_modifier_id": str("Who last modified this rule or its checks."),
						"create_time":      str("ISO8601 timestamp when the rule was created."),
						"update_time":      str("ISO8601 timestamp when the rule was last updated."),
						"platforms": schema.ListAttribute{
							Computed:            true,
							ElementType:         types.StringType,
							MarkdownDescription: "The platforms of this rule's checks.",
						},
					},
				},
			},
		}),
	}
}

func (d *CodeIacRulesDataSource) Configure(ctx context.Context, req datasource.ConfigureRequest, resp *datasource.ConfigureResponse) {
	if req.ProviderData == nil {
		return
	}
	c, ok := req.ProviderData.(*client.Client)
	if !ok {
		resp.Diagnostics.AddError("Unexpected provider data",
			fmt.Sprintf("expected *client.Client, got %T. This is a provider bug.", req.ProviderData))
		return
	}
	d.client = c
}

func (d *CodeIacRulesDataSource) Read(ctx context.Context, req datasource.ReadRequest, resp *datasource.ReadResponse) {
	var config codeIacRulesDataSourceModel
	resp.Diagnostics.Append(req.Config.Get(ctx, &config)...)
	if resp.Diagnostics.HasError() {
		return
	}

	filters := make([]client.IacRuleFilter, 0, len(config.Filters))
	for _, f := range config.Filters {
		var values []string
		resp.Diagnostics.Append(f.Value.ElementsAs(ctx, &values, false)...)
		if resp.Diagnostics.HasError() {
			return
		}
		filters = append(filters, client.IacRuleFilter{Field: f.Field.ValueString(), Operator: f.Operator.ValueString(), Value: values})
	}

	rules, truncated, err := d.client.SearchIacRules(ctx, filters,
		int(config.PageSize.ValueInt64()), int(config.MaxResults.ValueInt64()))
	if err != nil {
		resp.Diagnostics.AddError("Error reading IaC rules", err.Error())
		return
	}
	config.Truncated = types.BoolValue(truncated)

	config.Rules = make([]iacRuleItemModel, 0, len(rules))
	for _, r := range rules {
		platforms, diags := types.ListValueFrom(ctx, types.StringType, nonNil(r.Platforms))
		resp.Diagnostics.Append(diags...)
		if resp.Diagnostics.HasError() {
			return
		}
		config.Rules = append(config.Rules, iacRuleItemModel{
			RuleID:         types.StringValue(r.RuleID),
			Name:           types.StringValue(r.Name),
			Description:    types.StringValue(r.Description),
			Severity:       types.StringValue(r.Severity),
			Status:         types.StringValue(r.Status),
			ManagedBy:      types.StringValue(r.ManagedBy),
			Platforms:      platforms,
			CreatorID:      types.StringValue(r.CreatorID),
			LastModifierID: types.StringValue(r.LastModifierID),
			CreateTime:     types.StringValue(r.CreateTime),
			UpdateTime:     types.StringValue(r.UpdateTime),
		})
	}
	resp.Diagnostics.Append(resp.State.Set(ctx, &config)...)
}
