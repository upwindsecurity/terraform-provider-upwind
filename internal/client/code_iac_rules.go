package client

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
)

const codeIacRulesPath = "/code/rules/iac"

// IacRule is an IaC rule as the API returns it. managed_by is "upwind" (built-in) or "organization" (custom).
type IacRule struct {
	RuleID         string        `json:"rule_id,omitempty"`
	Name           string        `json:"name,omitempty"`
	Description    string        `json:"description,omitempty"`
	Severity       string        `json:"severity,omitempty"`
	Scope          *IacRuleScope `json:"scope,omitempty"`
	Status         string        `json:"status,omitempty"`
	ManagedBy      string        `json:"managed_by,omitempty"`
	Platforms      []string      `json:"platforms,omitempty"`
	CreatorID      string        `json:"creator_id,omitempty"`
	LastModifierID string        `json:"last_modifier_id,omitempty"`
	CreateTime     string        `json:"create_time,omitempty"`
	UpdateTime     string        `json:"update_time,omitempty"`
}

// IacRuleScope is the files and resources a rule ignores.
type IacRuleScope struct {
	Exclusions *IacRuleExclusions `json:"exclusions,omitempty"`
}

// IacRuleExclusions has no omitempty: PATCH replaces the whole scope, so [] is how a list is cleared.
type IacRuleExclusions struct {
	FilePaths     []string `json:"file_paths"`
	ResourceKinds []string `json:"resource_kinds"`
	ResourceNames []string `json:"resource_names"`
}

// CreateIacRuleRequest leaves out checks: they are managed through their own routes.
type CreateIacRuleRequest struct {
	Name        string        `json:"name"`
	Description string        `json:"description,omitempty"`
	Severity    string        `json:"severity"`
	Scope       *IacRuleScope `json:"scope,omitempty"`
	Status      string        `json:"status,omitempty"`
}

// UpdateIacRuleRequest: nil fields keep their value. Built-in rules reject name and description.
type UpdateIacRuleRequest struct {
	RuleID      string        `json:"rule_id"`
	Name        *string       `json:"name,omitempty"`
	Description *string       `json:"description,omitempty"`
	Severity    *string       `json:"severity,omitempty"`
	Scope       *IacRuleScope `json:"scope,omitempty"`
	Status      *string       `json:"status,omitempty"`
}

type (
	bulkCreateIacRulesRequest struct {
		Rules []CreateIacRuleRequest `json:"rules"`
	}
	bulkUpdateIacRulesRequest struct {
		Rules []UpdateIacRuleRequest `json:"rules"`
	}
	bulkDeleteIacRulesRequest struct {
		RuleIDs []string `json:"rule_ids"`
	}
	iacRuleEnvelope struct {
		Items []IacRule `json:"items"`
	}
)

// GetIacRule returns a rule without its checks; a missing rule is an IsNotFound error.
func (c *Client) GetIacRule(ctx context.Context, ruleID string) (*IacRule, error) {
	body, err := c.doRequest(ctx, http.MethodGet, codeIacRulesPath+"/"+ruleID, nil)
	if err != nil {
		return nil, err
	}
	return decodeIacRule(body)
}

// CreateIacRule creates one custom rule via the bulk endpoint.
func (c *Client) CreateIacRule(ctx context.Context, req CreateIacRuleRequest) (*IacRule, error) {
	body, err := c.doRequest(ctx, http.MethodPost, codeIacRulesPath+"/bulk",
		bulkCreateIacRulesRequest{Rules: []CreateIacRuleRequest{req}})
	if err != nil {
		return nil, err
	}
	return decodeIacRule(body)
}

// UpdateIacRule applies a partial update to one rule via the bulk endpoint.
func (c *Client) UpdateIacRule(ctx context.Context, req UpdateIacRuleRequest) (*IacRule, error) {
	body, err := c.doRequest(ctx, http.MethodPatch, codeIacRulesPath+"/bulk",
		bulkUpdateIacRulesRequest{Rules: []UpdateIacRuleRequest{req}})
	if err != nil {
		return nil, err
	}
	return decodeIacRule(body)
}

// DeleteIacRule deletes one custom rule and its checks via the bulk endpoint.
func (c *Client) DeleteIacRule(ctx context.Context, ruleID string) error {
	_, err := c.doRequest(ctx, http.MethodDelete, codeIacRulesPath+"/bulk",
		bulkDeleteIacRulesRequest{RuleIDs: []string{ruleID}})
	return err
}

func decodeIacRule(body []byte) (*IacRule, error) {
	var env iacRuleEnvelope
	if err := json.Unmarshal(body, &env); err != nil {
		return nil, fmt.Errorf("decoding IaC rule response: %w", err)
	}
	if len(env.Items) == 0 {
		return nil, fmt.Errorf("IaC rule response contained no items")
	}
	return &env.Items[0], nil
}

// IacRuleFilter is one search condition, e.g. {managed_by eq [upwind]}. An empty list returns every rule.
type IacRuleFilter struct {
	Field    string   `json:"field"`
	Operator string   `json:"operator"`
	Value    []string `json:"value"`
}

// SearchIacRules returns built-in and custom rules matching filters, paged as fetchPages describes.
// IacRulesMaxPageSize is the largest limit the rules search accepts.
const IacRulesMaxPageSize = 100

func (c *Client) SearchIacRules(ctx context.Context, filters []IacRuleFilter, pageSize, maxResults int) ([]IacRule, bool, error) {
	// Otherwise fetchPages asks for max_results in one page, which the API rejects above 100.
	if pageSize == 0 && (maxResults == 0 || maxResults > IacRulesMaxPageSize) {
		pageSize = IacRulesMaxPageSize
	}
	conditions := make([]searchCondition, 0, len(filters)) // non-nil: the API wants [], not null, for "no filter".
	for _, f := range filters {
		conditions = append(conditions, searchCondition(f))
	}
	return fetchPages[IacRule](ctx, c, http.MethodPost, codeIacRulesPath+"/search",
		searchRequest{Conditions: conditions}, pageSize, maxResults)
}

// IacCheck is one Rego policy that a rule runs on one platform.
type IacCheck struct {
	CheckID        string              `json:"check_id,omitempty"`
	RuleID         string              `json:"rule_id,omitempty"`
	Name           string              `json:"name,omitempty"`
	Description    string              `json:"description,omitempty"`
	Platforms      []string            `json:"platforms,omitempty"`
	CloudProvider  string              `json:"cloud_provider,omitempty"`
	Services       []string            `json:"services,omitempty"`
	Rego           string              `json:"rego,omitempty"`
	Validation     *IacCheckValidation `json:"validation,omitempty"`
	CreatorID      string              `json:"creator_id,omitempty"`
	LastModifierID string              `json:"last_modifier_id,omitempty"`
	CreateTime     string              `json:"create_time,omitempty"`
	UpdateTime     string              `json:"update_time,omitempty"`
}

// IacCheckValidation is a check's validation state; scans skip an "invalid" check until it is edited.
type IacCheckValidation struct {
	Status       string `json:"status,omitempty"`
	Reason       string `json:"reason,omitempty"`
	ValidateTime string `json:"validate_time,omitempty"`
}

// CreateIacCheckRequest: platforms takes exactly one item.
type CreateIacCheckRequest struct {
	Name        string   `json:"name,omitempty"`
	Description string   `json:"description,omitempty"`
	Platforms   []string `json:"platforms"`
	Rego        string   `json:"rego"`
}

// UpdateIacCheckRequest: nil fields keep their value. Platforms cannot change.
type UpdateIacCheckRequest struct {
	CheckID     string  `json:"check_id"`
	Name        *string `json:"name,omitempty"`
	Description *string `json:"description,omitempty"`
	Rego        *string `json:"rego,omitempty"`
}

type (
	bulkCreateIacChecksRequest struct {
		Checks []CreateIacCheckRequest `json:"checks"`
	}
	bulkUpdateIacChecksRequest struct {
		Checks []UpdateIacCheckRequest `json:"checks"`
	}
	bulkDeleteIacChecksRequest struct {
		CheckIDs []string `json:"check_ids"`
	}
)

func iacChecksPath(ruleID string) string { return codeIacRulesPath + "/" + ruleID + "/checks" }

// GetIacCheck searches on check_id, as there is no GET for one check. A missing rule 404s; a missing check is ErrNotFound.
func (c *Client) GetIacCheck(ctx context.Context, ruleID, checkID string) (*IacCheck, error) {
	checks, _, err := fetchPages[IacCheck](ctx, c, http.MethodPost, iacChecksPath(ruleID)+"/search",
		searchRequest{Conditions: []searchCondition{{Field: "check_id", Operator: "eq", Value: []string{checkID}}}}, 0, 1)
	if err != nil {
		return nil, err
	}
	if len(checks) == 0 {
		return nil, fmt.Errorf("IaC check %q: %w", checkID, ErrNotFound)
	}
	return &checks[0], nil
}

func (c *Client) CreateIacCheck(ctx context.Context, ruleID string, req CreateIacCheckRequest) (*IacCheck, error) {
	body, err := c.doRequest(ctx, http.MethodPost, iacChecksPath(ruleID)+"/bulk",
		bulkCreateIacChecksRequest{Checks: []CreateIacCheckRequest{req}})
	if err != nil {
		return nil, err
	}
	return decodeIacCheck(body)
}

func (c *Client) UpdateIacCheck(ctx context.Context, ruleID string, req UpdateIacCheckRequest) (*IacCheck, error) {
	body, err := c.doRequest(ctx, http.MethodPatch, iacChecksPath(ruleID)+"/bulk",
		bulkUpdateIacChecksRequest{Checks: []UpdateIacCheckRequest{req}})
	if err != nil {
		return nil, err
	}
	return decodeIacCheck(body)
}

func (c *Client) DeleteIacCheck(ctx context.Context, ruleID, checkID string) error {
	_, err := c.doRequest(ctx, http.MethodDelete, iacChecksPath(ruleID)+"/bulk",
		bulkDeleteIacChecksRequest{CheckIDs: []string{checkID}})
	return err
}

func decodeIacCheck(body []byte) (*IacCheck, error) {
	var env pageEnvelope[IacCheck]
	if err := json.Unmarshal(body, &env); err != nil {
		return nil, fmt.Errorf("decoding IaC check response: %w", err)
	}
	if len(env.Items) == 0 {
		return nil, fmt.Errorf("IaC check response contained no items")
	}
	return &env.Items[0], nil
}
