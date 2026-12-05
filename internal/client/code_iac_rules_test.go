package client

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
)

const iacRuleJSON = `{"items":[{"rule_id":"IAC-RULE-1","name":"n","severity":"high","status":"enabled",
"managed_by":"organization","scope":{"exclusions":{"file_paths":[],"resource_kinds":[],"resource_names":["*-public"]}}}]}`

func TestIacRuleRoutes(t *testing.T) {
	cases := []struct {
		name, method, path, body string
		call                     func(*Client) error
	}{
		{"get", http.MethodGet, "/beta/organizations/org_test/code/rules/iac/IAC-RULE-1", "",
			func(c *Client) error { _, err := c.GetIacRule(context.Background(), "IAC-RULE-1"); return err }},
		{"create", http.MethodPost, "/beta/organizations/org_test/code/rules/iac/bulk",
			`{"rules":[{"name":"n","severity":"high","scope":{"exclusions":{"file_paths":[],"resource_kinds":[],"resource_names":[]}}}]}`,
			func(c *Client) error {
				_, err := c.CreateIacRule(context.Background(), CreateIacRuleRequest{Name: "n", Severity: "high",
					Scope: &IacRuleScope{Exclusions: &IacRuleExclusions{FilePaths: []string{}, ResourceKinds: []string{}, ResourceNames: []string{}}}})
				return err
			}},
		{"update", http.MethodPatch, "/beta/organizations/org_test/code/rules/iac/bulk",
			`{"rules":[{"rule_id":"IAC-RULE-1","status":"disabled"}]}`,
			func(c *Client) error {
				s := "disabled"
				_, err := c.UpdateIacRule(context.Background(), UpdateIacRuleRequest{RuleID: "IAC-RULE-1", Status: &s})
				return err
			}},
		{"delete", http.MethodDelete, "/beta/organizations/org_test/code/rules/iac/bulk", `{"rule_ids":["IAC-RULE-1"]}`,
			func(c *Client) error { return c.DeleteIacRule(context.Background(), "IAC-RULE-1") }},
		{"search with no filter", http.MethodPost, "/beta/organizations/org_test/code/rules/iac/search", `{"conditions":[]}`,
			func(c *Client) error { _, _, err := c.SearchIacRules(context.Background(), nil, 0, 0); return err }},
		{"get check", http.MethodPost, "/beta/organizations/org_test/code/rules/iac/IAC-RULE-1/checks/search",
			`{"conditions":[{"field":"check_id","operator":"eq","value":["C-1"]}]}`,
			func(c *Client) error { _, err := c.GetIacCheck(context.Background(), "IAC-RULE-1", "C-1"); return err }},
		{"create check", http.MethodPost, "/beta/organizations/org_test/code/rules/iac/IAC-RULE-1/checks/bulk",
			`{"checks":[{"platforms":["terraform"],"rego":"deny"}]}`,
			func(c *Client) error {
				_, err := c.CreateIacCheck(context.Background(), "IAC-RULE-1", CreateIacCheckRequest{Platforms: []string{"terraform"}, Rego: "deny"})
				return err
			}},
		{"delete check", http.MethodDelete, "/beta/organizations/org_test/code/rules/iac/IAC-RULE-1/checks/bulk", `{"check_ids":["C-1"]}`,
			func(c *Client) error { return c.DeleteIacCheck(context.Background(), "IAC-RULE-1", "C-1") }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				body, _ := io.ReadAll(r.Body)
				if r.Method != tc.method || r.URL.Path != tc.path || string(body) != tc.body {
					t.Errorf("got %s %s %s\nwant %s %s %s", r.Method, r.URL.Path, body, tc.method, tc.path, tc.body)
				}
				if r.Method == http.MethodDelete {
					w.WriteHeader(http.StatusNoContent)
					return
				}
				_, _ = io.WriteString(w, iacRuleJSON)
			}))
			defer srv.Close()
			if err := tc.call(newTestClient(srv)); err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
		})
	}
}

func TestGetIacRule_NotFound(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, `{"error":"not found"}`, http.StatusNotFound)
	}))
	defer srv.Close()
	if _, err := newTestClient(srv).GetIacRule(context.Background(), "missing"); !IsNotFound(err) {
		t.Fatalf("want a not-found error, got %v", err)
	}
}

// The rules search rejects a limit above 100, so a larger max_results must page instead.
func TestSearchIacRules_CapsPageSize(t *testing.T) {
	for _, tc := range []struct {
		pageSize, maxResults int
		want                 string
	}{
		{0, 0, "100"}, {0, 150, "100"}, {0, 20, "20"}, {30, 150, "30"},
	} {
		var got string
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			got = r.URL.Query().Get("limit")
			_, _ = io.WriteString(w, `{"items":[],"metadata":{}}`)
		}))
		if _, _, err := newTestClient(srv).SearchIacRules(context.Background(), nil, tc.pageSize, tc.maxResults); err != nil {
			t.Fatal(err)
		}
		srv.Close()
		if got != tc.want {
			t.Errorf("page_size=%d max_results=%d: limit=%q, want %q", tc.pageSize, tc.maxResults, got, tc.want)
		}
	}
}
