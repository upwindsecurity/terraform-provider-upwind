package client

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
)

const storiesPath = "/threats/stories"

// Story mirrors the API threat story object. Stories are platform-generated, so
// there is no create endpoint and the provider exposes them read-only.
//
// Note the list/search endpoints return a SUBSET of the fields the singular GET
// returns: description and status_reason are absent from collection responses.
// A data source built on the collection must leave those null rather than
// guessing, or fetch each story individually.
type Story struct {
	ID           string   `json:"id,omitempty"`
	Title        string   `json:"title,omitempty"`
	Description  string   `json:"description,omitempty"`
	Severity     string   `json:"severity,omitempty"`
	Status       string   `json:"status,omitempty"`
	StatusReason string   `json:"status_reason,omitempty"`
	DetectionIDs []string `json:"detection_ids,omitempty"`
	CreateTime   string   `json:"create_time,omitempty"`
	UpdateTime   string   `json:"update_time,omitempty"`
}

// PaginationMetadata is the cursor envelope shared by every paginated v2 endpoint.
type PaginationMetadata struct {
	Limit          int    `json:"limit,omitempty"`
	NextCursor     string `json:"next_cursor,omitempty"`
	PreviousCursor string `json:"previous_cursor,omitempty"`
}

type storyEnvelope struct {
	Items    []Story            `json:"items"`
	Metadata PaginationMetadata `json:"metadata"`
}

// StoryFilter is one condition for SearchStories. Supported fields are severity,
// status, create_time, and update_time; supported operators are eq, in, gte, lte.
type StoryFilter struct {
	Field    string   `json:"field"`
	Operator string   `json:"operator"`
	Value    []string `json:"value"`
}

// GetStory fetches a single story by id. This is the only endpoint that returns
// description and status_reason.
func (c *Client) GetStory(ctx context.Context, id string) (*Story, error) {
	body, err := c.doRequest(ctx, http.MethodGet, storiesPath+"/"+id, nil)
	if err != nil {
		return nil, err
	}

	var env storyEnvelope
	if err := json.Unmarshal(body, &env); err != nil {
		return nil, fmt.Errorf("decoding story response: %w", err)
	}
	if len(env.Items) == 0 {
		return nil, fmt.Errorf("story %q: %w", id, ErrNotFound)
	}
	return &env.Items[0], nil
}

// ListStories returns the stories matching the given filters, paging until the
// results run out or maxResults is reached. No filters matches all stories.
//
// pageSize tunes the fetch; maxResults caps what comes back, and with it the
// size of the Terraform state, since every story returned is written there.
// Zero means unlimited for both. The second return value reports truncation:
// a caller that counts results has no other way to tell.
func (c *Client) ListStories(ctx context.Context, filters []StoryFilter, pageSize, maxResults int) ([]Story, bool, error) {
	// The search endpoint rejects an empty conditions list with a 400, so unfiltered reads use the plain list.
	if len(filters) == 0 {
		return fetchPages[Story](ctx, c, http.MethodGet, storiesPath, nil, pageSize, maxResults)
	}
	return fetchPages[Story](ctx, c, http.MethodPost, storiesPath+"/search",
		searchRequest{Conditions: toSearchConditions(filters)}, pageSize, maxResults)
}

// toSearchConditions converts story filters into the generic search condition
// shape. Only ever called with a non-empty slice: an empty conditions list is
// rejected by the API, so callers use the plain list endpoint instead.
func toSearchConditions(filters []StoryFilter) []searchCondition {
	out := make([]searchCondition, 0, len(filters))
	for _, f := range filters {
		out = append(out, searchCondition(f))
	}
	return out
}
