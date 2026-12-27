package hankoapi

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/Alien6-Studio/hankoshell-operator/internal/httpsecurity"
)

const (
	maxResponseBytes = 1 << 20
	// positionListWindow lets the organizations of one realm, reconciled in the
	// same burst, share a single list. It stays below the reconcile interval so
	// that every periodic reconcile still observes drift.
	positionListWindow = 15 * time.Second
)

// PositionSpec is the API projection of one HankoOrganization node.
type PositionSpec struct {
	Title    string   `json:"title"`
	ParentID string   `json:"parent_id"`
	GroupID  string   `json:"group_id"`
	RoleIDs  []string `json:"role_ids"`
}

type position struct {
	ID       string   `json:"id"`
	Title    string   `json:"title"`
	ParentID string   `json:"parent_id"`
	GroupID  string   `json:"group_id"`
	RoleIDs  []string `json:"role_ids"`
}

// matches reports whether the position already carries the declared state.
// Roles are a set: neither their order nor a repetition is drift.
func (p position) matches(spec PositionSpec) bool {
	return p.Title == spec.Title && p.ParentID == spec.ParentID && p.GroupID == spec.GroupID &&
		slices.Equal(roleSet(p.RoleIDs), roleSet(spec.RoleIDs))
}

func roleSet(roles []string) []string {
	sorted := slices.Clone(roles)
	slices.Sort(sorted)
	return slices.Compact(sorted)
}

type positionList struct {
	positions []position
	readAt    time.Time
}

// PositionClient converges operator-owned nodes into the hankoShell API model used
// by hankoShell. The API, rather than its database, remains the boundary.
type PositionClient struct {
	baseURL    string
	adminToken string
	httpClient *http.Client
	now        func() time.Time

	mu             sync.Mutex
	lists          map[string]positionList
	throttledUntil time.Time
}

// NewPositionClient validates the cluster-local API endpoint and credential.
func NewPositionClient(rawURL, adminToken string, httpClient *http.Client) (*PositionClient, error) {
	baseURL, err := normalizeURL(rawURL)
	if err != nil {
		return nil, err
	}
	if strings.TrimSpace(adminToken) == "" {
		return nil, fmt.Errorf("HANKO_API_TOKEN is required for organization projection")
	}
	if httpClient == nil {
		httpClient = &http.Client{Timeout: 5 * time.Second}
	}
	return &PositionClient{
		baseURL: baseURL, adminToken: strings.TrimSpace(adminToken), httpClient: httpClient,
		now: time.Now, lists: map[string]positionList{},
	}, nil
}

// RequireHTTPS secures the enterprise projector before it is used.
func (c *PositionClient) RequireHTTPS() error {
	if c == nil {
		return ErrProjectorUnavailable
	}
	secured, err := httpsecurity.RequireHTTPS(c.httpClient, c.baseURL)
	if err != nil {
		return err
	}
	c.httpClient = secured
	return nil
}

// EnsurePosition adopts the unique position already bound to groupID or
// creates it, and writes only when its state differs from the declaration. This
// makes CRD reconciliation idempotent across operator restarts and adoption of
// pre-existing UI data.
func (c *PositionClient) EnsurePosition(ctx context.Context, realm string, spec PositionSpec) (string, error) {
	if c == nil {
		return "", ErrProjectorUnavailable
	}
	// Reads and writes are serialized so that a shared list never hides a
	// position that another organization is creating.
	c.mu.Lock()
	defer c.mu.Unlock()
	matched, shared, err := c.find(ctx, realm, spec.GroupID, false)
	if err != nil {
		return "", err
	}
	if shared && (matched == nil || !matched.matches(spec)) {
		// Never write from a list that may be out of date.
		if matched, _, err = c.find(ctx, realm, spec.GroupID, true); err != nil {
			return "", err
		}
	}
	if matched == nil {
		return c.create(ctx, realm, spec)
	}
	if matched.matches(spec) {
		return matched.ID, nil
	}
	delete(c.lists, realm)
	if err := c.request(ctx, http.MethodPatch, itemPath(realm, matched.ID), spec, nil, http.StatusNoContent); err != nil {
		return "", err
	}
	return matched.ID, nil
}

func (c *PositionClient) create(ctx context.Context, realm string, spec PositionSpec) (string, error) {
	delete(c.lists, realm)
	var created position
	if err := c.request(ctx, http.MethodPost, collectionPath(realm), spec, &created, http.StatusCreated); err != nil {
		return "", err
	}
	if created.ID == "" {
		return "", fmt.Errorf("hanko position create response has no id")
	}
	return created.ID, nil
}

// find returns the only position bound to groupID, or nil, and whether it comes
// from a list that was read earlier.
func (c *PositionClient) find(ctx context.Context, realm, groupID string, fresh bool) (*position, bool, error) {
	positions, shared, err := c.list(ctx, realm, fresh)
	if err != nil {
		return nil, false, err
	}
	var matched *position
	for i := range positions {
		if positions[i].GroupID != groupID {
			continue
		}
		if matched != nil {
			// The duplicate may already be resolved: read again next time.
			delete(c.lists, realm)
			return nil, false, fmt.Errorf("multiple Hanko positions are bound to group %q", groupID)
		}
		matched = &positions[i]
	}
	return matched, shared, nil
}

// DeletePosition removes a previously projected position. A missing position
// is already converged and therefore succeeds.
func (c *PositionClient) DeletePosition(ctx context.Context, realm, positionID string) error {
	if c == nil {
		return ErrProjectorUnavailable
	}
	if positionID == "" {
		return nil
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	delete(c.lists, realm)
	return c.request(ctx, http.MethodDelete, itemPath(realm, positionID), nil, nil, http.StatusNoContent, http.StatusNotFound)
}

func (c *PositionClient) list(ctx context.Context, realm string, fresh bool) ([]position, bool, error) {
	if known, ok := c.lists[realm]; ok && !fresh && c.now().Sub(known.readAt) < positionListWindow {
		return known.positions, true, nil
	}
	delete(c.lists, realm)
	var response struct {
		Positions []position `json:"positions"`
	}
	if err := c.request(ctx, http.MethodGet, collectionPath(realm), nil, &response, http.StatusOK); err != nil {
		return nil, false, err
	}
	c.lists[realm] = positionList{positions: response.Positions, readAt: c.now()}
	return response.Positions, false, nil
}

func (c *PositionClient) request(ctx context.Context, method, path string, body, output any, expected ...int) error {
	// Once the API has asked to wait, no organization insists before the delay.
	if wait := c.throttledUntil.Sub(c.now()); wait > 0 {
		return &StatusError{Code: http.StatusTooManyRequests, RetryAfter: wait}
	}
	var reader io.Reader
	if body != nil {
		encoded, err := json.Marshal(body)
		if err != nil {
			return fmt.Errorf("encode Hanko position projection: %w", err)
		}
		reader = bytes.NewReader(encoded)
	}
	request, err := http.NewRequestWithContext(ctx, method, c.baseURL+path, reader)
	if err != nil {
		return fmt.Errorf("create Hanko position projection request: %w", err)
	}
	request.Header.Set("Authorization", "Bearer "+c.adminToken)
	request.Header.Set("Accept", "application/json")
	if body != nil {
		request.Header.Set("Content-Type", "application/json")
	}
	response, err := c.httpClient.Do(request)
	if err != nil {
		return errors.New("organization projection request failed")
	}
	defer func() { _ = response.Body.Close() }()
	if !hasStatus(expected, response.StatusCode) {
		status := newStatusError(response, c.now())
		if status.RetryAfter > 0 {
			c.throttledUntil = c.now().Add(status.RetryAfter)
		}
		return status
	}
	if output == nil || response.StatusCode == http.StatusNoContent || response.StatusCode == http.StatusNotFound {
		return nil
	}
	raw, err := io.ReadAll(io.LimitReader(response.Body, maxResponseBytes+1))
	if err != nil || len(raw) > maxResponseBytes {
		return errors.New("organization projection response exceeds its read budget or is unavailable")
	}
	if err := json.Unmarshal(raw, output); err != nil {
		return errors.New("invalid organization projection response")
	}
	return nil
}

func normalizeURL(raw string) (string, error) {
	parsed, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || !parsed.IsAbs() || parsed.Host == "" || parsed.Opaque != "" {
		return "", fmt.Errorf("HANKO_API_URL must be absolute")
	}
	if parsed.User != nil || parsed.RawQuery != "" || parsed.ForceQuery || parsed.Fragment != "" || strings.Contains(raw, "#") {
		return "", fmt.Errorf("HANKO_API_URL must not contain credentials, query parameters or a fragment")
	}
	secure := parsed.Scheme == "https"
	clusterLocal := parsed.Scheme == "http" && (isLoopback(parsed.Hostname()) || strings.HasSuffix(parsed.Hostname(), ".svc") || strings.HasSuffix(parsed.Hostname(), ".svc.cluster.local"))
	if !secure && !clusterLocal {
		return "", fmt.Errorf("HANKO_API_URL must use HTTPS or a cluster-local HTTP service")
	}
	return strings.TrimRight(parsed.String(), "/"), nil
}

func collectionPath(realm string) string {
	return "/api/v1/realms/" + url.PathEscape(realm) + "/org/positions"
}

func itemPath(realm, positionID string) string {
	return collectionPath(realm) + "/" + url.PathEscape(positionID)
}

func isLoopback(host string) bool {
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

func hasStatus(expected []int, actual int) bool {
	for _, status := range expected {
		if status == actual {
			return true
		}
	}
	return false
}
