package keycloak

import (
	"cmp"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
)

// MaxReportedHolders bounds how many holders of an object are counted.
const MaxReportedHolders = 100

// boundedHolderQuery reads one more holder than reported, to detect truncation.
const boundedHolderQuery = "?first=0&max=101&briefRepresentation=true"

// Holders counts what still uses a provider object. It carries no identity.
type Holders struct {
	Count     int
	Truncated bool
}

// CountGroupMembers counts the direct members of a group.
func (c *Client) CountGroupMembers(ctx context.Context, realm, groupID string) (Holders, error) {
	return c.countHolders(ctx, adminRealmsPath+url.PathEscape(realm)+groupsSegment+url.PathEscape(groupID)+"/members")
}

// CountRealmRoleUsers counts the users directly holding a realm role.
func (c *Client) CountRealmRoleUsers(ctx context.Context, realm, role string) (Holders, error) {
	return c.countHolders(ctx, adminRealmsPath+url.PathEscape(realm)+rolesSegment+url.PathEscape(role)+"/users")
}

// RealmRoleGroups lists the paths of the groups directly holding a realm role.
// The second result is true when there are more than MaxReportedHolders.
func (c *Client) RealmRoleGroups(ctx context.Context, realm, role string) ([]string, bool, error) {
	return c.groupPaths(ctx, adminRealmsPath+url.PathEscape(realm)+rolesSegment+url.PathEscape(role)+"/groups")
}

// GroupChildren lists the paths of the direct subgroups of a group, with the
// same bound as RealmRoleGroups.
func (c *Client) GroupChildren(ctx context.Context, realm, groupID string) ([]string, bool, error) {
	return c.groupPaths(ctx, adminRealmsPath+url.PathEscape(realm)+groupsSegment+url.PathEscape(groupID)+childrenSegment)
}

func (c *Client) groupPaths(ctx context.Context, path string) ([]string, bool, error) {
	var groups []Group
	if err := c.get(ctx, path+boundedHolderQuery, &groups); err != nil {
		return nil, false, fmt.Errorf("list groups: %w", err)
	}
	paths := make([]string, 0, len(groups))
	for _, group := range groups {
		paths = append(paths, cmp.Or(group.Path, group.ID))
	}
	return paths, len(paths) > MaxReportedHolders, nil
}

// RemoveRealmRoleFromGroup takes one realm role away from a group.
func (c *Client) RemoveRealmRoleFromGroup(ctx context.Context, realm, groupID string, role RealmRole) error {
	path := adminRealmsPath + url.PathEscape(realm) + groupsSegment + url.PathEscape(groupID) + realmRoleMapSeg
	return c.writeRealmRoleMappings(ctx, http.MethodDelete, path, []RealmRole{{ID: role.ID, Name: role.Name}})
}

// CountIdentityProviderUsers counts the users linked to an identity provider.
// Keycloak drops these links when the provider is deleted.
func (c *Client) CountIdentityProviderUsers(ctx context.Context, realm, alias string) (Holders, error) {
	return c.countMatchingHolders(ctx, adminRealmsPath+url.PathEscape(realm)+"/users", "&idpAlias="+url.QueryEscape(alias))
}

func (c *Client) countHolders(ctx context.Context, path string) (Holders, error) {
	return c.countMatchingHolders(ctx, path, "")
}

func (c *Client) countMatchingHolders(ctx context.Context, path, filter string) (Holders, error) {
	var entries []json.RawMessage
	if err := c.get(ctx, path+boundedHolderQuery+filter, &entries); err != nil {
		return Holders{}, fmt.Errorf("count holders: %w", err)
	}
	return Holders{Count: min(len(entries), MaxReportedHolders), Truncated: len(entries) > MaxReportedHolders}, nil
}

// CountCompositeParents counts the realm and client roles that include the
// given realm role directly, default-roles-* included.
func (c *Client) CountCompositeParents(ctx context.Context, realm string, role RealmRole) (Holders, error) {
	parents, err := c.InventoryRealmRoles(ctx, realm)
	if err != nil {
		return Holders{}, fmt.Errorf("list realm roles: %w", err)
	}
	clients, err := c.InventoryClients(ctx, realm)
	if err != nil {
		return Holders{}, fmt.Errorf("list clients: %w", err)
	}
	for _, client := range clients {
		clientRoles, err := c.InventoryClientRoles(ctx, realm, client.ID)
		if err != nil {
			return Holders{}, fmt.Errorf("list client roles: %w", err)
		}
		for _, clientRole := range clientRoles {
			clientRole.ClientRole, clientRole.ContainerID = true, client.ID
			parents = append(parents, clientRole)
		}
	}
	count := 0
	for _, parent := range parents {
		if !parent.Composite || parent.ID == role.ID {
			continue
		}
		included, err := c.roleIncludes(ctx, realm, parent, role.ID)
		if err != nil {
			return Holders{}, err
		}
		if included {
			count++
		}
	}
	return Holders{Count: min(count, MaxReportedHolders), Truncated: count > MaxReportedHolders}, nil
}

func (c *Client) roleIncludes(ctx context.Context, realm string, parent RealmRole, childID string) (bool, error) {
	children, err := c.InventoryRoleChildren(ctx, realm, parent)
	if err != nil {
		return false, fmt.Errorf("read composite role: %w", err)
	}
	for _, child := range children {
		if child.ID == childID {
			return true, nil
		}
	}
	return false, nil
}
