package keycloak

import (
	"context"
	"encoding/json"
	"fmt"
	"net/url"
)

// MaxReportedHolders bounds how many holders of an object are counted.
const MaxReportedHolders = 100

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

// CountRealmRoleGroups counts the groups directly holding a realm role.
func (c *Client) CountRealmRoleGroups(ctx context.Context, realm, role string) (Holders, error) {
	return c.countHolders(ctx, adminRealmsPath+url.PathEscape(realm)+rolesSegment+url.PathEscape(role)+"/groups")
}

func (c *Client) countHolders(ctx context.Context, path string) (Holders, error) {
	var entries []json.RawMessage
	query := fmt.Sprintf("?first=0&max=%d&briefRepresentation=true", MaxReportedHolders+1)
	if err := c.get(ctx, path+query, &entries); err != nil {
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
