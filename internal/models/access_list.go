package models

const (
	// MatchModeClient matches the trusted visitor IP (Caddy client_ip).
	MatchModeClient = "client"
	// MatchModePeer matches the socket peer (Caddy remote_ip), ignoring
	// trusted-proxy resolution. Used to lock an origin to a CDN edge.
	MatchModePeer = "peer"
)

// AccessList is a named set of IP rules used to restrict access to proxy hosts.
type AccessList struct {
	ID        int64              `json:"id"`
	Name      string             `json:"name"`
	MatchMode string             `json:"match_mode"`
	Clients   []AccessListClient `json:"clients,omitempty"`
	Feeds     []AccessListFeed   `json:"feeds"`
	CreatedAt string             `json:"created_at"`
	UpdatedAt string             `json:"updated_at"`
}

// AccessListFeed is an external source whose ranges are applied as one directive.
type AccessListFeed struct {
	ID           int64  `json:"id"`
	AccessListID int64  `json:"access_list_id"`
	Kind         string `json:"kind"`
	Ref          string `json:"ref"`
	Directive    string `json:"directive"`
	AsOf         string `json:"as_of"`
	RangeCount   int    `json:"range_count"`
}

// AccessListProvider is a built-in preset the editor can apply as a feed.
type AccessListProvider struct {
	ID            string `json:"id"`
	Name          string `json:"name"`
	SnapshotCount int    `json:"snapshot_count"`
	SnapshotAsOf  string `json:"snapshot_as_of"`
}

// AccessListFeedPreview is a fetched feed that has not been saved.
type AccessListFeedPreview struct {
	Kind      string   `json:"kind"`
	Ref       string   `json:"ref"`
	Directive string   `json:"directive"`
	AsOf      string   `json:"as_of"`
	Ranges    []string `json:"ranges"`
	Added     []string `json:"added"`
	Removed   []string `json:"removed"`
	Count     int      `json:"count"`
}

// AccessListClient is a single IP/CIDR entry in an AccessList, with a directive
// of "allow" or "deny".
type AccessListClient struct {
	ID           int64  `json:"id"`
	AccessListID int64  `json:"access_list_id"`
	Address      string `json:"address"`
	Directive    string `json:"directive"`
	SortOrder    int    `json:"sort_order"`
}
