package services

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/posternproxy/posternproxy/internal/caddy"
	"github.com/posternproxy/posternproxy/internal/iplist"
	"github.com/posternproxy/posternproxy/internal/models"
)

// maxAccessListFeedRanges bounds one feed. Tens of thousands of CIDRs inflate
// the generated Caddy config; an oversized feed is refused with its count.
const maxAccessListFeedRanges = 10000

// ErrAccessListFeedNotFound is returned when a feed id is not on the given list.
var ErrAccessListFeedNotFound = errors.New("access list feed not found")

// FeedPreviewInput asks for a provider snapshot, a provider refresh, or a
// custom URL fetch. Nothing is stored. FeedID, when set, diffs against that
// feed's saved ranges.
type FeedPreviewInput struct {
	Kind        string `json:"kind"`
	Ref         string `json:"ref"`
	Directive   string `json:"directive"`
	UseSnapshot bool   `json:"use_snapshot"`
	FeedID      int64  `json:"feed_id"`
}

// SaveFeedInput is a preview the admin has accepted. Ranges are validated
// again and stored as-shown; the controller does not fetch a second time.
type SaveFeedInput struct {
	Kind      string   `json:"kind"`
	Ref       string   `json:"ref"`
	Directive string   `json:"directive"`
	AsOf      string   `json:"as_of"`
	Ranges    []string `json:"ranges"`
}

type preparedFeed struct {
	kind      string
	ref       string
	directive string
	asOf      string
	ranges    []string
}

// Providers returns the built-in presets an access-list feed can use.
func (s *AccessListService) Providers() []models.AccessListProvider {
	providers := iplist.Providers()
	out := make([]models.AccessListProvider, 0, len(providers))
	for _, p := range providers {
		out = append(out, models.AccessListProvider{
			ID:            p.ID,
			Name:          p.Name,
			SnapshotCount: len(p.Snapshot),
			SnapshotAsOf:  p.SnapshotAsOf,
		})
	}
	return out
}

// PreviewFeed fetches and validates a feed without writing it.
func (s *AccessListService) PreviewFeed(ctx context.Context, in FeedPreviewInput) (*models.AccessListFeedPreview, error) {
	kind, ref, directive, err := normalizeFeedSource(in.Kind, in.Ref, in.Directive)
	if err != nil {
		return nil, err
	}
	ranges, asOf, err := fetchFeedRanges(ctx, kind, ref, in.UseSnapshot)
	if err != nil {
		return nil, err
	}
	ranges, err = validateFeedRanges(ranges)
	if err != nil {
		return nil, err
	}
	current := []string{}
	if in.FeedID != 0 {
		current, err = s.feedRanges(ctx, in.FeedID)
		if err != nil {
			return nil, err
		}
	}
	added, removed := diffRanges(current, ranges)
	return &models.AccessListFeedPreview{
		Kind: kind, Ref: ref, Directive: directive, AsOf: asOf,
		Ranges: ranges, Added: added, Removed: removed, Count: len(ranges),
	}, nil
}

// PreviewStoredFeed refreshes the feed already saved on a list. It persists nothing.
func (s *AccessListService) PreviewStoredFeed(ctx context.Context, listID, feedID int64) (*models.AccessListFeedPreview, error) {
	feed, err := s.feedByID(ctx, listID, feedID)
	if err != nil {
		return nil, err
	}
	return s.PreviewFeed(ctx, FeedPreviewInput{
		Kind: feed.Kind, Ref: feed.Ref, Directive: feed.Directive, FeedID: feed.ID,
	})
}

// SaveFeed inserts a feed when feedID is 0, or replaces that feed's ranges.
func (s *AccessListService) SaveFeed(ctx context.Context, callerID *int64, listID, feedID int64, input SaveFeedInput, ip string) (*models.AccessList, error) {
	prepared, err := prepareFeed(input)
	if err != nil {
		return nil, err
	}
	before, err := s.GetByID(ctx, listID)
	if err != nil || before == nil {
		return nil, fmt.Errorf("access list not found")
	}
	if feedID != 0 {
		if _, err := s.feedByID(ctx, listID, feedID); err != nil {
			return nil, err
		}
	}
	if err := s.persistFeed(ctx, listID, feedID, prepared); err != nil {
		return nil, err
	}
	action := "create_feed"
	if feedID != 0 {
		action = "update_feed"
	}
	return s.finishFeedChange(ctx, callerID, action, listID, before, ip)
}

// DeleteFeed removes a feed and only that feed's ranges.
func (s *AccessListService) DeleteFeed(ctx context.Context, callerID *int64, listID, feedID int64, ip string) (*models.AccessList, error) {
	before, err := s.GetByID(ctx, listID)
	if err != nil || before == nil {
		return nil, fmt.Errorf("access list not found")
	}
	if _, err := s.feedByID(ctx, listID, feedID); err != nil {
		return nil, err
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, fmt.Errorf("begin tx: %w", err)
	}
	defer tx.Rollback()
	if _, err := tx.ExecContext(ctx, `DELETE FROM access_list_clients WHERE feed_id = ?`, feedID); err != nil {
		return nil, fmt.Errorf("delete feed ranges: %w", err)
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM access_list_feeds WHERE id = ? AND access_list_id = ?`, feedID, listID); err != nil {
		return nil, fmt.Errorf("delete feed: %w", err)
	}
	if err := tx.Commit(); err != nil {
		return nil, fmt.Errorf("commit: %w", err)
	}
	return s.finishFeedChange(ctx, callerID, "delete_feed", listID, before, ip)
}

func (s *AccessListService) finishFeedChange(ctx context.Context, callerID *int64, action string, listID int64, before *models.AccessList, ip string) (*models.AccessList, error) {
	after, err := s.GetByID(ctx, listID)
	if err != nil {
		return nil, err
	}
	s.auditListChange(ctx, callerID, action, listID, before, after, ip)
	if s.sync != nil {
		return after, s.sync.SyncDirty(ctx)
	}
	return after, nil
}

func (s *AccessListService) persistFeed(ctx context.Context, listID, feedID int64, feed preparedFeed) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("begin tx: %w", err)
	}
	defer tx.Rollback()
	if feedID == 0 {
		res, err := tx.ExecContext(ctx, `
			INSERT INTO access_list_feeds (access_list_id, kind, ref, directive, as_of)
			VALUES (?,?,?,?,?)`, listID, feed.kind, feed.ref, feed.directive, feed.asOf)
		if err != nil {
			return fmt.Errorf("insert feed: %w", err)
		}
		feedID, err = res.LastInsertId()
		if err != nil {
			return fmt.Errorf("feed id: %w", err)
		}
	} else {
		if _, err := tx.ExecContext(ctx, `
			UPDATE access_list_feeds
			SET kind=?, ref=?, directive=?, as_of=?, updated_at=datetime('now')
			WHERE id=? AND access_list_id=?`,
			feed.kind, feed.ref, feed.directive, feed.asOf, feedID, listID); err != nil {
			return fmt.Errorf("update feed: %w", err)
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM access_list_clients WHERE feed_id = ?`, feedID); err != nil {
			return fmt.Errorf("replace feed ranges: %w", err)
		}
	}
	if err := insertFeedRanges(ctx, tx, listID, feedID, feed.directive, feed.ranges); err != nil {
		return err
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("commit: %w", err)
	}
	return nil
}

func insertFeedRanges(ctx context.Context, q dbQuerier, listID, feedID int64, directive string, ranges []string) error {
	for i, address := range ranges {
		if _, err := q.ExecContext(ctx, `
			INSERT INTO access_list_clients (access_list_id, address, directive, sort_order, feed_id)
			VALUES (?,?,?,?,?)`,
			listID, address, directive, i, feedID,
		); err != nil {
			return fmt.Errorf("insert feed range: %w", err)
		}
	}
	return nil
}

func (s *AccessListService) hydrateFeeds(ctx context.Context, q dbQuerier, al *models.AccessList) error {
	rows, err := q.QueryContext(ctx, `
		SELECT f.id, f.access_list_id, f.kind, f.ref, f.directive, f.as_of,
		       (SELECT COUNT(*) FROM access_list_clients c WHERE c.feed_id = f.id)
		FROM access_list_feeds f
		WHERE f.access_list_id = ?
		ORDER BY f.id`, al.ID)
	if err != nil {
		return err
	}
	defer rows.Close()
	al.Feeds = []models.AccessListFeed{}
	for rows.Next() {
		var f models.AccessListFeed
		if err := rows.Scan(&f.ID, &f.AccessListID, &f.Kind, &f.Ref, &f.Directive, &f.AsOf, &f.RangeCount); err != nil {
			return err
		}
		al.Feeds = append(al.Feeds, f)
	}
	return rows.Err()
}

func (s *AccessListService) feedByID(ctx context.Context, listID, feedID int64) (*models.AccessListFeed, error) {
	row := s.db.QueryRowContext(ctx, `
		SELECT id, access_list_id, kind, ref, directive, as_of,
		       (SELECT COUNT(*) FROM access_list_clients c WHERE c.feed_id = access_list_feeds.id)
		FROM access_list_feeds WHERE id = ? AND access_list_id = ?`, feedID, listID)
	var f models.AccessListFeed
	if err := row.Scan(&f.ID, &f.AccessListID, &f.Kind, &f.Ref, &f.Directive, &f.AsOf, &f.RangeCount); err != nil {
		if err == sql.ErrNoRows {
			return nil, ErrAccessListFeedNotFound
		}
		return nil, err
	}
	return &f, nil
}

func (s *AccessListService) feedRanges(ctx context.Context, feedID int64) ([]string, error) {
	rows, err := s.db.QueryContext(ctx, `
		SELECT address FROM access_list_clients WHERE feed_id = ? ORDER BY id`, feedID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []string{}
	for rows.Next() {
		var address string
		if err := rows.Scan(&address); err != nil {
			return nil, err
		}
		out = append(out, address)
	}
	return out, rows.Err()
}

func prepareFeed(input SaveFeedInput) (preparedFeed, error) {
	kind, ref, directive, err := normalizeFeedSource(input.Kind, input.Ref, input.Directive)
	if err != nil {
		return preparedFeed{}, err
	}
	asOf := strings.TrimSpace(input.AsOf)
	if asOf == "" || len(asOf) > 64 {
		return preparedFeed{}, fmt.Errorf("feed as_of is required")
	}
	ranges, err := validateFeedRanges(input.Ranges)
	if err != nil {
		return preparedFeed{}, err
	}
	return preparedFeed{kind: kind, ref: ref, directive: directive, asOf: asOf, ranges: ranges}, nil
}

func normalizeFeedSource(kind, ref, directive string) (string, string, string, error) {
	directive, err := normalizeDirective(directive)
	if err != nil {
		return "", "", "", err
	}
	kind = strings.TrimSpace(kind)
	ref = strings.TrimSpace(ref)
	switch kind {
	case "provider":
		if _, ok := iplist.Lookup(ref); !ok {
			return "", "", "", fmt.Errorf("unknown provider")
		}
		return kind, ref, directive, nil
	case "url":
		u, err := iplist.ValidateCustomURL(ref)
		if err != nil {
			return "", "", "", err
		}
		return kind, u.String(), directive, nil
	default:
		return "", "", "", fmt.Errorf("feed kind must be provider or url")
	}
}

func fetchFeedRanges(ctx context.Context, kind, ref string, snapshot bool) ([]string, string, error) {
	asOf := time.Now().UTC().Format("2006-01-02")
	if kind == "url" {
		if snapshot {
			return nil, "", fmt.Errorf("a URL feed has no offline snapshot")
		}
		ranges, err := iplist.FetchCustom(ctx, ref)
		return ranges, asOf, err
	}
	provider, ok := iplist.Lookup(ref)
	if !ok {
		return nil, "", fmt.Errorf("unknown provider")
	}
	if snapshot {
		if len(provider.Snapshot) == 0 {
			return nil, "", fmt.Errorf("%s has no offline snapshot; refresh from source", provider.Name)
		}
		if provider.SnapshotAsOf != "" {
			asOf = provider.SnapshotAsOf
		}
		return append([]string{}, provider.Snapshot...), asOf, nil
	}
	client := &http.Client{Timeout: time.Duration(iplist.FetchTimeoutSeconds()) * time.Second}
	ranges, err := provider.Fetch(ctx, client)
	return ranges, asOf, err
}

func validateFeedRanges(raw []string) ([]string, error) {
	if len(raw) > maxAccessListFeedRanges {
		return nil, feedTooLarge(len(raw))
	}
	ranges, err := caddy.ValidateProxyRanges(raw)
	if err != nil {
		return nil, fmt.Errorf("feed range rejected: %w", err)
	}
	if len(ranges) == 0 {
		return nil, fmt.Errorf("feed contained no ranges")
	}
	if len(ranges) > maxAccessListFeedRanges {
		return nil, feedTooLarge(len(ranges))
	}
	return ranges, nil
}

func feedTooLarge(n int) error {
	return fmt.Errorf("feed has %d ranges, which exceeds the limit of %d", n, maxAccessListFeedRanges)
}

func diffRanges(current, next []string) (added, removed []string) {
	cur := make(map[string]struct{}, len(current))
	nxt := make(map[string]struct{}, len(next))
	for _, r := range current {
		cur[r] = struct{}{}
	}
	for _, r := range next {
		nxt[r] = struct{}{}
	}
	added = []string{}
	removed = []string{}
	for _, r := range next {
		if _, ok := cur[r]; !ok {
			added = append(added, r)
		}
	}
	for _, r := range current {
		if _, ok := nxt[r]; !ok {
			removed = append(removed, r)
		}
	}
	return added, removed
}
