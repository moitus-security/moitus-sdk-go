package moitus

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/url"
	"strconv"
	"time"

	"github.com/moitus-security/moitus-sdk-go/audit"
)

// AuditEvent is one entry of a chain, as /v1/audit/events lists it; with open names, the object's
// name and a file's SHA-256 opened while its subject exists (not part of the chain).
type AuditEvent struct {
	audit.Entry
	ObjectName   string `json:"object_name,omitempty"`
	ObjectSHA256 string `json:"object_sha256,omitempty"`
}

// AuditQuery is which entries to list. OpenNames opens each object's name while its subject
// exists, which is itself recorded. Account lists the account's own chain (an account's key),
// not the organisation's.
type AuditQuery struct {
	From, To  time.Time
	Subject   string
	Type      string
	Result    string
	OpenNames bool
	Account   bool
	List
}

// AuditEvents lists a chain's entries in the Client's region, in order (the audit scope).
func (c *Client) AuditEvents(ctx context.Context, q AuditQuery) (Page[AuditEvent], error) {
	v := q.query()
	if !q.From.IsZero() {
		v.Set("from", q.From.UTC().Format(time.RFC3339Nano))
	}
	if !q.To.IsZero() {
		v.Set("to", q.To.UTC().Format(time.RFC3339Nano))
	}
	for k, s := range map[string]string{"subject": q.Subject, "type": q.Type, "result": q.Result} {
		if s != "" {
			v.Set(k, s)
		}
	}
	if q.OpenNames {
		v.Set("open_names", "true")
	}
	var p Page[AuditEvent]
	return p, c.do(ctx, request{method: "GET", path: "/v1/audit/events", query: v, noOrganisation: q.Account}, &p)
}

// ExportAudit is a chain's export in the Client's region from an entry (1 for the first), with a
// head signed for it: entries as JSON lines, then {"head": …}. Close it once read.
func (c *Client) ExportAudit(ctx context.Context, fromSeq uint64, account bool) (io.ReadCloser, error) {
	if fromSeq < 1 {
		fromSeq = 1
	}
	resp, err := c.send(ctx, request{method: "GET", path: "/v1/audit/export", noOrganisation: account,
		query: url.Values{"from_seq": {strconv.FormatUint(fromSeq, 10)}}})
	if err != nil {
		return nil, err
	}
	return resp.Body, nil
}

// AuditHead is the latest signed head of a chain in the Client's region.
func (c *Client) AuditHead(ctx context.Context, account bool) (audit.Head, error) {
	var h audit.Head
	return h, c.do(ctx, request{method: "GET", path: "/v1/audit/head", noOrganisation: account}, &h)
}

// AuditKeys are the keys the Client's region publishes as signing its heads (unsigned: anyone may
// ask). Pin them once, from a first answer or a channel the organisation trusts, and take later
// ones only through audit.Pin.
func (c *Client) AuditKeys(ctx context.Context) ([]audit.Key, error) {
	var out struct{ Items []audit.Key }
	return out.Items, c.do(ctx, request{method: "GET", path: "/v1/audit/keys", unsigned: true}, &out)
}

// AuditCheck is what CheckAudit found: the head checked, to keep as the next check's last, the
// keys pinned now, to keep as the next check's pinned, and how many entries were new.
type AuditCheck struct {
	Head    audit.Head
	Pinned  []audit.Key
	Entries uint64
}

// CheckAudit checks a chain in the Client's region with the pinned keys alone, as
// `moitus audit verify` does: it takes in the keys the pinned ones were rotated to from the
// published keys (audit.Pin), exports the chain from after last (the head the last check kept, or
// nil for the whole chain) and checks it (audit.VerifyExport), and that it is the chain asked
// for: the Client's region's, of its organisation (when its Config names one) or, with account,
// the account's own. An error means the chain, or a key,
// does not check: the export is not to be trusted.
func (c *Client) CheckAudit(ctx context.Context, pinned []audit.Key, last *audit.Head, account bool) (AuditCheck, error) {
	if len(pinned) == 0 {
		return AuditCheck{}, errors.New("moitus: no pinned keys: pin the first answer of AuditKeys, kept")
	}
	published, err := c.AuditKeys(ctx)
	if err != nil {
		return AuditCheck{}, err
	}
	keys, err := audit.Pin(pinned, published)
	if err != nil {
		return AuditCheck{}, err
	}
	from := uint64(1)
	if last != nil {
		from = last.Seq + 1
	}
	export, err := c.ExportAudit(ctx, from, account)
	if err != nil {
		return AuditCheck{}, err
	}
	defer export.Close()
	checked, err := audit.VerifyExport(export, keys, last)
	if err != nil {
		return AuditCheck{}, fmt.Errorf("moitus: the audit chain does not check: %w", err)
	}
	// The chain is the one asked for: this region's, and the organisation's or the account's own.
	h := checked.Head
	if h.Region != c.region || (account && h.Organisation != "") || (!account && c.organisation != "" && h.Organisation != c.organisation) {
		return AuditCheck{}, fmt.Errorf("moitus: the audit chain does not check: %w: the export is of %s/%s, not the chain asked for",
			audit.ErrChain, h.Region, h.Organisation)
	}
	return AuditCheck{Head: checked.Head, Pinned: keys, Entries: checked.Entries}, nil
}
