package moitus_test

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/moitus-security/moitus-api/formats/vectors"

	"github.com/moitus-security/moitus-sdk-go"
	"github.com/moitus-security/moitus-sdk-go/audit"
)

// region answers /v1/audit/keys and /v1/audit/export from a chain, as moitus does.
type region struct {
	entries   []audit.Entry
	head      audit.Head
	published []audit.Key
	asked     string // the last events query
}

func (r *region) serve(w http.ResponseWriter, req *http.Request) {
	switch req.URL.Path {
	case "/v1/audit/keys":
		if req.Header.Get("Authorization") != "" {
			http.Error(w, "the keys are asked unsigned", 400)
			return
		}
		json.NewEncoder(w).Encode(map[string]any{"items": r.published})
	case "/v1/audit/export":
		if req.Header.Get("Authorization") == "" {
			w.WriteHeader(401)
			return
		}
		from, _ := strconv.Atoi(req.URL.Query().Get("from_seq"))
		// After a restore the head asked from did not see, from after the entry it kept, or from 1
		// when a later restore lost its entry.
		restores, _ := strconv.ParseUint(req.URL.Query().Get("restores"), 10, 64)
		if restores < r.head.Restores {
			kept := 0
			for _, e := range r.entries {
				if e.Restored != nil && e.Restored.Restores == restores+1 {
					kept = int(e.Restored.RestoredSeq) + 1
				}
			}
			if kept == 0 || kept < from {
				from = max(kept, 1)
			}
		}
		enc := json.NewEncoder(w)
		for _, e := range r.entries[from-1:] {
			enc.Encode(e)
		}
		enc.Encode(map[string]audit.Head{"head": r.head})
	case "/v1/audit/events":
		r.asked = req.URL.RawQuery
		json.NewEncoder(w).Encode(map[string]any{"items": r.entries, "restores": r.head.Restores})
	default:
		w.WriteHeader(404)
	}
}

func contractChain(t *testing.T) ([]audit.Entry, audit.Head, audit.Key) {
	t.Helper()
	raw, _ := vectors.Files.ReadFile("audit.json")
	var file struct {
		PublicKey string `json:"public_key"`
		Chains    []struct {
			Entries []audit.Entry `json:"entries"`
			Head    struct {
				audit.Head
				Signature string `json:"signature"`
			} `json:"head"`
		} `json:"chains"`
	}
	if err := json.Unmarshal(raw, &file); err != nil {
		t.Fatal(err)
	}
	head := file.Chains[0].Head.Head
	head.Signature, _ = hex.DecodeString(file.Chains[0].Head.Signature)
	public, _ := hex.DecodeString(file.PublicKey)
	return file.Chains[0].Entries, head, audit.Key{ID: "test-audit-1", Algorithm: audit.Algorithm, PublicKey: public,
		Since: time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)}
}

func auditClient(t *testing.T, r *region, organisation ...string) *moitus.Client {
	t.Helper()
	server := httptest.NewServer(http.HandlerFunc(r.serve))
	t.Cleanup(server.Close)
	c, err := moitus.New(moitus.Config{Addresses: map[string]string{"us": server.URL}, AccessKeyID: "MOLQ4X7K2W6E3R5T2Y6U", SecretAccessKey: "s",
		Organisation: strings.Join(organisation, "")})
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func signWith(t *testing.T, priv *ecdsa.PrivateKey, b []byte) []byte {
	t.Helper()
	sum := sha256.Sum256(b)
	sig, err := ecdsa.SignASN1(rand.Reader, priv, sum[:])
	if err != nil {
		t.Fatal(err)
	}
	return sig
}

// CheckAudit checks the contract's chain with its pinned key alone, then only what follows the
// head it kept; a chain rewritten behind it does not check.
func TestTheAuditChainIsCheckedWithThePinnedKeys(t *testing.T) {
	entries, head, key := contractChain(t)
	r := &region{entries: entries, head: head, published: []audit.Key{key}}
	c := auditClient(t, r)
	first, err := c.CheckAudit(ctx, []audit.Key{key}, nil, false, 0)
	if err != nil || first.Entries != 5 || first.Head.Seq != 5 || len(first.Pinned) != 1 {
		t.Fatalf("checked: %+v %v", first, err)
	}
	again, err := c.CheckAudit(ctx, first.Pinned, &first.Head, false, 0)
	if err != nil || again.Entries != 0 {
		t.Errorf("nothing new: %+v %v", again, err)
	}
	r.entries = append([]audit.Entry(nil), entries...)
	r.entries[4].Purpose = "billing"
	if _, err := c.CheckAudit(ctx, []audit.Key{key}, nil, false, 0); !errors.Is(err, audit.ErrChain) {
		t.Errorf("an entry changed: %v", err)
	}
	if _, err := c.CheckAudit(ctx, nil, nil, false, 0); err == nil {
		t.Error("checked with no key pinned")
	}
	r.entries = entries
	if _, err := c.CheckAudit(ctx, []audit.Key{key}, nil, true, 0); !errors.Is(err, audit.ErrChain) {
		t.Errorf("an organisation's chain taken as the account's: %v", err)
	}
	other := auditClient(t, r, "org_000000000000000000aa")
	if _, err := other.CheckAudit(ctx, []audit.Key{key}, nil, false, 0); !errors.Is(err, audit.ErrChain) {
		t.Errorf("another organisation's chain: %v", err)
	}
	if _, err := auditClient(t, r, "org_5r8n2f6j1p9s4y7kc3ga").CheckAudit(ctx, []audit.Key{key}, nil, false, 0); err != nil {
		t.Errorf("the organisation's own chain: %v", err)
	}
}

// A key pinned before a rotation takes the next key from the published keys alone; a second
// rotation from it, signed with its private half kept somewhere, is refused.
func TestTheAuditCheckFollowsARotation(t *testing.T) {
	entries, head, _ := contractChain(t)
	day := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	oldPriv, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	newPriv, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	oldPublic, _ := oldPriv.PublicKey.Bytes()
	newPublic, _ := newPriv.PublicKey.Bytes()
	old := audit.Key{ID: "audit-us-1", Algorithm: audit.Algorithm, PublicKey: oldPublic, Since: day}
	next := audit.Key{ID: "audit-us-2", Algorithm: audit.Algorithm, PublicKey: newPublic, Since: day.Add(24 * time.Hour), RotatedFrom: old.ID}
	next.RotationSignature = signWith(t, oldPriv, next.RotationBytes())
	retired := old
	retired.Until = &next.Since

	head.KeyID = next.ID
	head.Signature = signWith(t, newPriv, head.Bytes())
	r := &region{entries: entries, head: head, published: []audit.Key{retired, next}}
	c := auditClient(t, r)
	checked, err := c.CheckAudit(ctx, []audit.Key{old}, nil, false, 0)
	if err != nil || len(checked.Pinned) != 2 || checked.Pinned[1].ID != next.ID {
		t.Fatalf("after the rotation: %+v %v", checked, err)
	}

	forkPriv, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	forkPublic, _ := forkPriv.PublicKey.Bytes()
	fork := audit.Key{ID: "audit-us-3", Algorithm: audit.Algorithm, PublicKey: forkPublic, Since: day.Add(30 * time.Hour), RotatedFrom: old.ID}
	fork.RotationSignature = signWith(t, oldPriv, fork.RotationBytes())
	head.KeyID = fork.ID
	head.Signature = signWith(t, forkPriv, head.Bytes())
	r.head, r.published = head, []audit.Key{retired, next, fork}
	if _, err := c.CheckAudit(ctx, checked.Pinned, nil, false, 0); !errors.Is(err, audit.ErrRotation) {
		t.Errorf("a second rotation from the retired key: %v", err)
	}
	if !bytes.Equal(checked.Pinned[0].PublicKey, oldPublic) {
		t.Error("the pinned key changed")
	}
}

// restoredChain is one of the contract's restored chains, with the head signed before its restore.
func restoredChain(t *testing.T, i int) (entries []audit.Entry, head, before audit.Head) {
	t.Helper()
	raw, _ := vectors.Files.ReadFile("audit.json")
	type signed struct {
		audit.Head
		Signature string `json:"signature"`
	}
	var file struct {
		Restored []struct {
			Entries      []audit.Entry `json:"entries"`
			Head, Before signed
		} `json:"restored"`
	}
	if err := json.Unmarshal(raw, &file); err != nil {
		t.Fatal(err)
	}
	r := file.Restored[i]
	head, before = r.Head.Head, r.Before.Head
	head.Signature, _ = hex.DecodeString(r.Head.Signature)
	before.Signature, _ = hex.DecodeString(r.Before.Signature)
	return r.Entries, head, before
}

// After a restore of the audit log, CheckAudit asks the export from the head it kept with its
// count, checks it, and says what each restore kept and lost; until the count is acknowledged it
// answers ErrUnacknowledgedRestores with the check, the head to keep included.
func TestARestoredChainIsCheckedAndReportedUntilAcknowledged(t *testing.T) {
	_, _, key := contractChain(t)
	entries, head, before := restoredChain(t, 0)
	r := &region{entries: entries, head: head, published: []audit.Key{key}}
	c := auditClient(t, r, "org_5r8n2f6j1p9s4y7kc3ga")
	checked, err := c.CheckAudit(ctx, []audit.Key{key}, &before, false, 0)
	if !errors.Is(err, moitus.ErrUnacknowledgedRestores) || checked.Head.Restores != 1 || checked.Head.Seq != 6 ||
		len(checked.Restores) != 1 || checked.Restores[0].Restored.RestoredSeq != 3 || checked.Entries != 3 {
		t.Fatalf("from the head before the restore: %+v %v", checked, err)
	}
	if _, err := c.CheckAudit(ctx, []audit.Key{key}, &before, false, 1); err != nil {
		t.Errorf("acknowledged: %v", err)
	}
	if again, err := c.CheckAudit(ctx, []audit.Key{key}, &checked.Head, false, 1); err != nil || again.Entries != 0 {
		t.Errorf("nothing new since: %+v %v", again, err)
	}

	entries, head, _ = restoredChain(t, 2)
	_, _, lostFrom := restoredChain(t, 0)
	r.entries, r.head = entries, head
	lost, err := c.CheckAudit(ctx, []audit.Key{key}, &lostFrom, false, 2)
	if err != nil || !lost.Lost || lost.Head.Restores != 2 || lost.Entries != 5 {
		t.Errorf("from a head whose restore a later one lost: %+v %v", lost, err)
	}
}

// The events list reads from a seq and says the chain's count of restores.
func TestTheEventsListSaysTheCountOfRestores(t *testing.T) {
	entries, head, _ := restoredChain(t, 0)
	r := &region{entries: entries, head: head}
	page, err := auditClient(t, r, "org_5r8n2f6j1p9s4y7kc3ga").AuditEvents(ctx, moitus.AuditQuery{FromSeq: 4})
	if err != nil || page.Restores != 1 || len(page.Items) != 6 || page.Items[4].Restored == nil {
		t.Fatalf("%+v %v", page, err)
	}
	if !strings.Contains(r.asked, "from_seq=4") {
		t.Errorf("asked %s", r.asked)
	}
}
