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
		enc := json.NewEncoder(w)
		for _, e := range r.entries[from-1:] {
			enc.Encode(e)
		}
		enc.Encode(map[string]audit.Head{"head": r.head})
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
	first, err := c.CheckAudit(ctx, []audit.Key{key}, nil, false)
	if err != nil || first.Entries != 5 || first.Head.Seq != 5 || len(first.Pinned) != 1 {
		t.Fatalf("checked: %+v %v", first, err)
	}
	again, err := c.CheckAudit(ctx, first.Pinned, &first.Head, false)
	if err != nil || again.Entries != 0 {
		t.Errorf("nothing new: %+v %v", again, err)
	}
	r.entries = append([]audit.Entry(nil), entries...)
	r.entries[4].Purpose = "billing"
	if _, err := c.CheckAudit(ctx, []audit.Key{key}, nil, false); !errors.Is(err, audit.ErrChain) {
		t.Errorf("an entry changed: %v", err)
	}
	if _, err := c.CheckAudit(ctx, nil, nil, false); err == nil {
		t.Error("checked with no key pinned")
	}
	r.entries = entries
	if _, err := c.CheckAudit(ctx, []audit.Key{key}, nil, true); !errors.Is(err, audit.ErrChain) {
		t.Errorf("an organisation's chain taken as the account's: %v", err)
	}
	other := auditClient(t, r, "org_000000000000000000aa")
	if _, err := other.CheckAudit(ctx, []audit.Key{key}, nil, false); !errors.Is(err, audit.ErrChain) {
		t.Errorf("another organisation's chain: %v", err)
	}
	if _, err := auditClient(t, r, "org_5r8n2f6j1p9s4y7kc3ga").CheckAudit(ctx, []audit.Key{key}, nil, false); err != nil {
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
	checked, err := c.CheckAudit(ctx, []audit.Key{old}, nil, false)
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
	if _, err := c.CheckAudit(ctx, checked.Pinned, nil, false); !errors.Is(err, audit.ErrRotation) {
		t.Errorf("a second rotation from the retired key: %v", err)
	}
	if !bytes.Equal(checked.Pinned[0].PublicKey, oldPublic) {
		t.Error("the pinned key changed")
	}
}
