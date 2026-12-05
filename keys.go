package moitus

import (
	"fmt"
	"sync"
	"time"

	"github.com/moitus-security/moitus-sdk-go/internal/format"
)

// lent is a data key borrowed from moitus, with its binding and its lease.
type lent struct {
	id, key  []byte
	owner    format.Owner
	expires  time.Time
	maxSeals int64 // 0 for a key lent to open, which seals nothing
	seals    int64
}

// indexKey is a field's index key, lent for a lease.
type indexKey struct {
	key     []byte
	version uint32
	expires time.Time
}

type sealSlot struct{ region, subject string }

type indexSlot struct {
	region, field string
	version       uint32 // 0: the current version
}

// keyring is every key a Client holds, in its memory only: a key is forgotten when its lease ends,
// and every key of a subject or an organisation as soon as it is erased, here or by moitus.
type keyring struct {
	mu        sync.Mutex
	now       func() time.Time
	seal      map[sealSlot]*lent
	open      map[string]*lent // by the key's id
	index     map[indexSlot]*indexKey
	lastSweep time.Time
	uses      map[string]use // each field indexed: for whole values or for parts
	// erased are the subjects this process knows erased, or being erased by it, and allErased the
	// organisation: no key of theirs is kept again, even one whose loan was answered after.
	erased    map[string]bool
	allErased bool
}

type use int

const (
	whole use = iota + 1
	part
)

// use records a field's use for indexes, refusing a field used the other way: the whole value's
// field is never the parts', nor the other way round.
func (k *keyring) use(field string, u use) error {
	k.mu.Lock()
	defer k.mu.Unlock()
	if was, ok := k.uses[field]; ok && was != u {
		return &Error{Code: CodeInvalidRequest, Detail: fmt.Sprintf("field %q indexes whole values or parts, never both", field)}
	}
	k.uses[field] = u
	return nil
}

func newKeyring(now func() time.Time) *keyring {
	return &keyring{now: now, seal: map[sealSlot]*lent{}, open: map[string]*lent{}, index: map[indexSlot]*indexKey{}, uses: map[string]use{},
		erased: map[string]bool{}}
}

// sweep forgets every key whose lease has ended; mu held.
func (k *keyring) sweep() {
	now := k.now()
	if now.Sub(k.lastSweep) < time.Second {
		return
	}
	k.lastSweep = now
	for s, l := range k.seal {
		if !now.Before(l.expires) {
			clear(l.key)
			delete(k.seal, s)
		}
	}
	for id, l := range k.open {
		if !now.Before(l.expires) {
			clear(l.key)
			delete(k.open, id)
		}
	}
	for s, i := range k.index {
		if !now.Before(i.expires) {
			clear(i.key)
			delete(k.index, s)
		}
	}
}

// copy is the key with bytes of its own, so that forgetting the kept key (zeroing it) never
// changes a key in use.
func (l *lent) copy() lent {
	c := *l
	c.key = append([]byte(nil), l.key...)
	return c
}

// sealer takes one seal from the subject's key in a region: a copy of it, or false when there is
// none whose lease lets it seal one more.
func (k *keyring) sealer(region, subject string) (lent, bool) {
	k.mu.Lock()
	defer k.mu.Unlock()
	k.sweep()
	l, ok := k.seal[sealSlot{region, subject}]
	if !ok || !k.now().Before(l.expires) || l.seals >= l.maxSeals {
		return lent{}, false
	}
	l.seals++
	return l.copy(), true
}

// isErased says whether the subject ("" for the organisation's own) is known erased here; mu held.
func (k *keyring) isErasedLocked(subject string) bool {
	return k.allErased || (subject != "" && k.erased[subject])
}

func (k *keyring) isErased(subject string) bool {
	k.mu.Lock()
	defer k.mu.Unlock()
	return k.isErasedLocked(subject)
}

// keepSealer keeps a key to seal with, unless its subject is known erased: then the key is zeroed
// and false answered.
func (k *keyring) keepSealer(region string, l *lent) bool {
	k.mu.Lock()
	defer k.mu.Unlock()
	if k.isErasedLocked(l.owner.Subject) {
		clear(l.key)
		return false
	}
	if old, ok := k.seal[sealSlot{region, l.owner.Subject}]; ok && old != l {
		clear(old.key)
	}
	k.seal[sealSlot{region, l.owner.Subject}] = l
	return true
}

func (k *keyring) opener(id []byte) (lent, bool) {
	k.mu.Lock()
	defer k.mu.Unlock()
	k.sweep()
	l, ok := k.open[string(id)]
	if !ok || !k.now().Before(l.expires) {
		return lent{}, false
	}
	return l.copy(), true
}

func (k *keyring) keepOpener(l *lent) {
	k.mu.Lock()
	defer k.mu.Unlock()
	if k.isErasedLocked(l.owner.Subject) {
		clear(l.key)
		return
	}
	if old, ok := k.open[string(l.id)]; ok && old != l {
		clear(old.key)
	}
	k.open[string(l.id)] = l
}

func (k *keyring) indexer(s indexSlot) (indexKey, bool) {
	k.mu.Lock()
	defer k.mu.Unlock()
	k.sweep()
	i, ok := k.index[s]
	if !ok || !k.now().Before(i.expires) {
		return indexKey{}, false
	}
	return indexKey{append([]byte(nil), i.key...), i.version, i.expires}, true
}

func (k *keyring) keepIndexer(s indexSlot, i *indexKey) {
	k.mu.Lock()
	defer k.mu.Unlock()
	if k.allErased {
		clear(i.key)
		return
	}
	for _, slot := range []indexSlot{s, {s.region, s.field, i.version}} {
		if old, ok := k.index[slot]; ok && old != i {
			clear(old.key)
		}
	}
	k.index[s] = i
	s.version = i.version
	k.index[s] = &indexKey{append([]byte(nil), i.key...), i.version, i.expires}
}

// forgetSubject forgets every key the Client holds for a subject, in every region, and keeps none
// of its keys again.
func (k *keyring) forgetSubject(subject string) {
	if subject == "" {
		k.forgetAll()
		return
	}
	k.mu.Lock()
	defer k.mu.Unlock()
	k.erased[subject] = true
	for s, l := range k.seal {
		if s.subject == subject {
			clear(l.key)
			delete(k.seal, s)
		}
	}
	for id, l := range k.open {
		if l.owner.Subject == subject {
			clear(l.key)
			delete(k.open, id)
		}
	}
}

// forgetAll forgets every key, and keeps none again: the organisation was erased.
func (k *keyring) forgetAll() {
	k.mu.Lock()
	defer k.mu.Unlock()
	k.allErased = true
	k.clearLocked()
}

// clear forgets every key held now, and marks nothing: moitus answered a whole request erased,
// which may be one subject's (a held file's record) or the organisation's.
func (k *keyring) clear() {
	k.mu.Lock()
	defer k.mu.Unlock()
	k.clearLocked()
}

func (k *keyring) clearLocked() {
	for _, l := range k.seal {
		clear(l.key)
	}
	for _, l := range k.open {
		clear(l.key)
	}
	for _, i := range k.index {
		clear(i.key)
	}
	k.seal, k.open, k.index = map[sealSlot]*lent{}, map[string]*lent{}, map[indexSlot]*indexKey{}
}

// unerase lifts the mark of an erasure this process asked for and moitus did not do.
func (k *keyring) unerase(subject string) {
	k.mu.Lock()
	defer k.mu.Unlock()
	if subject == "" {
		k.allErased = false
		return
	}
	delete(k.erased, subject)
}

// has says whether the subject has a key in a region that may still seal.
func (k *keyring) has(region, subject string) bool {
	k.mu.Lock()
	defer k.mu.Unlock()
	l, ok := k.seal[sealSlot{region, subject}]
	return ok && k.now().Before(l.expires) && l.seals < l.maxSeals
}
