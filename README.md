# moitus for Go

The Go library of [moitus](https://moitus.com), secure storage for companies. Built against the
contract in [moitus-api](https://github.com/moitus-security/moitus-api): its API, its formats and
their test vectors. Not released yet.

```
go get github.com/moitus-security/moitus-sdk-go
```

- **The API**, every request signed with your access key (AWS Signature Version 4, service
  `moitus`; the secret never travels): subjects, erasures, buckets, object records, retention and
  legal holds, organisations, access keys and the audit log.
- **`Seal` and `Open`** for the personal values you keep in your own database, each sealed for the
  person it belongs to (a subject) and the field it is kept in, with a data key borrowed from moitus
  for a few minutes and kept in this process's memory only. moitus never sees the values; your
  database never holds a key.
- **A blind index**, to find a row by an exact value without opening any.
- **The audit log, checked** with the keys you pinned, as `moitus audit verify` checks it.
- **`moitustest`**, moitus in memory for your own tests.

For files, use any S3 library with moitus's S3 address and your access keys.

## Sealing and opening

```go
c, err := moitus.New(moitus.Config{
	Addresses:       map[string]string{"us": "https://api.us.moitus.com"},
	AccessKeyID:     os.Getenv("MOITUS_ACCESS_KEY_ID"),
	SecretAccessKey: os.Getenv("MOITUS_SECRET_ACCESS_KEY"),
})

people, err := c.CreateSubjects(ctx, 1, "signup-4711") // keep people[0].ID beside your record
phone, err := c.Seal(ctx, people[0].ID, "patients.phone", []byte("+34 600 000 001"))
// keep phone (text, starting TVYB) in the row

value, err := c.Open(ctx, row.Subject, "patients.phone", row.Phone)
```

- `Open` takes the subject and field you expect, from the row the value was read from. A value
  copied into another person's row is refused (`ErrWrongSubject`), one moved to another column or
  changed does not open (`ErrDoesNotOpen`), and neither gives anything of itself.
- `Borrow` borrows the keys of many subjects in one request before a batch of `Seal`s; `OpenAll`
  opens many values with one request for the keys it lacks. `BorrowFor(ctx, "form-118", …)` does
  the same and records your id of what the keys seal (1 to 256 bytes, sealed in the audit log) with
  each loan it asks; a subject whose key is in memory is not asked again.
- `OpenOnce` opens with a loan of its own, recorded in the audit log with its purpose and object
  id (`moitus.Loan{Purpose: "support", ObjectID: "ticket-81"}`), and keeps no key.
- `SealValues` and `OpenValues` have moitus seal and open, for code that should hold no key even
  for minutes.
- `Config.Purpose` (`intake`, `support`) is written to the audit entry of every key the Client
  borrows, every index key, and every value moitus seals or opens for it.
- `moitus.WithRequestID(ctx, "case-5521.req_1")` names your own id for the requests made with
  `ctx`: moitus answers with it and records it as the `request_id` of each audit entry they write,
  so a loan is found by your reference. 8 to 64 of `A-Z`, `a-z`, `0-9`, `.`, `_` and `-`; it is
  written plain in the audit log, so use your request id, never a name or an email. Another shape
  is refused before anything is sent.
- Errors are `*moitus.Error`, matched with `errors.Is(err, moitus.ErrErased)` and the other `Err…`
  values; a batch answers each item's.

## The keys this library keeps

- A borrowed key is kept in memory only, and forgotten when its lease ends (5 minutes by default,
  never more than 60) or once it has sealed its count, whichever comes first.
- Erasing a subject (`EraseSubject(ctx, id, confirm)`, `confirm` repeating the id from another
  source than the first, such as the person's own request) forgets every key the process holds for
  it before moitus is asked, and keeps none of its keys again, even one lent to another goroutine
  while the erasure runs; erasing the organisation does the same for every key. When moitus answers
  that a subject or the organisation is erased, the same happens at once, in this process. A whole
  request answered `erased` (a held file's record of an erased person) makes the process forget
  every key it holds, and borrow again what it needs. Should moitus refuse the erasure, the
  subject's values seal and open again. A key another process
  borrowed lives until its own lease ends, at most.
- Keys are handed to the code that seals as copies, and the kept key is zeroed when forgotten; Go
  does not promise that no other copy of the bytes is left in memory.

## The blind index

```go
index, err := c.Index(ctx, "patients.phone", []byte(normalised))
parts, err := c.IndexParts(ctx, "patients.name", "patients.name.trigrams", moitus.Trigrams(name))
```

The value is hashed exactly as given: normalise it the same way before sealing and before
indexing. What an index reveals, plainly:

- **Equality.** Rows with the same index hold the same value in that field: whoever reads your
  database sees which rows share a value, and how many share it.
- **Guessable values.** A value with few possibilities (a phone number, a birth date, a postcode)
  can be found by whoever holds the field's index key, by hashing every possibility, and parts of
  a value have fewer still. Index keys are lent only to your own keys with the `fields` scope, each
  loan is in the audit log, and a lent index key works until the index secret rotates.
- **Parts** (trigrams, for a partial search) are hashed under a field of their own, never the whole
  value's: `IndexParts` refuses the whole value's field, and a field used for one is refused for
  the other in the same process.
- **Erasure.** Erasing a subject leaves its index rows in your database as they are, and while the
  organisation exists its index keys still match them: delete a subject's index rows when you
  erase the subject.
- **Rotation.** After the index secret rotates, `Index` hashes under the new version; `IndexAt`
  finds the rows not yet recomputed under the old one.

## Checking the audit log

```go
keys, err := c.AuditKeys(ctx) // once; keep them: these are the keys you trust
check, err := c.CheckAudit(ctx, keys, nil, false, 0)
// keep check.Head and check.Pinned for the next check
check, err = c.CheckAudit(ctx, check.Pinned, &check.Head, false, acknowledged)
if errors.Is(err, moitus.ErrUnacknowledgedRestores) {
	// the chain checks, and records a restore of the audit log: read check.Restores, keep
	// check.Head, and acknowledge check.Head.Restores
}
```

`CheckAudit` takes in from the published keys only the keys a pinned one was rotated to, each
signed by the key it replaced (`audit.Pin`), refusing a second rotation from one key; then it
exports the chain from after the last head checked and checks every entry and the signed head
(`audit.VerifyExport`), refusing a chain rewritten behind that head, and one of another region or
organisation than the Client's (with `account`, the account's own chain).

Each key carries its algorithm, `audit.Ed25519` or `audit.P256` (ECDSA P-256), and a head or a
rotation is checked in its key's algorithm alone, in its one encoding (moitus-api
`formats/README.md`, "Signatures"); a rotation may move to a key of the other algorithm. A key of
any other algorithm, or not of its algorithm's form (an Ed25519 key in a non-canonical encoding or
of small order, a P-256 key not the uncompressed point on the curve), is never pinned, whether
pinned by you or published, and checks nothing. A head whose signature does not check, of
whatever form, is `ErrSignature`.

When moitus's audit log was restored from a backup, an operator accepted the restore and the chain
records it in an `audit.restored` entry: which entries the vault checked, which the backup kept,
which were lost, and who accepted it (`check.Restores`, each entry's `Restored` and `Caller`). The
head carries the chain's count of restores. `CheckAudit` asks the export from the last head with
its count, so it checks from that head across the restore, and answers
`ErrUnacknowledgedRestores`, with the check, until you acknowledge the head's count (the last
argument). `check.Lost` says the last head was of entries a later restore lost, so only its
count was checked. `AuditEvents` reads from a seq (`FromSeq`) and says the chain's count
(`Restores`). The chain is tamper-evident
against whoever can write moitus's database, not against whoever holds the region's signing key.
Package `audit` checks an export you saved, with nothing but the pinned keys.

## Testing your code with moitustest

```go
f := moitustest.New(moitustest.Options{})
defer f.Close()
c := f.Client() // a Client of the fake, with every scope; f.Client(moitus.ScopeFields) for fewer
```

It answers subjects, erasures, data keys, index keys and values as moitus does, with the real
formats, signatures checked and the same refusals; `f.Erase` erases a subject as another process
would, `f.RotateIndexSecret` rotates the index secret, and `f.Loans` lists every key's loan with
its purpose, object id and request id (yours, when you named one).

At the same address it answers part of the S3 API, for any S3 library (path-style; the region
`us-east-1`, `auto` or the fake's):

```go
cfg := f.Config()
s3c := s3.New(s3.Options{Region: "us-east-1", BaseEndpoint: aws.String(f.URL()), UsePathStyle: true,
	Credentials: credentials.NewStaticCredentialsProvider(cfg.AccessKeyID, cfg.SecretAccessKey, "")})
```

`CreateBucket`; `PutObject` up to 64 MiB, its subject in `x-amz-meta-moitus-subject` (one never
registered is refused `400 NoSuchSubject`, an erased one `410 SubjectErased`); `GetObject`, whole
or one byte range; `HeadObject`, with the user metadata; `DeleteObject`. After `f.Erase`, the
subject's objects answer `410 SubjectErased`. Refusals are S3's XML. Every other S3 operation and
option, the API's buckets and files, and the audit log it does not serve (501). Every key it makes
is a test key.

## Tests

```
go test -race ./...
```

- `internal/format`: the binding, sealed values and blind indexes against the contract's vectors
  (`formats/vectors`, pinned in `go.mod`), and the refusals each vector names.
- `audit`: the contract's chains and heads, exports changed, cut or rolled back, key rotations,
  forged or forked, and the contract's restored chains, checked from entry 1 and from the heads
  before each restore, and its refused restores, each for its own reason.
- `internal/sigv4`: AWS's own published examples (a request, an upload in signed chunks), S3's
  payloads (unsigned, unsigned chunks with a trailer, signed chunks with a signed trailer), and
  requests and bodies changed after signing.
- `moitustest`: the S3 subset with the official AWS Go library (a test dependency only), over HTTP
  and, in chunks, over TLS: subjects, byte ranges, erasure, scopes, regions, and every refusal.
- the package itself, against `moitustest`: sealing and opening in one process and another, every
  refusal, erasure of a subject and of the organisation forgetting keys at once, leases and seal
  counts, a key lent while its subject is being erased, an erasure refused, one subject's erasure
  never stopping the Client, loans of their own, the blind index and its rotation, signatures,
  scopes and organisations, redirects never followed, many goroutines on one Client, and the
  purpose, object id and request id on every loan.

## Releases

Versioned and released on its own, as Go modules are, by tag; it has no deployment of its own and
runs inside the program that uses it.

Licensed under the [Apache License 2.0](LICENSE).
