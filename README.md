# moitus for Go

The Go library of [moitus](https://moitus.com), secure storage for companies:

- a client for moitus's own API;
- `Seal` and `Open` for personal values you keep in your own database, sealed under the key of the
  person they belong to, with a data key borrowed from moitus for a few minutes and kept in memory
  only;
- a blind index, to find a row by an exact value without opening it.

For files, use any S3 library with moitus's address and your access keys.

Built against [moitus-api](https://github.com/moitus-security/moitus-api). Not released yet.

Licensed under the [Apache License 2.0](LICENSE).
