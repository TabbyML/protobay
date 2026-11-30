# protobuf-registry

A self-hosted [Buf Schema Registry](https://buf.build/docs/bsr) (BSR) server written in Go,
compatible with the official [`buf`](https://github.com/bufbuild/buf) CLI.

`protobuf-registry` aims to provide the core BSR workflows — module push/pull, dependency
resolution, and code generation — against your own infrastructure, while remaining a drop-in
target for `buf` clients.

## Status

Early development. See `.pm/dashboard.md` for the current project dashboard.

## License

Licensed under the Apache License, Version 2.0. See [LICENSE](LICENSE) for details.
