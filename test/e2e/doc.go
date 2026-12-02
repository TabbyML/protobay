// Package e2e holds the end-to-end suite that drives the real buf CLI against
// a protobay server over TLS. The tests are behind the "e2e" build tag:
//
//	go test -tags e2e -v ./test/e2e/...
//
// The buf binary is taken from $BUF_BIN, else buf on PATH; without it the
// suite skips.
package e2e
