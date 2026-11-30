// Package compiler provides a pure-Go Protobuf compiler built on
// github.com/bufbuild/protocompile for upload validation and
// FileDescriptorSet generation.
package compiler

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"slices"
	"strings"
	"sync"

	"github.com/bufbuild/protocompile"
	"github.com/bufbuild/protocompile/linker"
	"github.com/bufbuild/protocompile/options"
	"github.com/bufbuild/protocompile/protoutil"
	"github.com/bufbuild/protocompile/reporter"
	"github.com/icycodes/protobuf-registry/internal/digest"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/reflect/protoreflect"
	"google.golang.org/protobuf/types/descriptorpb"
)

// FDSOptions controls what is included in a generated FileDescriptorSet.
type FDSOptions struct {
	// ExcludeImports omits files that belong to dependencies or well-known types
	// (only files belonging to the target module are included).
	ExcludeImports bool
	// IncludeSourceCodeInfo preserves SourceCodeInfo on compiled descriptors.
	IncludeSourceCodeInfo bool
	// IncludeSourceRetentionOptions preserves options marked with
	// retention = RETENTION_SOURCE instead of stripping them.
	IncludeSourceRetentionOptions bool
}

// Compiler compiles Protobuf modules in memory using protocompile with standard
// well-known type imports. A Compiler is stateless and safe for concurrent use.
type Compiler struct{}

// New returns a new Compiler.
func New() *Compiler {
	return &Compiler{}
}

// Validate compiles all .proto files in files against deps (and standard
// well-known types), returning an error with file:line:col diagnostics on
// failure. It satisfies registry.Compiler.
func (c *Compiler) Validate(ctx context.Context, files, deps []digest.File) error {
	_, _, err := c.compile(ctx, files, deps, protocompile.SourceInfoNone)
	return err
}

// FileDescriptorSet compiles all .proto files in files against deps (and
// standard well-known types) and returns a topologically ordered
// FileDescriptorSet honoring opts.
func (c *Compiler) FileDescriptorSet(ctx context.Context, files, deps []digest.File, opts FDSOptions) (*descriptorpb.FileDescriptorSet, error) {
	sourceInfoMode := protocompile.SourceInfoNone
	if opts.IncludeSourceCodeInfo {
		sourceInfoMode = protocompile.SourceInfoStandard
	}
	compiled, modulePaths, err := c.compile(ctx, files, deps, sourceInfoMode)
	if err != nil {
		return nil, err
	}
	if len(compiled) == 0 {
		return &descriptorpb.FileDescriptorSet{}, nil
	}

	modulePathSet := make(map[string]struct{}, len(modulePaths))
	for _, p := range modulePaths {
		modulePathSet[p] = struct{}{}
	}

	// Walk imports in post-order DFS so every file appears after all files it
	// imports, even when ExcludeImports is true (preserving intra-module order).
	visited := make(map[string]struct{}, len(compiled))
	ordered := make([]protoreflect.FileDescriptor, 0, len(compiled))
	var visit func(fd protoreflect.FileDescriptor)
	visit = func(fd protoreflect.FileDescriptor) {
		if fd == nil || fd.IsPlaceholder() {
			return
		}
		path := fd.Path()
		if _, seen := visited[path]; seen {
			return
		}
		visited[path] = struct{}{}
		imports := fd.Imports()
		for i := range imports.Len() {
			visit(imports.Get(i).FileDescriptor)
		}
		if opts.ExcludeImports {
			if _, ok := modulePathSet[path]; !ok {
				return
			}
		}
		ordered = append(ordered, fd)
	}
	for _, fd := range compiled {
		visit(fd)
	}

	out := make([]*descriptorpb.FileDescriptorProto, 0, len(ordered))
	for _, fd := range ordered {
		fdp := protoutil.ProtoFromFileDescriptor(fd)
		if !opts.IncludeSourceRetentionOptions {
			fdp, err = options.StripSourceRetentionOptionsFromFile(fdp)
			if err != nil {
				return nil, fmt.Errorf("strip source-retention options for %s: %w", fd.Path(), err)
			}
		}
		// Clone so we never mutate shared compiler or global WKT descriptors.
		cloned := proto.CloneOf(fdp)
		if !opts.IncludeSourceCodeInfo {
			cloned.SourceCodeInfo = nil
		}
		out = append(out, cloned)
	}

	return &descriptorpb.FileDescriptorSet{File: out}, nil
}

func (c *Compiler) compile(ctx context.Context, files, deps []digest.File, mode protocompile.SourceInfoMode) (linker.Files, []string, error) {
	if err := ctx.Err(); err != nil {
		return nil, nil, err
	}

	sources := make(map[string][]byte, len(files)+len(deps))
	for _, f := range deps {
		if strings.HasSuffix(f.Path, ".proto") {
			sources[f.Path] = f.Content
		}
	}
	modulePaths := make([]string, 0, len(files))
	seenModule := make(map[string]struct{}, len(files))
	for _, f := range files {
		if !strings.HasSuffix(f.Path, ".proto") {
			continue
		}
		sources[f.Path] = f.Content
		if _, dup := seenModule[f.Path]; !dup {
			seenModule[f.Path] = struct{}{}
			modulePaths = append(modulePaths, f.Path)
		}
	}
	if len(modulePaths) == 0 {
		return nil, nil, nil
	}
	slices.Sort(modulePaths)

	var (
		mu       sync.Mutex
		diagErrs []string
	)
	rep := reporter.NewReporter(
		func(err reporter.ErrorWithPos) error {
			mu.Lock()
			diagErrs = append(diagErrs, err.Error())
			mu.Unlock()
			return nil
		},
		nil,
	)

	resolver := protocompile.WithStandardImports(&protocompile.SourceResolver{
		Accessor: func(path string) (io.ReadCloser, error) {
			content, ok := sources[path]
			if !ok {
				return nil, fs.ErrNotExist
			}
			return io.NopCloser(bytes.NewReader(content)), nil
		},
	})

	comp := protocompile.Compiler{
		Resolver:       resolver,
		Reporter:       rep,
		SourceInfoMode: mode,
	}
	compiled, err := comp.Compile(ctx, modulePaths...)
	if err != nil {
		if ctxErr := ctx.Err(); ctxErr != nil {
			return nil, nil, ctxErr
		}
		mu.Lock()
		msgs := slices.Clone(diagErrs)
		mu.Unlock()
		if len(msgs) > 0 {
			slices.Sort(msgs)
			return nil, nil, errors.New(strings.Join(msgs, "; "))
		}
		return nil, nil, err
	}
	return compiled, modulePaths, nil
}
