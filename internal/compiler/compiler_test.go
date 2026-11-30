package compiler

import (
	"context"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/icycodes/protobuf-registry/internal/digest"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/reflect/protodesc"
	"google.golang.org/protobuf/reflect/protoreflect"
	"google.golang.org/protobuf/reflect/protoregistry"
	"google.golang.org/protobuf/types/descriptorpb"
	"google.golang.org/protobuf/types/dynamicpb"
)

func protoFile(path, body string) digest.File {
	return digest.File{Path: path, Content: []byte(body)}
}

const depAProto = `syntax = "proto3";
package acme.a.v1;

// Location describes a geographic coordinate.
message Location {
  double lat = 1;
  double lng = 2;
}
`

const modBBaseProto = `syntax = "proto3";
package acme.b.v1;

import "acme/a/v1/a.proto";
import "google/protobuf/timestamp.proto";

// Observation is a measurement at a Location and time.
message Observation {
  acme.a.v1.Location where = 1;
  google.protobuf.Timestamp observed_at = 2;
}
`

const modBServiceProto = `syntax = "proto3";
package acme.b.v1;

import "acme/b/v1/observation.proto";

// WeatherService serves observations.
service WeatherService {
  rpc Latest(Observation) returns (Observation);
}
`

func TestValidateSuccessAndErrors(t *testing.T) {
	c := New()
	ctx := context.Background()

	depFiles := []digest.File{
		protoFile("acme/a/v1/a.proto", depAProto),
		protoFile("LICENSE", "MIT\n"),
	}
	modFiles := []digest.File{
		protoFile("acme/b/v1/observation.proto", modBBaseProto),
		protoFile("acme/b/v1/service.proto", modBServiceProto),
		protoFile("README.md", "# B\n"),
	}

	if err := c.Validate(ctx, modFiles, depFiles); err != nil {
		t.Fatalf("Validate valid module: %v", err)
	}

	// Syntax error includes file path and line number.
	syntaxErrFile := protoFile("bad/v1/syntax.proto", "syntax = \"proto3\";\npackage bad.v1;\n\nmessage Broken {\n  string x = ;\n}\n")
	err := c.Validate(ctx, []digest.File{syntaxErrFile}, nil)
	if err == nil {
		t.Fatal("expected syntax error, got nil")
	}
	if !strings.Contains(err.Error(), "bad/v1/syntax.proto:5:") {
		t.Fatalf("syntax error %q missing file:line diagnostic", err.Error())
	}

	// Unknown type includes file path and line number.
	typeErrFile := protoFile("bad/v1/types.proto", "syntax = \"proto3\";\npackage bad.v1;\n\nmessage Foo {\n  DoesNotExist bar = 1;\n}\n")
	err = c.Validate(ctx, []digest.File{typeErrFile}, nil)
	if err == nil {
		t.Fatal("expected unknown type error, got nil")
	}
	if !strings.Contains(err.Error(), "bad/v1/types.proto:5:") || !strings.Contains(err.Error(), "DoesNotExist") {
		t.Fatalf("type error %q missing file:line or symbol name", err.Error())
	}

	// Unresolved import includes file path and missing import.
	importErrFile := protoFile("bad/v1/imp.proto", "syntax = \"proto3\";\npackage bad.v1;\nimport \"missing/v1/m.proto\";\nmessage Foo {}\n")
	err = c.Validate(ctx, []digest.File{importErrFile}, nil)
	if err == nil {
		t.Fatal("expected unresolved import error, got nil")
	}
	if !strings.Contains(err.Error(), "bad/v1/imp.proto:3:") || !strings.Contains(err.Error(), "missing/v1/m.proto") {
		t.Fatalf("import error %q missing file:line or missing import", err.Error())
	}
}

func TestFileDescriptorSetOrderingAndOptions(t *testing.T) {
	c := New()
	ctx := context.Background()

	depFiles := []digest.File{
		protoFile("acme/a/v1/a.proto", depAProto),
		protoFile("acme/a/v1/unused.proto", "syntax = \"proto3\";\npackage acme.a.v1;\nmessage Unused {}\n"),
	}
	modFiles := []digest.File{
		protoFile("acme/b/v1/service.proto", modBServiceProto),
		protoFile("acme/b/v1/observation.proto", modBBaseProto),
	}

	// Default options: imports included in topological order, no source_code_info.
	fds, err := c.FileDescriptorSet(ctx, modFiles, depFiles, FDSOptions{})
	if err != nil {
		t.Fatalf("FileDescriptorSet default: %v", err)
	}
	names := fdsFileNames(fds)
	if len(names) != 4 {
		t.Fatalf("got files %v, want 4 (a, timestamp, observation, service)", names)
	}
	if slices.Contains(names, "acme/a/v1/unused.proto") {
		t.Fatalf("unused dep file should not be included: %v", names)
	}
	// Every import must precede the file that imports it.
	idx := func(name string) int {
		i := slices.Index(names, name)
		if i < 0 {
			t.Fatalf("missing %s in %v", name, names)
		}
		return i
	}
	if idx("acme/a/v1/a.proto") >= idx("acme/b/v1/observation.proto") {
		t.Fatalf("a.proto must precede observation.proto: %v", names)
	}
	if idx("google/protobuf/timestamp.proto") >= idx("acme/b/v1/observation.proto") {
		t.Fatalf("timestamp.proto must precede observation.proto: %v", names)
	}
	if idx("acme/b/v1/observation.proto") >= idx("acme/b/v1/service.proto") {
		t.Fatalf("observation.proto must precede service.proto: %v", names)
	}
	// protodesc.NewFiles verifies topological ordering and linkability.
	if _, err := protodesc.NewFiles(fds); err != nil {
		t.Fatalf("protodesc.NewFiles: %v", err)
	}
	for _, f := range fds.GetFile() {
		if f.GetSourceCodeInfo() != nil {
			t.Fatalf("file %s unexpectedly has source_code_info when IncludeSourceCodeInfo=false", f.GetName())
		}
	}

	// ExcludeImports=true returns only module B's files, still topologically ordered.
	fdsNoImports, err := c.FileDescriptorSet(ctx, modFiles, depFiles, FDSOptions{ExcludeImports: true})
	if err != nil {
		t.Fatalf("FileDescriptorSet ExcludeImports: %v", err)
	}
	wantModOnly := []string{"acme/b/v1/observation.proto", "acme/b/v1/service.proto"}
	if got := fdsFileNames(fdsNoImports); !slices.Equal(got, wantModOnly) {
		t.Fatalf("ExcludeImports files = %v, want %v", got, wantModOnly)
	}

	// IncludeSourceCodeInfo=true populates source_code_info with comments on compiled files.
	fdsWithInfo, err := c.FileDescriptorSet(ctx, modFiles, depFiles, FDSOptions{IncludeSourceCodeInfo: true})
	if err != nil {
		t.Fatalf("FileDescriptorSet IncludeSourceCodeInfo: %v", err)
	}
	var foundComment bool
	for _, f := range fdsWithInfo.GetFile() {
		if f.GetName() == "acme/b/v1/observation.proto" {
			if f.GetSourceCodeInfo() == nil || len(f.GetSourceCodeInfo().GetLocation()) == 0 {
				t.Fatalf("expected source_code_info locations on %s", f.GetName())
			}
			for _, loc := range f.GetSourceCodeInfo().GetLocation() {
				if strings.Contains(loc.GetLeadingComments(), "Observation is a measurement") {
					foundComment = true
				}
			}
		}
	}
	if !foundComment {
		t.Fatal("expected leading comment in source_code_info")
	}
}

func TestFileDescriptorSetSourceRetentionOptions(t *testing.T) {
	c := New()
	ctx := context.Background()

	optsProto := protoFile("acme/opts/v1/opts.proto", `syntax = "proto3";
package acme.opts.v1;

import "google/protobuf/descriptor.proto";

extend google.protobuf.FieldOptions {
  string source_only_tag = 50001 [retention = RETENTION_SOURCE];
  string runtime_tag = 50002;
}

message Widget {
  string id = 1 [
    (source_only_tag) = "internal-doc",
    (runtime_tag) = "public-tag"
  ];
}
`)

	checkExtensions := func(t *testing.T, fds *descriptorpb.FileDescriptorSet) (hasSource, hasRuntime bool) {
		t.Helper()
		// Round-trip through protobuf wire format to ensure serialized descriptors
		// reflect what clients actually receive.
		raw, err := proto.Marshal(fds)
		if err != nil {
			t.Fatalf("proto.Marshal: %v", err)
		}
		var roundTripped descriptorpb.FileDescriptorSet
		if err := proto.Unmarshal(raw, &roundTripped); err != nil {
			t.Fatalf("proto.Unmarshal: %v", err)
		}

		filesReg, err := protodesc.NewFiles(&roundTripped)
		if err != nil {
			t.Fatalf("protodesc.NewFiles: %v", err)
		}
		fd, err := filesReg.FindFileByPath("acme/opts/v1/opts.proto")
		if err != nil {
			t.Fatalf("FindFileByPath: %v", err)
		}
		sourceExt := dynamicpb.NewExtensionType(fd.Extensions().ByName("source_only_tag"))
		runtimeExt := dynamicpb.NewExtensionType(fd.Extensions().ByName("runtime_tag"))

		types := new(protoregistry.Types)
		if err := types.RegisterExtension(sourceExt); err != nil {
			t.Fatal(err)
		}
		if err := types.RegisterExtension(runtimeExt); err != nil {
			t.Fatal(err)
		}

		var widgetFieldOpts *descriptorpb.FieldOptions
		for _, f := range roundTripped.GetFile() {
			if f.GetName() == "acme/opts/v1/opts.proto" {
				widgetFieldOpts = f.GetMessageType()[0].GetField()[0].GetOptions()
			}
		}
		if widgetFieldOpts == nil {
			return false, false
		}
		optBytes, err := proto.Marshal(widgetFieldOpts)
		if err != nil {
			t.Fatal(err)
		}
		var decoded descriptorpb.FieldOptions
		if err := (proto.UnmarshalOptions{Resolver: types}).Unmarshal(optBytes, &decoded); err != nil {
			t.Fatal(err)
		}
		decoded.ProtoReflect().Range(func(fd protoreflect.FieldDescriptor, v protoreflect.Value) bool {
			switch fd.FullName() {
			case "acme.opts.v1.source_only_tag":
				if v.String() == "internal-doc" {
					hasSource = true
				}
			case "acme.opts.v1.runtime_tag":
				if v.String() == "public-tag" {
					hasRuntime = true
				}
			}
			return true
		})
		return hasSource, hasRuntime
	}

	// Default: source-retention option is stripped, runtime option is retained.
	stripped, err := c.FileDescriptorSet(ctx, []digest.File{optsProto}, nil, FDSOptions{})
	if err != nil {
		t.Fatalf("FileDescriptorSet stripped: %v", err)
	}
	hasSource, hasRuntime := checkExtensions(t, stripped)
	if hasSource {
		t.Fatal("expected RETENTION_SOURCE field option to be stripped by default")
	}
	if !hasRuntime {
		t.Fatal("expected runtime field option to be preserved")
	}

	// IncludeSourceRetentionOptions=true: both options are retained.
	retained, err := c.FileDescriptorSet(ctx, []digest.File{optsProto}, nil, FDSOptions{IncludeSourceRetentionOptions: true})
	if err != nil {
		t.Fatalf("FileDescriptorSet retained: %v", err)
	}
	hasSource, hasRuntime = checkExtensions(t, retained)
	if !hasSource {
		t.Fatal("expected RETENTION_SOURCE field option to be preserved when IncludeSourceRetentionOptions=true")
	}
	if !hasRuntime {
		t.Fatal("expected runtime field option to be preserved when IncludeSourceRetentionOptions=true")
	}
}

func TestCompilerConcurrentAndCanceled(t *testing.T) {
	c := New()
	mod := []digest.File{protoFile("acme/a/v1/a.proto", depAProto)}

	canceled, cancel := context.WithCancel(context.Background())
	cancel()
	if err := c.Validate(canceled, mod, nil); err == nil {
		t.Fatal("expected context canceled error")
	}

	var wg sync.WaitGroup
	for range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			fds, err := c.FileDescriptorSet(context.Background(), mod, nil, FDSOptions{IncludeSourceCodeInfo: true})
			if err != nil {
				t.Errorf("concurrent FileDescriptorSet: %v", err)
				return
			}
			if len(fds.GetFile()) != 1 {
				t.Errorf("got %d files, want 1", len(fds.GetFile()))
			}
		}()
	}
	wg.Wait()
}

func fdsFileNames(fds *descriptorpb.FileDescriptorSet) []string {
	out := make([]string, len(fds.GetFile()))
	for i, f := range fds.GetFile() {
		out[i] = f.GetName()
	}
	return out
}
