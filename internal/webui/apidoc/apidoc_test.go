package apidoc

import (
	"bytes"
	"context"
	"encoding/json"
	"flag"
	"os"
	"path/filepath"
	"testing"

	"github.com/icycodes/protobuf-registry/internal/compiler"
	"github.com/icycodes/protobuf-registry/internal/digest"
	"google.golang.org/protobuf/types/descriptorpb"
)

var update = flag.Bool("update", false, "rewrite golden files")

const geoProto = `syntax = "proto3";

package acme.geo.v1;

// Point is a WGS84 coordinate.
message Point {
  double lat = 1;
  double lng = 2;
}
`

const weatherProto = `syntax = "proto3";

package acme.weather.v1;

import "acme/geo/v1/geo.proto";
import "google/protobuf/timestamp.proto";

// WeatherService serves forecasts.
service WeatherService {
  // GetForecast returns one forecast.
  rpc GetForecast(GetForecastRequest) returns (Forecast);
  // StreamObservations streams live observations.
  rpc StreamObservations(StreamObservationsRequest) returns (stream Observation);
  rpc UploadObservations(stream Observation) returns (UploadSummary) {
    option deprecated = true;
  }
  rpc Chat(stream Observation) returns (stream Observation);
}

// GetForecastRequest selects a location.
message GetForecastRequest {
  acme.geo.v1.Point location = 1; // where to forecast
  // days ahead.
  optional int32 days = 2;
}

message StreamObservationsRequest {}

// Forecast is a forecast.
message Forecast {
  // Entry is one forecast slot.
  message Entry {
    google.protobuf.Timestamp time = 1;
    Condition condition = 2;
  }
  // Condition is the sky condition.
  enum Condition {
    CONDITION_UNSPECIFIED = 0;
    // Sunny skies.
    CONDITION_SUNNY = 1;
    CONDITION_RAIN = 2 [deprecated = true];
  }
  repeated Entry entries = 1;
  map<string, Entry> by_region = 2;
  // source of the forecast.
  oneof source {
    string station_id = 3;
    acme.geo.v1.Point point = 4;
  }
  string legacy_note = 5 [deprecated = true];
}

message Observation {
  double temperature = 1;
}

message UploadSummary {
  int64 count = 1;
}

// Unit is a temperature unit.
enum Unit {
  UNIT_UNSPECIFIED = 0;
  UNIT_CELSIUS = 1; // metric
}
`

const legacyProto = `syntax = "proto2";

package acme.weather.v1;

message Legacy {
  optional string name = 1 [default = "unknown"];
  required int32 id = 2;
  extensions 100 to 199;
}

extend Legacy {
  // tag is an extension.
  optional string tag = 100;
}
`

func compileTestFDS(t *testing.T) *descriptorpb.FileDescriptorSet {
	t.Helper()
	files := []digest.File{
		{Path: "acme/weather/v1/weather.proto", Content: []byte(weatherProto)},
		{Path: "acme/weather/v1/legacy.proto", Content: []byte(legacyProto)},
	}
	deps := []digest.File{{Path: "acme/geo/v1/geo.proto", Content: []byte(geoProto)}}
	fds, err := compiler.New().FileDescriptorSet(context.Background(), files, deps, compiler.FDSOptions{IncludeSourceCodeInfo: true})
	if err != nil {
		t.Fatalf("compile: %v", err)
	}
	return fds
}

func TestBuildGolden(t *testing.T) {
	fds := compileTestFDS(t)
	doc := Build(fds, []string{"acme/weather/v1/weather.proto", "acme/weather/v1/legacy.proto"})
	doc.LinkExternal(func(file, fullName string) string {
		if file == "acme/geo/v1/geo.proto" {
			return "/acme/geo/docs/main#" + fullName
		}
		return ""
	})
	got, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	got = append(got, '\n')
	golden := filepath.Join("testdata", "weather.golden.json")
	if *update {
		if err := os.WriteFile(golden, got, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	want, err := os.ReadFile(golden)
	if err != nil {
		t.Fatalf("read golden (run with -update to create): %v", err)
	}
	if !bytes.Equal(got, want) {
		t.Fatalf("Build output differs from %s (run go test -update):\n%s", golden, got)
	}
}

// TestBuildSemantics spot-checks the properties the golden file encodes so a
// careless -update cannot silently accept a regression.
func TestBuildSemantics(t *testing.T) {
	doc := Build(compileTestFDS(t), []string{"acme/weather/v1/weather.proto", "acme/weather/v1/legacy.proto"})
	if len(doc.Packages) != 1 || doc.Packages[0].Name != "acme.weather.v1" {
		t.Fatalf("packages = %+v, want only acme.weather.v1 (deps and WKTs undocumented)", doc.Packages)
	}
	pkg := doc.Packages[0]

	svc := pkg.Services[0]
	if svc.Name != "WeatherService" || svc.Comments.Leading != "WeatherService serves forecasts." {
		t.Fatalf("service = %+v", svc)
	}
	methods := map[string]Method{}
	for _, m := range svc.Methods {
		methods[m.Name] = m
	}
	if m := methods["StreamObservations"]; m.ClientStreaming || !m.ServerStreaming || m.Response.Href != "#acme.weather.v1.Observation" {
		t.Fatalf("StreamObservations = %+v", m)
	}
	if m := methods["UploadObservations"]; !m.ClientStreaming || m.ServerStreaming || !m.Deprecated {
		t.Fatalf("UploadObservations = %+v", m)
	}
	if m := methods["Chat"]; !m.ClientStreaming || !m.ServerStreaming {
		t.Fatalf("Chat = %+v", m)
	}

	msgs := map[string]Message{}
	for _, m := range pkg.Messages {
		msgs[m.Name] = m
	}
	req := msgs["GetForecastRequest"]
	if loc := req.Fields[0]; !loc.Type.External || loc.Type.File != "acme/geo/v1/geo.proto" || loc.Comments.Trailing != "where to forecast" {
		t.Fatalf("location field = %+v", loc)
	}
	if days := req.Fields[1]; days.Label != "optional" || days.Oneof != "" || days.Comments.Leading != "days ahead." {
		t.Fatalf("days field = %+v", days)
	}
	if len(req.Oneofs) != 0 {
		t.Fatalf("synthetic oneof leaked: %+v", req.Oneofs)
	}
	fc := msgs["Forecast"]
	if len(fc.NestedTypes) != 2 || fc.NestedTypes[0].FullName != "acme.weather.v1.Forecast.Entry" {
		t.Fatalf("nested types = %+v", fc.NestedTypes)
	}
	if _, ok := msgs["Forecast.Entry"]; !ok {
		t.Fatalf("nested message not documented: %v", msgs)
	}
	if _, ok := msgs["Forecast.ByRegionEntry"]; ok {
		t.Fatal("map entry message documented")
	}
	byRegion := fc.Fields[1]
	if !byRegion.Map || byRegion.MapKey.Name != "string" || byRegion.MapValue.Href != "#acme.weather.v1.Forecast.Entry" || byRegion.Label != "" {
		t.Fatalf("map field = %+v", byRegion)
	}
	if len(fc.Oneofs) != 1 || fc.Oneofs[0].Name != "source" || len(fc.Oneofs[0].Fields) != 2 || fc.Fields[2].Oneof != "source" {
		t.Fatalf("oneofs = %+v", fc.Oneofs)
	}
	if !fc.Fields[4].Deprecated {
		t.Fatalf("legacy_note not deprecated: %+v", fc.Fields[4])
	}
	if ts := msgs["Forecast.Entry"].Fields[0].Type; !ts.External || ts.File != "google/protobuf/timestamp.proto" {
		t.Fatalf("timestamp ref = %+v", ts)
	}

	enums := map[string]Enum{}
	for _, e := range pkg.Enums {
		enums[e.Name] = e
	}
	cond := enums["Forecast.Condition"]
	if len(cond.Values) != 3 || cond.Values[1].Comments.Leading != "Sunny skies." || !cond.Values[2].Deprecated {
		t.Fatalf("Condition = %+v", cond)
	}
	if u := enums["Unit"]; u.Values[1].Comments.Trailing != "metric" {
		t.Fatalf("Unit = %+v", u)
	}

	legacy := msgs["Legacy"]
	if f := legacy.Fields[0]; f.Label != "optional" || f.Default != "unknown" {
		t.Fatalf("proto2 optional = %+v", f)
	}
	if f := legacy.Fields[1]; f.Label != "required" {
		t.Fatalf("proto2 required = %+v", f)
	}
	if len(pkg.Extensions) != 1 || pkg.Extensions[0].Extendee.FullName != "acme.weather.v1.Legacy" || pkg.Extensions[0].Comments.Leading != "tag is an extension." {
		t.Fatalf("extensions = %+v", pkg.Extensions)
	}
	if f := msgs["Observation"].Fields[0]; f.Label != "" || f.Type.Name != "double" || !f.Type.Scalar {
		t.Fatalf("proto3 scalar = %+v", f)
	}
}

func TestLinkExternal(t *testing.T) {
	doc := Build(compileTestFDS(t), []string{"acme/weather/v1/weather.proto"})
	doc.LinkExternal(func(file, fullName string) string {
		if file == "acme/geo/v1/geo.proto" {
			return "/acme/geo/docs/c1#" + fullName
		}
		return ""
	})
	var loc, ts TypeRef
	for _, m := range doc.Packages[0].Messages {
		switch m.Name {
		case "GetForecastRequest":
			loc = m.Fields[0].Type
		case "Forecast.Entry":
			ts = m.Fields[0].Type
		}
	}
	if loc.Href != "/acme/geo/docs/c1#acme.geo.v1.Point" {
		t.Fatalf("cross-module link = %q", loc.Href)
	}
	if ts.Href != "" {
		t.Fatalf("unknown external type linked: %q", ts.Href)
	}
}
