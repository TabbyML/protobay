// Package apidoc converts a compiled FileDescriptorSet into a render-ready API
// documentation model: packages, services and RPCs, messages (fields, oneofs,
// maps, nested types), enums and extensions, with comments from SourceCodeInfo.
package apidoc

import (
	"slices"
	"strconv"
	"strings"

	"google.golang.org/protobuf/types/descriptorpb"
)

// Doc is the documentation of one module's .proto files.
type Doc struct {
	Packages []Package
}

// Package groups the documented declarations of one proto package.
type Package struct {
	Name       string // "" for files without a package statement
	Files      []string
	Services   []Service
	Messages   []Message // nested messages are flattened in declaration order
	Enums      []Enum    // nested enums are flattened in declaration order
	Extensions []Field
}

// Comments holds the leading and trailing comments attached to a declaration.
type Comments struct {
	Leading  string
	Trailing string
}

// TypeRef references a scalar, message or enum type.
type TypeRef struct {
	Name     string // display name: scalar keyword or fully-qualified name without leading dot
	FullName string // fully-qualified name without leading dot; "" for scalars
	Scalar   bool
	File     string // file declaring the type; "" for scalars or unknown types
	// External is true for message/enum types declared outside the documented files.
	External bool
	// Href links to the type's documentation: "#<FullName>" for documented types,
	// set by Doc.LinkExternal for external types; "" when no link is known.
	Href string
}

// Service is a documented service.
type Service struct {
	Name       string
	FullName   string
	File       string
	Comments   Comments
	Deprecated bool
	Methods    []Method
}

// Method is a documented RPC.
type Method struct {
	Name            string
	Comments        Comments
	Request         TypeRef
	Response        TypeRef
	ClientStreaming bool
	ServerStreaming bool
	Deprecated      bool
}

// Message is a documented message.
type Message struct {
	Name        string // name relative to the package, e.g. "Outer.Inner"
	FullName    string
	File        string
	Comments    Comments
	Deprecated  bool
	Fields      []Field
	Oneofs      []Oneof
	NestedTypes []TypeRef // nested messages and enums (map entries excluded)
	Extensions  []Field   // extensions declared inside this message
}

// Field is a documented message field or extension.
type Field struct {
	Name       string
	Number     int32
	Label      string // "optional", "repeated", "required" or ""
	Type       TypeRef
	Map        bool
	MapKey     TypeRef // set when Map
	MapValue   TypeRef // set when Map
	Oneof      string  // containing (non-synthetic) oneof name
	Deprecated bool
	Default    string
	Extendee   TypeRef // set for extensions
	Comments   Comments
}

// Oneof is a documented (non-synthetic) oneof.
type Oneof struct {
	Name     string
	Comments Comments
	Fields   []string
}

// Enum is a documented enum.
type Enum struct {
	Name       string // name relative to the package, e.g. "Outer.Kind"
	FullName   string
	File       string
	Comments   Comments
	Deprecated bool
	Values     []EnumValue
}

// EnumValue is a documented enum value.
type EnumValue struct {
	Name       string
	Number     int32
	Comments   Comments
	Deprecated bool
}

// SourceCodeInfo path element numbers (descriptor.proto field numbers).
const (
	fileMessageTypeTag  = 4
	fileEnumTypeTag     = 5
	fileServiceTag      = 6
	fileExtensionTag    = 7
	messageFieldTag     = 2
	messageNestedTag    = 3
	messageEnumTag      = 4
	messageExtensionTag = 6
	messageOneofTag     = 8
	enumValueTag        = 2
	serviceMethodTag    = 2
)

// declaredType records where a message or enum is declared.
type declaredType struct {
	file     string
	mapEntry *descriptorpb.DescriptorProto // set for map entry messages
}

// builder holds the type index shared by all documented files.
type builder struct {
	types       map[string]declaredType // full name (no leading dot) => declaration
	moduleFiles map[string]bool
}

// Build documents the files of fds whose names are in moduleFiles; the other
// files (dependencies, well-known types) only resolve type references. Packages
// are sorted by name; declarations keep file (sorted by path) and source order.
func Build(fds *descriptorpb.FileDescriptorSet, moduleFiles []string) Doc {
	b := &builder{types: map[string]declaredType{}, moduleFiles: map[string]bool{}}
	for _, f := range moduleFiles {
		b.moduleFiles[f] = true
	}
	var files []*descriptorpb.FileDescriptorProto
	for _, f := range fds.GetFile() {
		b.indexFile(f)
		if b.moduleFiles[f.GetName()] {
			files = append(files, f)
		}
	}
	slices.SortStableFunc(files, func(a, c *descriptorpb.FileDescriptorProto) int {
		return strings.Compare(a.GetName(), c.GetName())
	})

	byName := map[string]*Package{}
	var names []string
	for _, f := range files {
		pkg, ok := byName[f.GetPackage()]
		if !ok {
			pkg = &Package{Name: f.GetPackage()}
			byName[f.GetPackage()] = pkg
			names = append(names, f.GetPackage())
		}
		b.addFile(pkg, f)
	}
	slices.Sort(names)
	doc := Doc{Packages: make([]Package, 0, len(names))}
	for _, n := range names {
		doc.Packages = append(doc.Packages, *byName[n])
	}
	return doc
}

// LinkExternal sets Href on every external type reference without one, using
// href(file, fullName); an empty result leaves the reference unlinked.
func (d *Doc) LinkExternal(href func(file, fullName string) string) {
	link := func(t *TypeRef) {
		if t.External && t.Href == "" && t.File != "" {
			t.Href = href(t.File, t.FullName)
		}
	}
	linkField := func(f *Field) {
		link(&f.Type)
		link(&f.MapKey)
		link(&f.MapValue)
		link(&f.Extendee)
	}
	for pi := range d.Packages {
		p := &d.Packages[pi]
		for si := range p.Services {
			for mi := range p.Services[si].Methods {
				link(&p.Services[si].Methods[mi].Request)
				link(&p.Services[si].Methods[mi].Response)
			}
		}
		for mi := range p.Messages {
			for fi := range p.Messages[mi].Fields {
				linkField(&p.Messages[mi].Fields[fi])
			}
			for fi := range p.Messages[mi].Extensions {
				linkField(&p.Messages[mi].Extensions[fi])
			}
		}
		for fi := range p.Extensions {
			linkField(&p.Extensions[fi])
		}
	}
}

func (b *builder) indexFile(f *descriptorpb.FileDescriptorProto) {
	prefix := f.GetPackage()
	for _, m := range f.GetMessageType() {
		b.indexMessage(f.GetName(), joinName(prefix, m.GetName()), m)
	}
	for _, e := range f.GetEnumType() {
		b.types[joinName(prefix, e.GetName())] = declaredType{file: f.GetName()}
	}
}

func (b *builder) indexMessage(file, fullName string, m *descriptorpb.DescriptorProto) {
	dt := declaredType{file: file}
	if m.GetOptions().GetMapEntry() {
		dt.mapEntry = m
	}
	b.types[fullName] = dt
	for _, n := range m.GetNestedType() {
		b.indexMessage(file, fullName+"."+n.GetName(), n)
	}
	for _, e := range m.GetEnumType() {
		b.types[fullName+"."+e.GetName()] = declaredType{file: file}
	}
}

// fileComments indexes SourceCodeInfo locations of one file by path.
type fileComments map[string]Comments

func newFileComments(f *descriptorpb.FileDescriptorProto) fileComments {
	fc := fileComments{}
	for _, loc := range f.GetSourceCodeInfo().GetLocation() {
		if loc.LeadingComments == nil && loc.TrailingComments == nil {
			continue
		}
		fc[pathKey(loc.GetPath())] = Comments{
			Leading:  cleanComment(loc.GetLeadingComments()),
			Trailing: cleanComment(loc.GetTrailingComments()),
		}
	}
	return fc
}

func (fc fileComments) at(path []int32) Comments { return fc[pathKey(path)] }

func pathKey(path []int32) string {
	var sb strings.Builder
	for i, p := range path {
		if i > 0 {
			sb.WriteByte('.')
		}
		sb.WriteString(strconv.Itoa(int(p)))
	}
	return sb.String()
}

// cleanComment trims the single leading space protoc keeps on each comment line
// and surrounding blank lines.
func cleanComment(s string) string {
	lines := strings.Split(strings.TrimRight(s, "\n"), "\n")
	for i, l := range lines {
		lines[i] = strings.TrimRight(strings.TrimPrefix(l, " "), " \t")
	}
	return strings.Trim(strings.Join(lines, "\n"), "\n")
}

func appendPath(path []int32, elems ...int32) []int32 {
	out := make([]int32, 0, len(path)+len(elems))
	return append(append(out, path...), elems...)
}

func isProto2(f *descriptorpb.FileDescriptorProto) bool {
	return f.GetSyntax() == "" || f.GetSyntax() == "proto2"
}

func joinName(prefix, name string) string {
	if prefix == "" {
		return name
	}
	return prefix + "." + name
}

func (b *builder) addFile(pkg *Package, f *descriptorpb.FileDescriptorProto) {
	pkg.Files = append(pkg.Files, f.GetName())
	fc := newFileComments(f)
	for i, s := range f.GetService() {
		pkg.Services = append(pkg.Services, b.service(f, fc, s, []int32{fileServiceTag, int32(i)}))
	}
	for i, m := range f.GetMessageType() {
		b.addMessage(pkg, f, fc, "", m, []int32{fileMessageTypeTag, int32(i)})
	}
	for i, e := range f.GetEnumType() {
		pkg.Enums = append(pkg.Enums, enumDoc(f, fc, "", e, []int32{fileEnumTypeTag, int32(i)}))
	}
	for i, x := range f.GetExtension() {
		pkg.Extensions = append(pkg.Extensions, b.field(fc, isProto2(f), x, []int32{fileExtensionTag, int32(i)}))
	}
}

func (b *builder) service(f *descriptorpb.FileDescriptorProto, fc fileComments, s *descriptorpb.ServiceDescriptorProto, path []int32) Service {
	out := Service{
		Name:       s.GetName(),
		FullName:   joinName(f.GetPackage(), s.GetName()),
		File:       f.GetName(),
		Comments:   fc.at(path),
		Deprecated: s.GetOptions().GetDeprecated(),
	}
	for i, m := range s.GetMethod() {
		out.Methods = append(out.Methods, Method{
			Name:            m.GetName(),
			Comments:        fc.at(appendPath(path, serviceMethodTag, int32(i))),
			Request:         b.typeRef(m.GetInputType()),
			Response:        b.typeRef(m.GetOutputType()),
			ClientStreaming: m.GetClientStreaming(),
			ServerStreaming: m.GetServerStreaming(),
			Deprecated:      m.GetOptions().GetDeprecated(),
		})
	}
	return out
}

// addMessage appends m (unless it is a map entry) and its nested declarations.
func (b *builder) addMessage(pkg *Package, f *descriptorpb.FileDescriptorProto, fc fileComments, parent string, m *descriptorpb.DescriptorProto, path []int32) {
	if m.GetOptions().GetMapEntry() {
		return
	}
	rel := joinName(parent, m.GetName())
	full := joinName(f.GetPackage(), rel)
	msg := Message{
		Name:       rel,
		FullName:   full,
		File:       f.GetName(),
		Comments:   fc.at(path),
		Deprecated: m.GetOptions().GetDeprecated(),
	}
	syntheticOneof := map[int32]bool{}
	for _, fd := range m.GetField() {
		if fd.GetProto3Optional() && fd.OneofIndex != nil {
			syntheticOneof[fd.GetOneofIndex()] = true
		}
	}
	oneofIdx := map[int32]int{}
	for i, o := range m.GetOneofDecl() {
		if syntheticOneof[int32(i)] {
			continue
		}
		oneofIdx[int32(i)] = len(msg.Oneofs)
		msg.Oneofs = append(msg.Oneofs, Oneof{
			Name:     o.GetName(),
			Comments: fc.at(appendPath(path, messageOneofTag, int32(i))),
		})
	}
	for i, fd := range m.GetField() {
		field := b.field(fc, isProto2(f), fd, appendPath(path, messageFieldTag, int32(i)))
		if fd.OneofIndex != nil && !syntheticOneof[fd.GetOneofIndex()] {
			oi := oneofIdx[fd.GetOneofIndex()]
			field.Oneof = msg.Oneofs[oi].Name
			msg.Oneofs[oi].Fields = append(msg.Oneofs[oi].Fields, fd.GetName())
		}
		msg.Fields = append(msg.Fields, field)
	}
	for _, n := range m.GetNestedType() {
		if n.GetOptions().GetMapEntry() {
			continue
		}
		msg.NestedTypes = append(msg.NestedTypes, b.typeRef("."+full+"."+n.GetName()))
	}
	for _, e := range m.GetEnumType() {
		msg.NestedTypes = append(msg.NestedTypes, b.typeRef("."+full+"."+e.GetName()))
	}
	for i, x := range m.GetExtension() {
		msg.Extensions = append(msg.Extensions, b.field(fc, isProto2(f), x, appendPath(path, messageExtensionTag, int32(i))))
	}
	pkg.Messages = append(pkg.Messages, msg)
	for i, n := range m.GetNestedType() {
		b.addMessage(pkg, f, fc, rel, n, appendPath(path, messageNestedTag, int32(i)))
	}
	for i, e := range m.GetEnumType() {
		pkg.Enums = append(pkg.Enums, enumDoc(f, fc, rel, e, appendPath(path, messageEnumTag, int32(i))))
	}
}

func enumDoc(f *descriptorpb.FileDescriptorProto, fc fileComments, parent string, e *descriptorpb.EnumDescriptorProto, path []int32) Enum {
	rel := joinName(parent, e.GetName())
	out := Enum{
		Name:       rel,
		FullName:   joinName(f.GetPackage(), rel),
		File:       f.GetName(),
		Comments:   fc.at(path),
		Deprecated: e.GetOptions().GetDeprecated(),
	}
	for i, v := range e.GetValue() {
		out.Values = append(out.Values, EnumValue{
			Name:       v.GetName(),
			Number:     v.GetNumber(),
			Comments:   fc.at(appendPath(path, enumValueTag, int32(i))),
			Deprecated: v.GetOptions().GetDeprecated(),
		})
	}
	return out
}

// field documents fd. proto2 selects whether LABEL_OPTIONAL renders as "optional"
// (proto3 implicit-presence fields carry the same label).
func (b *builder) field(fc fileComments, proto2 bool, fd *descriptorpb.FieldDescriptorProto, path []int32) Field {
	out := Field{
		Name:       fd.GetName(),
		Number:     fd.GetNumber(),
		Deprecated: fd.GetOptions().GetDeprecated(),
		Default:    fd.GetDefaultValue(),
		Comments:   fc.at(path),
	}
	if fd.Extendee != nil {
		out.Extendee = b.typeRef(fd.GetExtendee())
	}
	switch {
	case fd.GetLabel() == descriptorpb.FieldDescriptorProto_LABEL_REPEATED:
		out.Label = "repeated"
	case fd.GetLabel() == descriptorpb.FieldDescriptorProto_LABEL_REQUIRED:
		out.Label = "required"
	case fd.GetProto3Optional():
		out.Label = "optional"
	case proto2 && fd.GetLabel() == descriptorpb.FieldDescriptorProto_LABEL_OPTIONAL && fd.OneofIndex == nil:
		out.Label = "optional"
	}
	if fd.TypeName != nil {
		out.Type = b.typeRef(fd.GetTypeName())
		if dt, ok := b.types[strings.TrimPrefix(fd.GetTypeName(), ".")]; ok && dt.mapEntry != nil && out.Label == "repeated" {
			out.Map = true
			out.Label = ""
			for _, ef := range dt.mapEntry.GetField() {
				ref := b.scalarOrType(ef)
				if ef.GetNumber() == 1 {
					out.MapKey = ref
				} else {
					out.MapValue = ref
				}
			}
			out.Type = TypeRef{}
		}
		return out
	}
	out.Type = scalarRef(fd.GetType())
	return out
}

func (b *builder) scalarOrType(fd *descriptorpb.FieldDescriptorProto) TypeRef {
	if fd.TypeName != nil {
		return b.typeRef(fd.GetTypeName())
	}
	return scalarRef(fd.GetType())
}

func (b *builder) typeRef(typeName string) TypeRef {
	full := strings.TrimPrefix(typeName, ".")
	ref := TypeRef{Name: full, FullName: full}
	dt, ok := b.types[full]
	if !ok {
		return ref
	}
	ref.File = dt.file
	if b.moduleFiles[dt.file] {
		ref.Href = "#" + full
	} else {
		ref.External = true
	}
	return ref
}

func scalarRef(t descriptorpb.FieldDescriptorProto_Type) TypeRef {
	name := strings.ToLower(strings.TrimPrefix(t.String(), "TYPE_"))
	return TypeRef{Name: name, Scalar: true}
}
