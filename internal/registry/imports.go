package registry

import (
	"bytes"
	"strings"

	"github.com/bufbuild/protocompile/ast"
	"github.com/bufbuild/protocompile/parser"
	"github.com/bufbuild/protocompile/reporter"
)

// parseImports returns the import paths declared by the .proto file at path.
// Only the AST is built; no linking or type checking is performed. A syntax
// error is reported as ErrInvalidArgument.
func parseImports(path string, content []byte) ([]string, error) {
	var parseErrs []error
	handler := reporter.NewHandler(reporter.NewReporter(
		func(err reporter.ErrorWithPos) error {
			parseErrs = append(parseErrs, err)
			return nil
		},
		nil,
	))
	file, err := parser.Parse(path, bytes.NewReader(content), handler)
	if err != nil || len(parseErrs) > 0 {
		msgs := make([]string, 0, len(parseErrs)+1)
		for _, e := range parseErrs {
			msgs = append(msgs, e.Error())
		}
		if len(msgs) == 0 && err != nil {
			msgs = append(msgs, err.Error())
		}
		return nil, invalidArgumentf("parse %s: %s", path, strings.Join(msgs, "; "))
	}
	var imports []string
	for _, decl := range file.Decls {
		if imp, ok := decl.(*ast.ImportNode); ok {
			imports = append(imports, imp.Name.AsString())
		}
	}
	return imports, nil
}
