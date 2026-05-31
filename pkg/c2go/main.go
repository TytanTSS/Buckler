// nolint
// c2go generates Go structs from C struct definitions.
//
// Usage:
//
//	c2go [flags] -input <file.h> -output <file.go>
//
// Flags:
//
//	-input    path to C header file (required)
//	-output   path to generated Go file (required)
//	-package  Go package name (default: inferred from output path)
//	-struct   specific struct name to convert (default: all structs)
//	-int-type Go type to use for __u64/__u32/etc. (default: auto-mapped)
//	-json     add json struct tags
//	-comments preserve C comments (default: true)
//
// Example go:generate directive:
//
//	//go:generate c2go -input ../../kernel/metrics.h -output metrics_gen.go -package mypackage -json
package main

import (
	"flag"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"strings"

	"github.com/TytanTSS/Buckler/pkg/c2go/generator"
	"github.com/TytanTSS/Buckler/pkg/c2go/parser"
)

func main() {
	var (
		inputFile = flag.String(
			"input",
			"",
			"C header file to parse (required)",
		)
		outputFile  = flag.String("output", "", "output Go file (required)")
		packageName = flag.String(
			"package",
			"",
			"Go package name (default: inferred from output path)",
		)
		structFilter = flag.String(
			"struct",
			"",
			"only convert this struct (default: all)",
		)
		jsonTags = flag.Bool("json", false, "add json struct tags")
		comments = flag.Bool(
			"comments",
			true,
			"preserve C comments as Go comments",
		)
		intType = flag.String(
			"int-type",
			"",
			"override integer type (e.g. uint64, int64)",
		)
	)
	flag.Parse()

	if *inputFile == "" || *outputFile == "" {
		fmt.Fprintf(os.Stderr, "c2go: -input and -output are required\n\n")
		flag.Usage()
		os.Exit(1)
	}

	src, err := os.ReadFile(*inputFile)
	if err != nil {
		log.Fatalf("c2go: cannot read %s: %v", *inputFile, err)
	}

	structs, err := parser.Parse(string(src))
	if err != nil {
		log.Fatalf("c2go: parse error: %v", err)
	}

	if *structFilter != "" {
		filtered := structs[:0]
		for _, s := range structs {
			if strings.EqualFold(s.Name, *structFilter) {
				filtered = append(filtered, s)
			}
		}
		if len(filtered) == 0 {
			log.Fatalf(
				"c2go: struct %q not found in %s",
				*structFilter,
				*inputFile,
			)
		}
		structs = filtered
	}

	pkg := *packageName
	if pkg == "" {
		pkg = inferPackage(*outputFile)
	}

	opts := generator.Options{
		Package:         pkg,
		JSONTags:        *jsonTags,
		Comments:        *comments,
		IntTypeOverride: *intType,
		InputFile:       *inputFile,
		ToolName:        toolName(),
	}

	code, err := generator.Generate(structs, opts)
	if err != nil {
		log.Fatalf("c2go: generate error: %v", err)
	}

	if err := os.WriteFile(*outputFile, []byte(code), 0o644); err != nil {
		log.Fatalf("c2go: cannot write %s: %v", *outputFile, err)
	}

	fmt.Printf("c2go: wrote %s (%d struct(s))\n", *outputFile, len(structs))
}

func inferPackage(outputPath string) string {
	dir := filepath.Dir(outputPath)
	return filepath.Base(dir)
}

func toolName() string {
	if len(os.Args) > 0 {
		return filepath.Base(os.Args[0])
	}
	return "c2go"
}
