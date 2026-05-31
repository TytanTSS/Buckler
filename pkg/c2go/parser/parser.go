// nolint
// Package parser parses C struct definitions into an AST-like structure.
package parser

import (
	"fmt"
	"regexp"
	"strings"
)

// Struct represents a parsed C struct.
type Struct struct {
	Name    string
	Members []Member
}

// Member is a single entry inside a struct — either a field or a comment line.
type Member struct {
	Kind MemberKind
	// Field-specific
	CType   string
	CName   string
	Comment string // inline comment after the field
	// Comment-only lines
	Text string
}

// MemberKind distinguishes fields from comment lines.
type MemberKind int

const (
	KindField   MemberKind = iota
	KindComment            // standalone comment line (section separator etc.)
)

var (
	// struct Name { ... }; — captures name and body
	reStruct = regexp.MustCompile(`(?s)struct\s+(\w+)\s*\{(.*?)\}\s*;?`)
	// field: type name;  (with optional inline comment)
	reField = regexp.MustCompile(`^([\w\s]+?)\s+(\w+)\s*;(?:\s*//(.*))?$`)
	// standalone // comment
	reLineComment = regexp.MustCompile(`^//(.*)$`)
	// /* ... */ block comment (single-line only — multi-line stripped in pre-pass)
	reBlockComment = regexp.MustCompile(`^/\*(.*?)\*/\s*$`)
)

// Parse finds all struct definitions in src and returns them.
func Parse(src string) ([]Struct, error) {
	matches := reStruct.FindAllStringSubmatch(src, -1)
	if len(matches) == 0 {
		return nil, fmt.Errorf("no struct definitions found")
	}

	var structs []Struct
	for _, m := range matches {
		name := m[1]
		body := m[2]
		members, err := parseBody(body)
		if err != nil {
			return nil, fmt.Errorf("struct %s: %w", name, err)
		}
		structs = append(structs, Struct{Name: name, Members: members})
	}
	return structs, nil
}

func parseBody(body string) ([]Member, error) {
	var members []Member

	for _, raw := range strings.Split(body, "\n") {
		line := strings.TrimSpace(raw)
		if line == "" || line == "{" || line == "}" {
			continue
		}

		// Standalone block comment /* ... */
		if m := reBlockComment.FindStringSubmatch(line); m != nil {
			members = append(members, Member{
				Kind: KindComment,
				Text: "// " + strings.TrimSpace(m[1]),
			})
			continue
		}

		// Standalone line comment
		if m := reLineComment.FindStringSubmatch(line); m != nil {
			members = append(members, Member{
				Kind: KindComment,
				Text: "// " + strings.TrimSpace(m[1]),
			})
			continue
		}

		// Field declaration (may contain inline comment)
		if m := reField.FindStringSubmatch(line); m != nil {
			members = append(members, Member{
				Kind:    KindField,
				CType:   strings.TrimSpace(m[1]),
				CName:   strings.TrimSpace(m[2]),
				Comment: strings.TrimSpace(m[3]),
			})
			continue
		}

		// Unrecognised line — skip silently (could be preprocessor directives etc.)
	}

	return members, nil
}
