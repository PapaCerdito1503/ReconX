package phase5

import (
	"reflect"
	"testing"
)

func TestExtractObjectLiteralKeys(t *testing.T) {
	cases := []struct {
		name string
		in   string
		want []string
	}{
		{"empty", `{}`, []string{}},
		{"shorthand", `{ name, age }`, []string{"name", "age"}},
		{"mixed_quoted_ident", `{ "foo": 1, bar: 2, 'baz': 3 }`, []string{"foo", "bar", "baz"}},
		{"nested_top_only", `{ a: 1, b: { c: 2, d: 3 }, e: 4 }`, []string{"a", "b", "e"}},
		{"array_values", `{ a: [1, 2, {nested: true}], b: 2 }`, []string{"a", "b"}},
		{"spread", `{ ...rest, x: 1 }`, []string{"...rest", "x"}},
		{"computed_key", `{ [dynKey]: 1, x: 2 }`, []string{"[dynKey]", "x"}},
		{"template_literal_value", "{ url: `${base}/api/${id}`, method: \"GET\" }", []string{"url", "method"}},
		{"line_comment", "{ a: 1, // hello\n b: 2 }", []string{"a", "b"}},
		{"block_comment", `{ a: 1, /* b: 99 */ c: 3 }`, []string{"a", "c"}},
		{"leading_whitespace", "  \n  { x: 1 }", []string{"x"}},
		{"malformed_unbalanced", `{ a: 1, b: 2`, nil},
		{"not_object", `foo: 1`, nil},
		{"method_shorthand", `{ foo() { return 1; }, bar: 2 }`, []string{"foo", "bar"}},
		{"string_with_braces", `{ msg: "}nope{", real: 1 }`, []string{"msg", "real"}},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := extractObjectLiteralKeys(tc.in)
			if !reflect.DeepEqual(got, tc.want) {
				t.Fatalf("expected %#v, got %#v", tc.want, got)
			}
		})
	}
}
