package security

import (
	"strings"
	"testing"
)

func TestValidateServiceTokens(t *testing.T) {
	tok := func(ch string) string { return strings.Repeat(ch, MinServiceTokenBytes) }
	for _, tc := range []struct {
		name   string
		tokens []string
		valid  bool
	}{
		{"empty", nil, false},
		{"single valid", []string{tok("a")}, true},
		{"maximum valid", []string{tok("a"), tok("b"), tok("c"), tok("d")}, true},
		{"too many", []string{tok("a"), tok("b"), tok("c"), tok("d"), tok("e")}, false},
		{"duplicate", []string{tok("a"), tok("a")}, false},
		{"short", []string{"short"}, false},
		{"whitespace", []string{tok("a") + " "}, false},
		{"second invalid", []string{tok("a"), "bad"}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := ValidateServiceTokens(tc.tokens)
			if (err == nil) != tc.valid {
				t.Fatalf("got err=%v, want valid=%v", err, tc.valid)
			}
			if err != nil {
				for _, s := range tc.tokens {
					if len(s) >= 4 && strings.Contains(err.Error(), s) {
						t.Fatalf("error echoed secret: %v", err)
					}
				}
			}
		})
	}
}
