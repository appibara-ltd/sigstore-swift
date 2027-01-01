// Generates Tests/SigstoreTests/Fixtures/regexp.json: patterns, inputs and
// what Go's regexp package does with them, for GoRegexp.swift.
//
//	cd scripts/regexp-vectors && go run . 600 1 > ../../Tests/SigstoreTests/Fixtures/regexp.json
//
// The arguments are the number of random patterns and the seed. Then run
// scripts/embed-test-data.sh.
package main

import (
	"encoding/json"
	"fmt"
	"math/rand"
	"os"
	"regexp"
	"strconv"
	"strings"
)

type vector struct {
	Pattern string `json:"pattern"`
	Valid   bool   `json:"valid"`
	// Inputs the pattern matches, and inputs it does not. Lists, because a
	// Swift dictionary would merge canonically equivalent keys.
	Matches    []string `json:"matches,omitempty"`
	Mismatches []string `json:"mismatches,omitempty"`
}

var fixed = []string{
	`^https://github\.com/o/r/\.github/workflows/release\.yml@refs/tags/v\d+\.\d+\.\d+$`,
	`^https://github\.com/o/`, `main$`, `^main$`, `(?m)^main$`, `^\d+$`, `^\w+$`, `^\s$`, `^\S$`, `^[[:alpha:]]+$`,
	`^[[:^alpha:]]+$`, `(?i)^kiss$`, `(?i)^[k-s]+$`, `(?i)^\w+$`, `(?i)^\W+$`, `(?i)^[^k]$`, `^(a+)+$`, `^a.b$`, `(?s)^a.b$`,
	`\bmain\b`, `\Bmain`, `^a\z`, `a\Z`, `(?=a)`, `(?!a)`, `(?<=a)b`, `(a)\1`, `a++`, `a**`, `a*?`, `a*??`, `a{2}{3}`, `*a`, `a|*`,
	`a{,2}`, `a{2,1}`, `a{1001}`, `a{1000}`, `(a{100}){11}`, `(a{100}){10}`, `(a{0}){1000}`, `a{02}`, `a{`, `a{1`, `a{1,`, `a{99999999999}`,
	`[]a]`, `[^]a]`, `[a-]`, `[-a]`, `[a-c-e]`, `[c-a]`, `[a`, `[`, `[[:foo:]]`, `[[:alpha:]`, `[a&&b]`, `[[a]]`, `[\d-z]`, `[\b]`,
	`[\]]`, `[\x41-\x{43}]`, `\x{110000}`, `\x{}`, `\x4`, `\07`, `\1`, `\12`, `\8`, `\q`, `\_`, `\-`, `\é`, `\`, `\Qa.b\E+`, `\Qa.b`, `\Q\E*`, `\E`,
	`(?P<n>a)`, `(?<n>a)`, `(?P<n-1>a)`, `(?P<>a)`, `(?P<n>a)(?P<n>b)`, `(?P=n)`, `(?'n'a)`, `(?i:A)b`, `(?i)a(?-i)b`, `(a(?i)b)c`, `a|(?i)b|c`,
	`(?-)a`, `(?i-)a`, `(?i-s:a)`, `(?)a`, `(?:)*`, `(?i)*`, `a(?i)*`, `a*(?i)*`, `(?#x)a`, `(?x)a`, `(?>a)`, `()`, `(|a)*b`, `(a|)+$`, `)`, `(`, `a)`, `(a`,
	`\C`, `\A\z`, `^*a`, `$+`, `\b*`, `(?:^a|\b)*b`, `x*`, `a||b`, `|`, `é`, `[é-ü]`, `^.$`, `K`, `\v`, `[\v]`, `^[[:space:]]$`, `^[[:word:]]$`, `^[[:punct:]]$`,
}

var atoms = []string{
	"a", "b", "k", "S", "0", " ", "_", "-", ".", "^", "$", "é", "\n", "|", "|", "(", "(", ")", ")", "(?:", "(?i)", "(?m)", "(?s)", "(?i:", "(?-i)",
	"*", "+", "?", "{2}", "{1,2}", "{0,1}", "{2,}", "{0}", "*?", "+?", "{", "}", "]", "[ab]", "[^ab]", "[a-k]", "[^\\d]", "[\\w-]", "[[:alpha:]]", "[[:^digit:]_]",
	"[]a]", "[^\\n]", `\d`, `\D`, `\w`, `\W`, `\s`, `\S`, `\b`, `\B`, `\A`, `\z`, `\.`, `\n`, `\x61`, `\x{e9}`, `\Qa.\E`, `\060`, "[", "\\",
}

var characters = []string{
	"a", "a", "a", "b", "b", "k", "K", "S", "s", "0", "7", " ", "_", "-", ".", "é", "\n", "\n", "\r", "\t", "\u212a", "\u017f", "\u0661", "\u00a0", "\u0430", "\U0001F600", "e\u0301", "{", "]",
}

func main() {
	count, _ := strconv.Atoi(os.Args[1])
	seed, _ := strconv.ParseInt(os.Args[2], 10, 64)
	r := rand.New(rand.NewSource(seed))
	pick := func(from []string, max int) string {
		var b strings.Builder
		for i := r.Intn(max + 1); i > 0; i-- {
			b.WriteString(from[r.Intn(len(from))])
		}
		return b.String()
	}
	var out []vector
	add := func(pattern string, inputs ...string) {
		re, err := regexp.Compile(pattern)
		v := vector{Pattern: pattern, Valid: err == nil}
		if err == nil {
			for _, in := range inputs {
				if re.MatchString(in) {
					v.Matches = append(v.Matches, in)
				} else {
					v.Mismatches = append(v.Mismatches, in)
				}
			}
		}
		out = append(out, v)
	}
	for _, p := range fixed {
		inputs := []string{"", "main", "main\n", "a\nmain\nb", "https://github.com/o/r/.github/workflows/release.yml@refs/tags/v1.2.3", "\u212ai\u017fs",
			"\u0661", "\u0430main", "a\rb", "a\nb", "aaaa", "aab", strings.Repeat("a", 1000), "a.b", "AB", "ab", "aB", "b", "c", "C", "é", "\v", "{", "a{,2}", "-", "]", "&", "[", "_", "\u00a0"}
		for i := 0; i < 4; i++ {
			inputs = append(inputs, pick(characters, 6))
		}
		add(p, inputs...)
	}
	for i := 0; i < count; i++ {
		p := ""
		for p == "" {
			p = pick(atoms, 7)
			// Mostly valid patterns, and a few invalid ones.
			if _, err := regexp.Compile(p); err != nil && r.Intn(20) != 0 {
				p = ""
			}
		}
		add(p, pick(characters, 2), pick(characters, 4), pick(characters, 6), pick(characters, 8))
	}
	fmt.Println("[")
	for i, v := range out {
		b, err := json.Marshal(v)
		if err != nil {
			panic(err)
		}
		comma := ","
		if i == len(out)-1 {
			comma = ""
		}
		fmt.Println(string(b) + comma)
	}
	fmt.Println("]")
}
