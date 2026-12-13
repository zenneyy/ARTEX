package server

import (
	"strings"
	"testing"

	"github.com/Autumn-27/artex/sandbox"
)

func TestRenderCommandTemplate_QuoteContextAndNullByteStripping(t *testing.T) {
	// 1. Single-quoted POSIX template avoids nested quotes while escaping internal single quotes.
	got := renderCommandTemplate(
		"curl -s '{url}' -H 'Authorization: {tok}'",
		map[string]any{
			"url": "https://example.com/'foo';id",
			"tok": "abc$(whoami)\x00def",
		},
		false,
	)
	want := `curl -s 'https://example.com/'\''foo'\'';id' -H 'Authorization: abc$(whoami)def'`
	if got != want {
		t.Fatalf("single-quoted POSIX mismatch:\n got: %s\nwant: %s", got, want)
	}
	if strings.ContainsRune(got, 0) {
		t.Fatalf("output must not contain NUL bytes: %q", got)
	}

	// 2. Double-quoted POSIX template escapes $, `, ", and \.
	gotDouble := renderCommandTemplate(
		`nmap -p "{ports}" "{host}"`,
		map[string]any{
			"ports": `80,$(id),` + "`uname`" + `,"443"`,
			"host":  `example.com\evil`,
		},
		false,
	)
	wantDouble := "nmap -p \"80,\\$(id),\\`uname\\`,\\\"443\\\"\" \"example.com\\\\evil\""
	if gotDouble != wantDouble {
		t.Fatalf("double-quoted POSIX mismatch:\n got: %s\nwant: %s", gotDouble, wantDouble)
	}

	// 3. Unquoted POSIX template wraps parameter in single quotes cleanly.
	gotUnquoted := renderCommandTemplate(
		"nuclei -u {target}",
		map[string]any{"target": "https://example.com/?a=1&b='2'$(id)"},
		false,
	)
	wantUnquoted := `nuclei -u 'https://example.com/?a=1&b='\''2'\''$(id)'`
	if gotUnquoted != wantUnquoted {
		t.Fatalf("unquoted POSIX mismatch:\n got: %s\nwant: %s", gotUnquoted, wantUnquoted)
	}

	// 4. Windows templates strip CR/LF and cmd.exe metacharacters (", %, !) to defeat breakout/env expansion.
	gotWin := renderCommandTemplate(
		`tool.exe --flag "{arg}" --raw {raw} --inj {inj}`,
		map[string]any{
			"arg": `foo"bar`,
			"raw": `baz"qux`,
			"inj": "foo\"&whoami&%PATH%!TEMP!\r\nid",
		},
		true,
	)
	wantWin := `tool.exe --flag "foobar" --raw "bazqux" --inj "foo&whoami&PATHTEMPid"`
	if gotWin != wantWin {
		t.Fatalf("Windows quoting mismatch:\n got: %s\nwant: %s", gotWin, wantWin)
	}
}

func TestScrubEnvironmentStripsRegisteredSecrets(t *testing.T) {
	cleaned := sandbox.ScrubEnvironment([]string{
		"PATH=/usr/bin:/bin",
		"OPENAI_API_KEY=sk-secret-value-1234",
		"DATABASE_URL=postgres://user:pass@localhost:5432/artex",
		"ARTEX_JWT_SECRET=jwt-signing-secret",
		"TERM=xterm-256color",
	})
	joined := strings.Join(cleaned, "\n")
	for _, leaked := range []string{"sk-secret-value-1234", "postgres://user:pass", "jwt-signing-secret"} {
		if strings.Contains(joined, leaked) {
			t.Fatalf("ScrubEnvironment leaked sensitive env value %q in %v", leaked, cleaned)
		}
	}
	if !strings.Contains(joined, "PATH=/usr/bin:/bin") {
		t.Fatalf("ScrubEnvironment dropped benign PATH: %v", cleaned)
	}
}
