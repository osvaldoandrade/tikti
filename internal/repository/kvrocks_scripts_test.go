package repository

import (
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// The production store is Kvrocks 2.7, which answers an EVALSHA cache miss
// with "ERR NOSCRIPT". go-redis v8 Script.Run falls back to EVAL only on a
// reply that starts with "NOSCRIPT ", so a script invoked with Run never
// loads and fails on every call there. Lua scripts must use Script.Eval.
func TestLuaScriptsNeverUseEvalSha(t *testing.T) {
	root, err := filepath.Abs(filepath.Join("..", ".."))
	if err != nil {
		t.Fatal(err)
	}
	run := regexp.MustCompile(`\b[A-Za-z0-9_]*[Ss]cript\.(Run|EvalSha|Load)\(`)
	var offenders []string
	walkErr := filepath.WalkDir(root, func(path string, entry fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if entry.IsDir() {
			switch entry.Name() {
			case ".git", "vendor", "node_modules", "wiki":
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
			return nil
		}
		raw, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		for index, line := range strings.Split(string(raw), "\n") {
			if run.MatchString(line) {
				rel, _ := filepath.Rel(root, path)
				offenders = append(offenders, rel+":"+itoa(index+1)+": "+strings.TrimSpace(line))
			}
		}
		return nil
	})
	if walkErr != nil {
		t.Fatal(walkErr)
	}
	if len(offenders) > 0 {
		t.Fatalf("use Script.Eval (Kvrocks 2.7 has no EVALSHA fallback):\n%s", strings.Join(offenders, "\n"))
	}
}

func itoa(value int) string {
	digits := []byte{}
	for value > 0 || len(digits) == 0 {
		digits = append([]byte{byte('0' + value%10)}, digits...)
		value /= 10
	}
	return string(digits)
}
