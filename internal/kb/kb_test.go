package kb

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/canglong/canglong/internal/model"
)

func TestEmbeddedCardsAndMatch(t *testing.T) {
	lib, err := Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	cards := lib.All()
	if len(cards) < 4 {
		t.Fatalf("embedded cards=%d", len(cards))
	}
	matched := lib.Match([]string{"go"}, []string{"Gin"}, []string{"injection"}, []string{"CWE-89"})
	if len(matched) == 0 || matched[0].ID != "web-sqli" {
		t.Fatalf("matched=%+v", matched)
	}
}

func TestSaveAndDelete(t *testing.T) {
	dir := t.TempDir()
	lib, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	card := model.TacticalCard{ID: "custom-card", Name: "自定义", Languages: []string{"python"}, Domains: []string{"injection"}}
	if err := lib.Save(card); err != nil {
		t.Fatal(err)
	}
	reopened, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, c := range reopened.All() {
		if c.ID == "custom-card" {
			found = true
		}
	}
	if !found {
		t.Fatal("saved card not reloaded")
	}
	if err := reopened.Delete("custom-card"); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(dir, "kb", "custom-card.yaml")); !os.IsNotExist(err) {
		t.Fatalf("card file should be removed, err=%v", err)
	}
}
