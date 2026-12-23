package db

import (
	"path/filepath"
	"testing"
)

func TestLegacyResourceCatalogVisibility(t *testing.T) {
	store, err := Open(filepath.Join(t.TempDir(), "odo.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	if err = store.Migrate(); err != nil {
		t.Fatal(err)
	}
	payload := `{"id":"legacy","name":"Legacy","status":"active","domains":[{"host":"example.org"}]}`
	if _, err = store.db.Exec(`INSERT INTO resources(id,name,status,config_json,updated_at) VALUES('legacy','Legacy','active',?,'2026-01-01T00:00:00Z')`, payload); err != nil {
		t.Fatal(err)
	}
	item, found, err := store.GetResource("legacy")
	if err != nil || !found || item.ShowInCatalog == nil || !*item.ShowInCatalog {
		t.Fatal("legacy lookup did not default visible")
	}
	items, err := store.ListResources()
	if err != nil || len(items) != 1 || items[0].ShowInCatalog == nil || !*items[0].ShowInCatalog {
		t.Fatal("legacy listing did not default visible")
	}
	var stored string
	if err = store.db.QueryRow(`SELECT config_json FROM resources WHERE id='legacy'`).Scan(&stored); err != nil || stored != payload {
		t.Fatal("reading legacy record rewrote stored JSON")
	}
}
