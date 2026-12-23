package resources

import (
	"encoding/json"
	"testing"
)

func TestCatalogVisibilityDefaultsAndRoundTrip(t *testing.T) {
	for _, tc := range []struct {
		name, field string
		want        bool
	}{
		{"omitted", "", true}, {"visible", `,"show_in_catalog":true`, true},
		{"hidden", `,"show_in_catalog":false`, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			item, err := Decode([]byte(`{"id":"catalog","title":"Catalog","domains":[{"host":"example.org"}]` + tc.field + `}`))
			if err != nil {
				t.Fatal(err)
			}
			if item.ShowInCatalog == nil || *item.ShowInCatalog != tc.want {
				t.Fatal("incorrect visibility default")
			}
			data, err := json.Marshal(item)
			if err != nil {
				t.Fatal(err)
			}
			again, err := Decode(data)
			if err != nil || again.ShowInCatalog == nil || *again.ShowInCatalog != tc.want {
				t.Fatalf("roundtrip lost visibility: %s, %v", data, err)
			}
		})
	}
	for _, value := range []string{`"false"`, `0`, `{}`, `[]`} {
		if _, err := Decode([]byte(`{"id":"catalog","title":"Catalog","domains":[{"host":"example.org"}],"show_in_catalog":` + value + `}`)); err == nil {
			t.Fatalf("accepted non-boolean %s", value)
		}
	}
}
