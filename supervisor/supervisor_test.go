package supervisor

import (
	"encoding/json"
	"strings"
	"testing"
)

// The app decodes lists as an array: a fresh service must send [], never null.
func TestStatusListsAreNeverNull(t *testing.T) {
	a, _ := testApp(t)
	b, err := json.Marshal(a.Status())
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(b), `"lists":[]`) {
		t.Fatalf("status = %s", b)
	}
}
