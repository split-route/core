package config

import (
	"strings"
	"testing"

	"github.com/split-route/core/rules"
)

func TestBuildDeclaresABinaryListAsBinary(t *testing.T) {
	c := baseConfig(t)
	c.Inbound = Inbound{}
	c.Lists = []List{{ID: "b", Name: "B", Action: rules.Block, Binary: true}, {ID: "s", Name: "S", Action: rules.Block}}
	b, err := Build(c)
	if err != nil {
		t.Fatal(err)
	}
	formats := map[string]string{}
	for _, r := range parse(t, b)["route"].(map[string]any)["rule_set"].([]any) {
		m := r.(map[string]any)
		formats[m["tag"].(string)] = m["format"].(string) + " " + m["path"].(string)
	}
	if !strings.HasPrefix(formats["b"], "binary ") || !strings.HasSuffix(formats["b"], "/b.srs") || !strings.HasPrefix(formats["s"], "source ") {
		t.Errorf("rule_set = %v", formats)
	}
}

// Naming a program turns process lookup on, and only then.
func TestBuildFindsProcessesOnlyWhenAListNamesPrograms(t *testing.T) {
	c := baseConfig(t)
	c.Lists = []List{{ID: "a", Name: "A", Action: rules.Block}}
	find := func() any {
		b, err := Build(c)
		if err != nil {
			t.Fatal(err)
		}
		return parse(t, b)["route"].(map[string]any)["find_process"]
	}
	if find() == true {
		t.Error("find_process on with no program entries")
	}
	c.Lists[0].Programs = true
	if find() != true {
		t.Error("find_process off although a list names programs")
	}
}
