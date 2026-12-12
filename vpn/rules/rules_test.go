package rules

import (
	"encoding/json"
	"os"
	"sync"
	"testing"
)

type ruleFixture struct {
	Name            string
	Rules           []Rule
	RuleSets        map[string][]Rule `json:"rule_sets"`
	DefaultOutbound string            `json:"default_outbound"`
	Metadata        Metadata
	Expected        Decision
}

func TestCrossLanguageRuleFixtures(t *testing.T) {
	data, err := os.ReadFile("../testdata/rules.json")
	if err != nil {
		t.Fatal(err)
	}
	var fixtures struct {
		Cases   []ruleFixture
		Invalid []ruleFixture
	}
	if err := json.Unmarshal(data, &fixtures); err != nil {
		t.Fatal(err)
	}
	for _, fixture := range fixtures.Cases {
		t.Run(fixture.Name, func(t *testing.T) {
			engine, err := Compile(fixture.Rules, fixture.RuleSets, fixture.DefaultOutbound)
			if err != nil {
				t.Fatal(err)
			}
			decision := engine.Match(fixture.Metadata)
			if decision.Outbound != fixture.Expected.Outbound || decision.RuleIndex != fixture.Expected.RuleIndex {
				t.Fatalf("got %+v, want %+v", decision, fixture.Expected)
			}
		})
	}
	for _, fixture := range fixtures.Invalid {
		t.Run(fixture.Name, func(t *testing.T) {
			if _, err := Compile(fixture.Rules, fixture.RuleSets, fixture.DefaultOutbound); err == nil {
				t.Fatal("invalid policy accepted")
			}
		})
	}
}

func TestCompiledRulesDoNotObserveConfigMutations(t *testing.T) {
	config := []Rule{{Type: "RULE-SET", Value: "private", Outbound: "direct"}}
	sets := map[string][]Rule{"private": {{Type: "DOMAIN-SUFFIX", Value: "example.com"}}}
	engine, err := Compile(config, sets, "reject")
	if err != nil {
		t.Fatal(err)
	}
	config[0].Outbound = "changed"
	sets["private"][0].Value = "changed.invalid"
	delete(sets, "private")
	var group sync.WaitGroup
	for i := 0; i < 32; i++ {
		group.Go(func() {
			for j := 0; j < 100; j++ {
				if decision := engine.Match(Metadata{Domain: "www.example.com"}); decision.Outbound != "direct" {
					t.Errorf("compiled policy changed: %+v", decision)
				}
			}
		})
	}
	group.Wait()
}

func TestRuleSetDepthIsBounded(t *testing.T) {
	sets := make(map[string][]Rule)
	name := "a"
	for i := 0; i < 40; i++ {
		next := name + "a"
		sets[name] = []Rule{{Type: "RULE-SET", Value: next}}
		name = next
	}
	sets[name] = []Rule{{Type: "MATCH"}}
	if _, err := Compile([]Rule{{Type: "RULE-SET", Value: "a", Outbound: "direct"}}, sets, "reject"); err == nil {
		t.Fatal("unbounded nested rules accepted")
	}
}
