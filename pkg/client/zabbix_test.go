package client

import (
	"os"
	"regexp"
	"testing"

	"github.com/prometheus/client_golang/prometheus"
	"go.yaml.in/yaml/v3"
)

// TestZabbixTemplate makes sure that the Zabbix template uses only the metric names and labels
// that the client gives.
func TestZabbixTemplate(t *testing.T) {
	t.Parallel()
	data, err := os.ReadFile("../../hack/zabbix/intercert_client.yaml")
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Export struct {
			Version string `yaml:"version"`
		} `yaml:"zabbix_export"`
	}
	if err = yaml.Unmarshal(data, &doc); err != nil {
		t.Fatalf("parse the template: %v", err)
	}
	if doc.Export.Version != "7.0" {
		t.Errorf("zabbix_export.version = %q, want 7.0", doc.Export.Version)
	}

	// Give each vector one series, so that Gather returns each metric with its labels.
	reg := prometheus.NewRegistry()
	m := newMetrics(reg)
	m.expiry.WithLabelValues("example.com").Set(1)
	m.start.WithLabelValues("example.com").Set(1)
	m.requests.WithLabelValues("OK").Inc()
	m.hooks.WithLabelValues("example.com", "error").Inc()
	families, err := reg.Gather()
	if err != nil {
		t.Fatal(err)
	}
	labels := map[string]map[string]bool{}
	for _, f := range families {
		labels[f.GetName()] = map[string]bool{}
		for _, l := range f.GetMetric()[0].GetLabel() {
			labels[f.GetName()][l.GetName()] = true
		}
	}

	refs := regexp.MustCompile(`(intercert_client_\w+)(?:\{([^}]*)\})?`).FindAllStringSubmatch(string(data), -1)
	if len(refs) == 0 {
		t.Fatal("the template has no metric names")
	}
	labelName := regexp.MustCompile(`(\w+)=`)
	for _, ref := range refs {
		known, ok := labels[ref[1]]
		if !ok {
			t.Errorf("the client has no metric %s", ref[1])
			continue
		}
		for _, l := range labelName.FindAllStringSubmatch(ref[2], -1) {
			if !known[l[1]] {
				t.Errorf("the metric %s has no label %s", ref[1], l[1])
			}
		}
	}
}
