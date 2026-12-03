package grafana

import (
	"encoding/json"
	"os"
	"strings"
	"testing"
)

type dashboard struct {
	UID        string     `json:"uid"`
	Title      string     `json:"title"`
	Panels     []panel    `json:"panels"`
	Templating templating `json:"templating"`
}

type templating struct {
	List []variable `json:"list"`
}

type variable struct {
	Name string `json:"name"`
	Type string `json:"type"`
}

type panel struct {
	Datasource *datasource `json:"datasource"`
	Targets    []target    `json:"targets"`
}

type datasource struct {
	Type string `json:"type"`
	UID  string `json:"uid"`
}

type target struct {
	Expr string `json:"expr"`
}

func loadDashboard(t *testing.T) dashboard {
	t.Helper()
	b, err := os.ReadFile("aja-audit.json")
	if err != nil {
		t.Fatalf("reading dashboard JSON: %v", err)
	}
	var d dashboard
	if err := json.Unmarshal(b, &d); err != nil {
		t.Fatalf("parsing dashboard JSON: %v", err)
	}
	return d
}

// TestPanels: every panel reads the Loki datasource through the ${DS}
// variable, and every target is scoped to the aja app.
func TestPanels(t *testing.T) {
	d := loadDashboard(t)
	if len(d.Panels) == 0 {
		t.Fatal("dashboard has no panels")
	}
	for i, p := range d.Panels {
		if p.Datasource == nil {
			t.Errorf("panel %d: missing datasource", i)
		} else {
			if p.Datasource.UID != "${DS}" {
				t.Errorf("panel %d: datasource uid = %q, want ${DS}", i, p.Datasource.UID)
			}
			if p.Datasource.Type != "loki" {
				t.Errorf("panel %d: datasource type = %q, want loki", i, p.Datasource.Type)
			}
		}
		if len(p.Targets) == 0 {
			t.Errorf("panel %d: no targets", i)
		}
		for j, tg := range p.Targets {
			if !strings.Contains(tg.Expr, `app="aja"`) {
				t.Errorf("panel %d target %d: expr %q does not contain app=\"aja\"", i, j, tg.Expr)
			}
		}
	}
}
