package modules

import (
	"context"
	"fmt"
	"path/filepath"

	"github.com/kogmau/atlas/core"
	"github.com/kogmau/atlas/report"
)

// Report writes the JSON + HTML deliverables for the run.
type Report struct{ Dir string }

func (Report) Name() string      { return "report" }
func (Report) Stage() core.Stage { return core.StageReport }

func (m Report) Run(_ context.Context, env *core.Env) error {
	doc := report.Build(env.Target, env.Store.Facts())
	doc.Analysis = env.Analysis
	jsonPath := filepath.Join(m.Dir, "surface.json")
	htmlPath := filepath.Join(m.Dir, "report.html")
	if err := doc.WriteJSON(jsonPath); err != nil {
		return err
	}
	if err := doc.WriteHTML(htmlPath); err != nil {
		return err
	}
	fmt.Printf("    wrote %s\n    wrote %s\n", jsonPath, htmlPath)
	return nil
}
