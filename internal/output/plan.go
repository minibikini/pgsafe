package output

import (
	"encoding/json"
	"fmt"
	"io"
	"strings"

	"github.com/minibikini/pgsafe/internal/domain"
)

func RenderPlanJSON(w io.Writer, doc domain.PlanDocument) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(doc)
}

func RenderPlan(w io.Writer, doc domain.PlanDocument) error {
	var sb strings.Builder

	fmt.Fprintf(&sb, "PostgreSQL %d\n", doc.TargetCluster.MajorVersion)
	fmt.Fprintf(&sb, "RECOVERY: %s\n\n", strings.ToUpper(string(doc.CurrentStatus)))

	if len(doc.Operations) == 0 {
		sb.WriteString("No changes required. Cluster backup configuration matches desired state.\n")
		_, err := io.WriteString(w, sb.String())
		return err
	}

	sb.WriteString("pgsafe would make the following changes:\n\n")

	grouped := make(map[domain.OperationCategory][]domain.Operation)
	categories := []domain.OperationCategory{
		domain.CategoryPackages,
		domain.CategoryPostgres,
		domain.CategoryFiles,
		domain.CategorySecrets,
		domain.CategoryRepository,
		domain.CategoryScheduling,
		domain.CategoryService,
	}

	for _, op := range doc.Operations {
		grouped[op.Category] = append(grouped[op.Category], op)
	}

	for _, cat := range categories {
		ops := grouped[cat]
		if len(ops) == 0 {
			continue
		}

		catTitle := categoryTitle(cat)
		fmt.Fprintf(&sb, "%s\n", catTitle)

		for _, op := range ops {
			sym := "+"
			switch op.Action {
			case domain.ActionModify:
				sym = "~"
			case domain.ActionRemove:
				sym = "-"
			}
			if op.Kind == domain.OpServiceRestart || op.Kind == domain.OpServiceReload {
				sym = "!"
			}

			lines := strings.Split(op.Summary, "\n")
			fmt.Fprintf(&sb, "  %s %s\n", sym, lines[0])
			for _, l := range lines[1:] {
				fmt.Fprintf(&sb, "    %s\n", l)
			}
		}
		sb.WriteString("\n")
	}

	sb.WriteString("No changes have been made.\n")

	_, err := io.WriteString(w, sb.String())
	return err
}

func categoryTitle(cat domain.OperationCategory) string {
	switch cat {
	case domain.CategoryPackages:
		return "Packages"
	case domain.CategoryPostgres:
		return "PostgreSQL"
	case domain.CategoryFiles:
		return "Files"
	case domain.CategorySecrets:
		return "Secrets"
	case domain.CategoryRepository:
		return "Repository"
	case domain.CategoryScheduling:
		return "Scheduling"
	case domain.CategoryService:
		return "Service"
	default:
		return string(cat)
	}
}
