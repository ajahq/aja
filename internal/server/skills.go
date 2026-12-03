// The /skills endpoint: a public, session-less index of skills and
// the skill documents themselves, so a new agent can learn how to use the
// system. The documents are embedded Markdown rendered with text/template
// (the only variable is the public URL) and must carry no secrets, agent
// names, host or cluster names, and nothing from the policy.
package server

import (
	_ "embed"
	"net/http"
	"strings"
	"text/template"
)

// skillAja is the aja skill (the only skill for now).
//
//go:embed skills/aja.md
var skillAja string

// skillIndex is the /skills index: one line per skill with its URL.
//
//go:embed skills/index.md
var skillIndex string

var skillIndexTmpl = template.Must(template.New("skills_index").Parse(skillIndex))
var skillAjaTmpl = template.Must(template.New("skill_aja").Parse(skillAja))

// skillDoc is what the /skills templates take: the server's public URL, the
// only value ever substituted into a skill.
type skillDoc struct {
	URL string
}

// skillsCacheControl applies to every /skills response.
const skillsCacheControl = "public, max-age=300"

// handleSkillsIndex implements GET /skills: a short Markdown index of the
// available skills with their URLs. No session or token needed.
func (s *Server) handleSkillsIndex(w http.ResponseWriter, r *http.Request) {
	var b strings.Builder
	if err := skillIndexTmpl.Execute(&b, skillDoc{URL: s.cfg.PublicURL}); err != nil {
		http.Error(w, "internal", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/markdown; charset=utf-8")
	w.Header().Set("Cache-Control", skillsCacheControl)
	_, _ = w.Write([]byte(b.String()))
}

// handleSkillAja implements GET /skills/aja/SKILL.md: the aja skill itself.
// No session or token needed.
func (s *Server) handleSkillAja(w http.ResponseWriter, r *http.Request) {
	var b strings.Builder
	if err := skillAjaTmpl.Execute(&b, skillDoc{URL: s.cfg.PublicURL}); err != nil {
		http.Error(w, "internal", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/markdown; charset=utf-8")
	w.Header().Set("Cache-Control", skillsCacheControl)
	_, _ = w.Write([]byte(b.String()))
}
