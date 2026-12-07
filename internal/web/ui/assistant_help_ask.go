// SPDX-License-Identifier: AGPL-3.0-or-later

package ui

// The question route of the Help tab (ADR 0014 D1, AS-09 wiring). The
// route is a thin adapter over the HelpAssistant the server passes in
// Options. Without one (nil) the route answers 404 and no language model
// is involved. The page text of the route is fixed: a question, an answer
// or a provider message never appears in an error response or a log line.

import (
	"bytes"
	"context"
	"errors"
	"html/template"
	"net/http"
	"sync"
	"time"

	"github.com/nebula-operation-station/nebula-operation-station/internal/helpassist/answer"
	"github.com/nebula-operation-station/nebula-operation-station/internal/helpassist/ratelimit"
	"github.com/nebula-operation-station/nebula-operation-station/internal/helpassist/secretguard"
	"github.com/nebula-operation-station/nebula-operation-station/internal/helpassist/service"
	"github.com/nebula-operation-station/nebula-operation-station/internal/web/auth"
)

// helpAskBodyLimit bounds the form body of one question: the question
// itself is at most secretguard.MaxQuestionBytes, the rest is two short
// fields.
const helpAskBodyLimit = secretguard.MaxQuestionBytes*3 + 1024

// helpAskTimeout bounds one question on top of the service's own bound.
const helpAskTimeout = 2 * time.Minute

// HelpAssistant answers one help question. *service.Service satisfies it.
// Options.HelpAssistant nil means the assistant is off.
type HelpAssistant interface {
	// Ask runs one question through the guard chain and the model.
	Ask(ctx context.Context, req service.Request) (service.Answer, error)
}

// helpAnswerTemplate renders one checked answer. Every model string is
// escaped by html/template; there is no link built from model output and
// no script.
var helpAnswerTemplate = sync.OnceValue(func() *template.Template {
	return template.Must(template.New("help-answer").Parse(`<section class="assistant-answer" aria-live="polite">
<p class="assistant-label">AI-generated answer, check it against the documentation. KI-generierte Antwort, bitte mit der Dokumentation prüfen.</p>
{{if .Notice}}<p>{{.Notice}}</p>{{else}}<p>{{.Summary}}</p>
{{range .Steps}}<div class="assistant-step"><p>{{.Text}}</p>{{if .Command}}<pre class="assistant-flag-{{.Flag}}">{{.Command}}</pre>{{end}}</div>
{{end}}{{end}}{{if .Citations}}<ul class="assistant-citations">{{range .Citations}}<li><a href="/help/{{.Slug}}#{{.Anchor}}">{{range $i, $p := .Path}}{{if $i}} / {{end}}{{$p}}{{end}}</a></li>{{end}}</ul>{{end}}
</section>`))
})

// handleHelpAsk answers one question of the logged-in user.
func (h *Handler) handleHelpAsk(w http.ResponseWriter, r *http.Request) {
	if h.helpAssistant == nil {
		http.NotFound(w, r)
		return
	}
	sess, ok := auth.SessionFrom(r.Context())
	if !ok || sess.UserName == "" {
		http.NotFound(w, r)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, helpAskBodyLimit)
	if err := r.ParseForm(); err != nil {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	lang := r.PostForm.Get("lang")
	if lang == "" {
		lang = "en"
	}
	ctx, cancel := context.WithTimeout(r.Context(), helpAskTimeout)
	defer cancel()
	got, err := h.helpAssistant.Ask(ctx, service.Request{
		User:       sess.UserName,
		Session:    "panel:" + sess.UserName,
		Question:   r.PostForm.Get("question"),
		Lang:       lang,
		FactsOptIn: r.PostForm.Get("facts") == "on",
	})
	if err != nil {
		code, msg := helpAskFailure(err)
		if code >= http.StatusInternalServerError {
			// Only the error kinds are logged; the service keeps the
			// question and the provider text out of its errors.
			h.log.Warn("assistant: help question failed", "error", err)
		}
		http.Error(w, msg, code)
		return
	}
	var buf bytes.Buffer
	if err := helpAnswerTemplate().Execute(&buf, got); err != nil {
		h.log.Error("assistant: render answer", "error", err)
		http.Error(w, "internal server error", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	_, _ = w.Write(buf.Bytes())
}

// helpAskFailure maps a service error to a status and a fixed text.
func helpAskFailure(err error) (int, string) {
	switch {
	case errors.Is(err, service.ErrDisabled):
		return http.StatusNotFound, "not found"
	case errors.Is(err, ratelimit.ErrUserLimit), errors.Is(err, ratelimit.ErrUserBusy), errors.Is(err, ratelimit.ErrGlobalLimit):
		return http.StatusTooManyRequests, "too many questions, try again later"
	case errors.Is(err, secretguard.ErrLooksLikeSecret):
		return http.StatusBadRequest, "this looks like a secret; remove it"
	case errors.Is(err, service.ErrLLMCall), errors.Is(err, answer.ErrInvalidAnswer):
		return http.StatusBadGateway, "the assistant could not answer"
	case errors.Is(err, service.ErrFactsUnavailable):
		return http.StatusUnprocessableEntity, "inventory facts are not available"
	default:
		return http.StatusBadRequest, "the question was refused"
	}
}
