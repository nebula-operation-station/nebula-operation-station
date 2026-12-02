// SPDX-License-Identifier: AGPL-3.0-or-later

package ui

import (
	"io/fs"
	"net/http"
	"path"
)

// staticTypes are content types the standard library's built-in MIME table
// does not know (it would otherwise depend on the host's mime.types or fall
// back to sniffing, which nosniff then makes useless). Keyed by lower-case
// extension.
var staticTypes = map[string]string{
	".woff2": "font/woff2",
}

// staticHandler serves the embedded static assets under /static/ with
// http.FileServer, setting the content type for the extensions in
// staticTypes first; FileServer keeps a type that is already set, and its
// error responses replace it with text/plain.
func staticHandler(fsys fs.FS) http.Handler {
	files := http.FileServer(http.FS(fsys))
	return http.StripPrefix("/static/", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if ct, ok := staticTypes[path.Ext(r.URL.Path)]; ok {
			w.Header().Set("Content-Type", ct)
		}
		files.ServeHTTP(w, r)
	}))
}
