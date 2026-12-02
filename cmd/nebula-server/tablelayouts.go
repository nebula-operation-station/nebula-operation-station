// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"errors"

	"github.com/nebula-operation-station/nebula-operation-station/internal/web/ui"
	"github.com/nebula-operation-station/nebula-operation-station/internal/web/ui/tablelayout"
)

// Per-user table layouts (docs/ui/tables.md). The layouts live in the
// server database (table ui_table_prefs, migration 0060), never in the
// executor's database. Without this hook ui.Options.TableLayouts stays nil
// and PUT/DELETE /ui/tables/{table} and GET /ui/tables.css answer 404.

// errNoTableLayoutDB marks a start without the server database the
// layouts are stored in.
var errNoTableLayoutDB = errors.New("table layouts: no server database")

func init() {
	registerServerFeature(serverFeature{name: "tablelayouts", options: tableLayoutsOptions})
}

// tableLayoutsOptions gives the UI the table layout store on d.db.
func tableLayoutsOptions(d serverDeps, o *ui.Options) error {
	if d.db == nil {
		return errNoTableLayoutDB
	}
	o.TableLayouts = tablelayout.NewStore(d.db, nil)
	return nil
}
