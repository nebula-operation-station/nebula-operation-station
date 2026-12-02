// SPDX-License-Identifier: AGPL-3.0-or-later

package tablelayout

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"
)

// maxUserBytes matches web_sessions.user_name.
const maxUserBytes = 64

// Store keeps layouts in the server database (table ui_table_prefs,
// migration 0060). Every method is scoped to one user; there is no way to
// read or change another user's layout through it.
type Store struct {
	db  *sql.DB
	now func() time.Time
}

// NewStore returns a Store on db. now defaults to time.Now.
func NewStore(db *sql.DB, now func() time.Time) *Store {
	if now == nil {
		now = time.Now
	}
	return &Store{db: db, now: now}
}

func checkUser(user string) error {
	if user == "" || len(user) > maxUserBytes {
		return fmt.Errorf("%w: user name must be 1 to %d bytes", ErrInvalid, maxUserBytes)
	}
	return nil
}

// Get returns the user's layout of table in class w. ok is false when the
// user has none, or when the stored layout no longer fits the register
// (then the default applies; the row stays until the user saves again).
func (s *Store) Get(ctx context.Context, user, table string, w WidthClass) (Prefs, bool, error) {
	if err := checkUser(user); err != nil {
		return Prefs{}, false, err
	}
	t, err := Register(table)
	if err != nil {
		return Prefs{}, false, err
	}
	var raw string
	err = s.db.QueryRowContext(ctx,
		`SELECT prefs FROM ui_table_prefs WHERE user_name = ? AND table_id = ? AND width_class = ?`,
		user, t.ID, string(w)).Scan(&raw)
	if errors.Is(err, sql.ErrNoRows) {
		return Prefs{}, false, nil
	}
	if err != nil {
		return Prefs{}, false, fmt.Errorf("read table layout %s: %w", t.ID, err)
	}
	p, err := Parse(t, []byte(raw))
	if err != nil {
		return Prefs{}, false, nil
	}
	return p, true, nil
}

// Lookup is Get for a page render: one read returns the user's layout of
// table in class w (ok as in Get) and whether the user has a valid layout
// of the table in any width class (stored). The client reloads on a width
// class change only when stored is true.
func (s *Store) Lookup(ctx context.Context, user, table string, w WidthClass) (p Prefs, ok, stored bool, err error) {
	if err := checkUser(user); err != nil {
		return Prefs{}, false, false, err
	}
	t, err := Register(table)
	if err != nil {
		return Prefs{}, false, false, err
	}
	rows, err := s.db.QueryContext(ctx,
		`SELECT width_class, prefs FROM ui_table_prefs WHERE user_name = ? AND table_id = ?`,
		user, t.ID)
	if err != nil {
		return Prefs{}, false, false, fmt.Errorf("read table layout %s: %w", t.ID, err)
	}
	defer rows.Close()
	for rows.Next() {
		var class, raw string
		if err := rows.Scan(&class, &raw); err != nil {
			return Prefs{}, false, false, fmt.Errorf("read table layout %s: %w", t.ID, err)
		}
		got, err := Parse(t, []byte(raw))
		if err != nil {
			continue // no longer fits the register: the default applies
		}
		stored = true
		if class == string(w) {
			p, ok = got, true
		}
	}
	if err := rows.Err(); err != nil {
		return Prefs{}, false, false, fmt.Errorf("read table layout %s: %w", t.ID, err)
	}
	return p, ok, stored, nil
}

// Put stores p as the user's layout of table in class w, replacing any
// earlier one. p is checked against the register again before writing.
func (s *Store) Put(ctx context.Context, user, table string, w WidthClass, p Prefs) error {
	if err := checkUser(user); err != nil {
		return err
	}
	if _, err := ParseWidthClass(string(w)); err != nil {
		return err
	}
	t, err := Register(table)
	if err != nil {
		return err
	}
	b, err := Marshal(p)
	if err != nil {
		return err
	}
	if _, err := Parse(t, b); err != nil {
		return err
	}
	_, err = s.db.ExecContext(ctx,
		`INSERT INTO ui_table_prefs (user_name, table_id, width_class, prefs, updated_at) VALUES (?, ?, ?, ?, ?)
		 ON CONFLICT (user_name, table_id, width_class) DO UPDATE SET prefs = excluded.prefs, updated_at = excluded.updated_at`,
		user, t.ID, string(w), string(b), s.now().UTC().Format(time.RFC3339))
	if err != nil {
		return fmt.Errorf("store table layout %s: %w", t.ID, err)
	}
	return nil
}

// Delete removes the user's layout of table in class w, so the default
// applies again. Deleting a layout that does not exist is not an error.
func (s *Store) Delete(ctx context.Context, user, table string, w WidthClass) error {
	if err := checkUser(user); err != nil {
		return err
	}
	if _, err := ParseWidthClass(string(w)); err != nil {
		return err
	}
	t, err := Register(table)
	if err != nil {
		return err
	}
	if _, err := s.db.ExecContext(ctx,
		`DELETE FROM ui_table_prefs WHERE user_name = ? AND table_id = ? AND width_class = ?`,
		user, t.ID, string(w)); err != nil {
		return fmt.Errorf("delete table layout %s: %w", t.ID, err)
	}
	return nil
}

// Layouts returns the resolved layouts of every registered table for
// which the user has a valid layout in class w, for the stylesheet.
func (s *Store) Layouts(ctx context.Context, user string, w WidthClass) ([]Layout, error) {
	if err := checkUser(user); err != nil {
		return nil, err
	}
	rows, err := s.db.QueryContext(ctx,
		`SELECT table_id, prefs FROM ui_table_prefs WHERE user_name = ? AND width_class = ? ORDER BY table_id`,
		user, string(w))
	if err != nil {
		return nil, fmt.Errorf("list table layouts: %w", err)
	}
	defer rows.Close()
	var out []Layout
	for rows.Next() {
		var id, raw string
		if err := rows.Scan(&id, &raw); err != nil {
			return nil, fmt.Errorf("list table layouts: %w", err)
		}
		t, err := Register(id)
		if err != nil {
			continue // a table that is no longer registered
		}
		p, err := Parse(t, []byte(raw))
		if err != nil {
			continue
		}
		out = append(out, Resolve(t, p))
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("list table layouts: %w", err)
	}
	return out, nil
}
