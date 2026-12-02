// SPDX-License-Identifier: AGPL-3.0-or-later

package panapi

import (
	"errors"
	"reflect"
	"strings"
	"testing"
)

// fixtureContainer cuts one object container (at the fixture's container
// indentation) out of objects.xml.
func fixtureContainer(t *testing.T, name string) string {
	t.Helper()
	s := string(readFixture(t, "objects.xml"))
	open, closing := "\n        <"+name+">", "\n        </"+name+">"
	i := strings.Index(s, open)
	j := strings.Index(s, closing)
	if i < 0 || j < i {
		t.Fatalf("fixture has no %s container", name)
	}
	return s[i : j+len(closing)]
}

// objectParts is objects.xml as one subtree read per object container, in
// the reply form of a subtree read (<result><X>).
func objectParts(t *testing.T) [][]byte {
	t.Helper()
	var parts [][]byte
	for _, c := range []string{"address", "address-group", "service", "service-group", "tag"} {
		parts = append(parts, wrapResult(fixtureContainer(t, c)))
	}
	return parts
}

// TestParseObjectsPartsEqualsWholeVsysRead: the objects read from one
// subtree response per container equal those read from the whole vsys.
func TestParseObjectsPartsEqualsWholeVsysRead(t *testing.T) {
	want, err := ParseObjects(readFixture(t, "objects.xml"))
	if err != nil {
		t.Fatal(err)
	}
	got, err := ParseObjectsParts(objectParts(t)...)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("parts:\n%+v\nwhole vsys:\n%+v", got, want)
	}
	if len(ObjectSubtrees) != MaxObjectParts {
		t.Fatalf("ObjectSubtrees has %d entries, MaxObjectParts %d", len(ObjectSubtrees), MaxObjectParts)
	}
}

// TestParseObjectsPartsRefusals: no or too many responses, a container in
// two responses, and a bad response are refused; an incomplete response
// makes the result incomplete; an empty result is a complete empty part.
func TestParseObjectsPartsRefusals(t *testing.T) {
	parts := objectParts(t)
	if _, err := ParseObjectsParts(); !errors.Is(err, ErrInvalidConfig) {
		t.Errorf("no parts: %v", err)
	}
	if _, err := ParseObjectsParts(append(parts, wrapResult(""))...); !errors.Is(err, ErrInvalidConfig) {
		t.Errorf("six parts: %v", err)
	}
	if _, err := ParseObjectsParts(parts[0], parts[1], parts[0]); !errors.Is(err, ErrInvalidConfig) {
		t.Errorf("address container twice: %v", err)
	}
	if _, err := ParseObjectsParts(parts[0], []byte(`<response status="error" code="7"/>`)); err == nil {
		t.Error("error response accepted")
	}
	if _, err := ParseObjectsParts(parts[0], []byte(`<response status="success"><result>`)); !errors.Is(err, ErrMalformedResponse) {
		t.Errorf("malformed part: %v", err)
	}
	// a vsys read is still accepted as a part, but only vsys1
	if _, err := ParseObjectsParts(objectsBody(`<tag><entry name="t"/></tag>`)); err != nil {
		t.Errorf("vsys1 part: %v", err)
	}
	if _, err := ParseObjectsParts(wrapResult(`<vsys><entry name="vsys2"><tag/></entry></vsys>`)); !errors.Is(err, ErrInvalidConfig) {
		t.Errorf("vsys2 part: %v", err)
	}
	got, err := ParseObjectsParts(parts[0], wrapResult(`<unknown-subtree/>`))
	if err != nil {
		t.Fatal(err)
	}
	if !got.Incomplete {
		t.Error("a part with only foreign content must make the result incomplete")
	}
	got, err = ParseObjectsParts(parts[0], wrapResult(""))
	if err != nil || got.Incomplete || len(got.Tags) != 0 || len(got.Addresses) == 0 {
		t.Errorf("empty part: %+v, %v", got, err)
	}
}

// TestObjectSubtreeRequestsAreVsys1Containers: every object request reads
// one vsys1 container, never the whole /vsys.
func TestObjectSubtreeRequestsAreVsys1Containers(t *testing.T) {
	want := []string{"/address", "/address-group", "/service", "/service-group", "/tag"}
	for i, s := range ObjectSubtrees {
		r, err := RunningConfigRequest(s)
		if err != nil {
			t.Fatal(err)
		}
		if r.xpath != xpathVsys+want[i] || r.maxBytes != MaxConfigResponseBytes {
			t.Errorf("subtree %d: xpath %q, cap %d", s, r.xpath, r.maxBytes)
		}
	}
}
