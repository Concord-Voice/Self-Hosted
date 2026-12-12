package dbroles

import "testing"

func TestRuntimeRoleNames_SelfHostDatabase(t *testing.T) {
	group, login := RuntimeRoleNames("concord")
	if group != "concord_rt_5b0ffbd3218541ee7a1587fcc6de565a" {
		t.Fatalf("group = %q", group)
	}
	if login != "concord_app_5b0ffbd3218541ee7a1587fcc6de565a" {
		t.Fatalf("login = %q", login)
	}
	if g2, _ := RuntimeRoleNames("concord_test"); g2 == group {
		t.Fatal("names must differ per database")
	}
}
