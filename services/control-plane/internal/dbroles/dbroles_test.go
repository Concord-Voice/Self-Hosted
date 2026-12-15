package dbroles

import "testing"

func TestRuntimeRoleNames_SelfHostDatabase(t *testing.T) {
	group, login := RuntimeRoleNames("concord")
	if group != "concord_rt_7a039460d488c46aab1a70265bf960d0" {
		t.Fatalf("group = %q", group)
	}
	if login != "concord_app_7a039460d488c46aab1a70265bf960d0" {
		t.Fatalf("login = %q", login)
	}
	if g2, _ := RuntimeRoleNames("concord_test"); g2 == group {
		t.Fatal("names must differ per database")
	}
}
