package commands_test

import (
	"fmt"
	"testing"
	"time"

	"go.laravel.com/db"

	"github.com/sopheaksem9999/sp-jwt-go/internal/testapp"
	"github.com/sopheaksem9999/sp-jwt-go/modules/devices"
)

func seedDevices(t *testing.T, a *testapp.DBApp, n int, lastSeenDaysAgo int) []string {
	t.Helper()
	var ids []string
	for i := 0; i < n; i++ {
		r, err := a.Devices(t).Register(a.Context(), devices.Registration{Platform: "web", Name: fmt.Sprint("d", i)})
		if err != nil {
			t.Fatal(err)
		}
		seen := time.Now().UTC().AddDate(0, 0, -lastSeenDaysAgo).Format("2006-01-02 15:04:05")
		if _, err := db.Table("sp_jwt_devices").WhereEq("public_id", r.Device.PublicID).Update(a.Context(), db.Values{"last_seen_at": seen}); err != nil {
			t.Fatal(err)
		}
		ids = append(ids, r.Device.PublicID)
	}
	return ids
}

func count(t *testing.T, a *testapp.DBApp) int {
	t.Helper()
	n, err := db.Table("sp_jwt_devices").Count(a.Context())
	if err != nil {
		t.Fatal(err)
	}
	return n
}

func TestPruneDevicesDryRunReportsAndDeletesNothing(t *testing.T) {
	a := testapp.NewDB(t, testapp.SQLite, map[string]string{"SP_JWT_DEVICES_ENABLED": "true"})
	seedDevices(t, a, 3, 200)
	seedDevices(t, a, 2, 1)
	a.Command("sp-jwt:prune-devices --dry-run").AssertSuccessful().AssertOutputContains("Would prune 3 devices.")
	if count(t, a) != 5 {
		t.Fatal("a dry run deleted rows")
	}
}

func TestPruneDevicesRemovesTheInactiveInChunksUnderBothNames(t *testing.T) {
	for _, name := range []string{"sp-jwt:prune-devices", "sp-jwt-auth:prune-devices"} {
		a := testapp.NewDB(t, testapp.SQLite, map[string]string{"SP_JWT_DEVICES_ENABLED": "true"})
		seedDevices(t, a, 5, 200)
		keep := seedDevices(t, a, 1, 1)
		a.Command(name + " --chunk=2").AssertSuccessful().AssertOutputContains("Pruned 5 devices.")
		left, _ := db.Table("sp_jwt_devices").Pluck[string](a.Context(), "public_id")
		if len(left) != 1 || left[0] != keep[0] {
			t.Fatalf("%s left %v, want %v", name, left, keep)
		}
		a.Command(name).AssertSuccessful().AssertOutputContains("Pruned 0 devices.")
	}
}

func TestPruneDevicesHonoursTheInactiveDaysOptionAndTheConfiguredDefault(t *testing.T) {
	a := testapp.NewDB(t, testapp.SQLite, map[string]string{"SP_JWT_DEVICES_ENABLED": "true"})
	seedDevices(t, a, 2, 40)
	a.Command("sp-jwt:prune-devices --dry-run").AssertSuccessful().AssertOutputContains("Would prune 0 devices.") // default 180
	a.Command("sp-jwt:prune-devices --dry-run --inactive-days=30").AssertSuccessful().AssertOutputContains("Would prune 2 devices.")
	// like PHP's max(1, (int) value): 0 and text mean one day
	a.Command("sp-jwt:prune-devices --dry-run --inactive-days=0").AssertSuccessful().AssertOutputContains("Would prune 2 devices.")
	a.Command("sp-jwt:prune-devices --dry-run --inactive-days=abc").AssertSuccessful().AssertOutputContains("Would prune 2 devices.")
	// a chunk of 0 or less is one
	a.Command("sp-jwt:prune-devices --chunk=0 --inactive-days=30").AssertSuccessful().AssertOutputContains("Pruned 2 devices.")

	b := testapp.NewDB(t, testapp.SQLite, map[string]string{"SP_JWT_DEVICES_ENABLED": "true", "SP_JWT_DEVICES_PRUNE_INACTIVE_DAYS": "30"})
	seedDevices(t, b, 2, 40)
	b.Command("sp-jwt:prune-devices --dry-run").AssertSuccessful().AssertOutputContains("Would prune 2 devices.")
}

func TestPruneDevicesWorksWhenTheModuleIsOffAsPHPsCommandDoes(t *testing.T) {
	a := testapp.NewDB(t, testapp.SQLite, nil)
	a.Command("sp-jwt:prune-devices").AssertSuccessful().AssertOutputContains("Pruned 0 devices.")
}
