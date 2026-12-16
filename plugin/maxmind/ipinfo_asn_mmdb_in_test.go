package maxmind

import (
	"bytes"
	"encoding/json"
	"net"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"testing"

	"github.com/Loyalsoldier/geoip/lib"
	"github.com/maxmind/mmdbwriter"
	"github.com/maxmind/mmdbwriter/mmdbtype"
)

func writeTestIPInfoMMDB(t *testing.T, records map[string][2]string) string {
	t.Helper()

	writer, err := mmdbwriter.New(mmdbwriter.Options{
		DatabaseType:            "ipinfo_lite.mmdb",
		IPVersion:               6,
		RecordSize:              24,
		IncludeReservedNetworks: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	for cidr, rec := range records {
		_, network, err := net.ParseCIDR(cidr)
		if err != nil {
			t.Fatal(err)
		}
		data := mmdbtype.Map{"country_code": mmdbtype.String(rec[1])}
		if rec[0] != "" {
			data["asn"] = mmdbtype.String(rec[0])
		}
		if err := writer.Insert(network, data); err != nil {
			t.Fatal(err)
		}
	}

	var buf bytes.Buffer
	if _, err := writer.WriteTo(&buf); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "ipinfo_lite.mmdb")
	if err := os.WriteFile(path, buf.Bytes(), 0o644); err != nil {
		t.Fatal(err)
	}
	return path
}

func entryCIDRs(t *testing.T, container lib.Container, name string) []string {
	t.Helper()

	entry, found := container.GetEntry(name)
	if !found {
		t.Fatalf("list %s not found", name)
	}
	got, err := entry.MarshalText()
	if err != nil {
		t.Fatal(err)
	}
	sort.Strings(got)
	return got
}

func TestIPInfoASNMMDBCountryFilterAndCIDRSelectors(t *testing.T) {
	mmdbPath := writeTestIPInfoMMDB(t, map[string][2]string{
		"1.0.0.0/24":    {"AS100", "CN"}, // provider ASN in CN: kept
		"1.0.1.0/24":    {"AS100", "HK"}, // provider ASN outside CN: dropped
		"2.0.0.0/16":    {"AS200", "CN"}, // carrier network wider than the registered block
		"3.0.0.0/24":    {"", "CN"},      // registered block with no announcement
		"4.0.0.0/24":    {"AS300", "CN"}, // ASN from the selector file
		"5.0.0.0/24":    {"AS200", "CN"}, // carrier network outside every block: dropped
		"2001:db8::/32": {"AS100", "CN"},
		"2001:db9::/32": {"AS100", "SG"},
	})

	selectorFile := filepath.Join(t.TempDir(), "provider.txt")
	if err := os.WriteFile(selectorFile, []byte("# registered blocks\r\nAS300\r\n3.0.0.0/16 # unannounced\r\n\r\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	args, err := json.Marshal(map[string]any{
		"uri":           mmdbPath,
		"onlyCountries": []string{"cn"},
		"wantedList": map[string][]string{
			"cn-provider": {"AS100", "2.0.4.0/22", selectorFile},
		},
	})
	if err != nil {
		t.Fatal(err)
	}

	converter, err := newIPInfoASNMMDB(lib.ActionAdd, args)
	if err != nil {
		t.Fatal(err)
	}
	container, err := converter.Input(lib.NewContainer())
	if err != nil {
		t.Fatal(err)
	}

	got := entryCIDRs(t, container, "cn-provider")
	want := []string{
		"1.0.0.0/24",
		"2.0.4.0/22",
		"2001:db8::/32",
		"3.0.0.0/24",
		"4.0.0.0/24",
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("unexpected prefixes:\n got %v\nwant %v", got, want)
	}
}

func TestIPInfoASNMMDBWithoutCountryFilterKeepsEveryCountry(t *testing.T) {
	mmdbPath := writeTestIPInfoMMDB(t, map[string][2]string{
		"1.0.0.0/24": {"AS100", "CN"},
		"1.0.1.0/24": {"AS100", "HK"},
	})

	args, err := json.Marshal(map[string]any{
		"uri":        mmdbPath,
		"wantedList": map[string][]string{"provider": {"AS100"}},
	})
	if err != nil {
		t.Fatal(err)
	}

	converter, err := newIPInfoASNMMDB(lib.ActionAdd, args)
	if err != nil {
		t.Fatal(err)
	}
	container, err := converter.Input(lib.NewContainer())
	if err != nil {
		t.Fatal(err)
	}

	got := entryCIDRs(t, container, "provider")
	if want := []string{"1.0.0.0/23"}; !reflect.DeepEqual(got, want) {
		t.Fatalf("got %v, want %v", got, want)
	}
}

func TestIPInfoASNMMDBRejectsBadSelectors(t *testing.T) {
	tests := map[string]map[string]any{
		"not an ASN or CIDR": {
			"wantedList": map[string][]string{"x": {"AS12x"}},
		},
		"bad country code": {
			"onlyCountries": []string{"CHN"},
			"wantedList":    map[string][]string{"x": {"AS1"}},
		},
		"missing selector file": {
			"wantedList": map[string][]string{"x": {"./does-not-exist.txt"}},
		},
	}

	for name, raw := range tests {
		t.Run(name, func(t *testing.T) {
			args, err := json.Marshal(raw)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := newIPInfoASNMMDB(lib.ActionAdd, args); err == nil {
				t.Fatal("expected an error")
			}
		})
	}
}
