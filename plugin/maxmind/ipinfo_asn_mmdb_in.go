package maxmind

import (
	"encoding/json"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"strings"

	"github.com/Loyalsoldier/geoip/lib"
	"github.com/oschwald/maxminddb-golang"
	"go4.org/netipx"
)

const (
	TypeIPInfoASNMMDB = "ipinfoASNMMDB"
	DescIPInfoASNMMDB = "Convert IPInfo ASN mmdb database to other formats"
)

var defaultIPInfoASNMMDBFile = filepath.Join("./", "ipinfo", "ipinfo_lite.mmdb")

func init() {
	lib.RegisterInputConfigCreator(TypeIPInfoASNMMDB, func(action lib.Action, data json.RawMessage) (lib.InputConverter, error) {
		return newIPInfoASNMMDB(action, data)
	})
	lib.RegisterInputConverter(TypeIPInfoASNMMDB, &IPInfoASNMMDB{
		Description: DescIPInfoASNMMDB,
	})
}

func newIPInfoASNMMDB(action lib.Action, data json.RawMessage) (lib.InputConverter, error) {
	var tmp struct {
		URI           string              `json:"uri"`
		Want          map[string][]string `json:"wantedList"`
		OnlyCountries []string            `json:"onlyCountries"`
		OnlyIPType    lib.IPType          `json:"onlyIPType"`
	}

	if len(data) > 0 {
		if err := json.Unmarshal(data, &tmp); err != nil {
			return nil, err
		}
	}

	if tmp.URI == "" {
		tmp.URI = defaultIPInfoASNMMDBFile
	}

	wantList := make(map[string][]string)
	prefixBuilders := make(map[string]*netipx.IPSetBuilder)
	addSelector := func(list, raw string) error {
		if prefix, ok := parseIPInfoSelectorPrefix(raw); ok {
			builder, found := prefixBuilders[list]
			if !found {
				builder = new(netipx.IPSetBuilder)
				prefixBuilders[list] = builder
			}
			builder.AddPrefix(prefix)
			return nil
		}
		entry := normalizeIPInfoASN(raw)
		if entry == "" {
			return nil
		}
		for _, r := range entry {
			if r < '0' || r > '9' {
				return fmt.Errorf("invalid ASN or CIDR %q for list %q", raw, list)
			}
		}
		wantList[entry] = append(wantList[entry], list)
		return nil
	}

	for list, asnList := range tmp.Want {
		list = strings.ToUpper(strings.TrimSpace(list))
		if list == "" {
			continue
		}

		for _, raw := range asnList {
			raw = strings.TrimSpace(raw)
			if raw == "" {
				continue
			}

			var sources []string
			switch {
			case isURL(raw):
				fetched, err := fetchASNs(raw)
				if err != nil {
					return nil, fmt.Errorf("fetch ASN source %q for list %q: %w", raw, list, err)
				}
				if len(fetched) == 0 {
					return nil, fmt.Errorf("ASN source %q for list %q returned no entries", raw, list)
				}
				sources = fetched

			case isRIRCountryPattern(raw):
				parts := strings.SplitN(raw, ":", 2)
				fetched, err := fetchASNFromRIR(parts[0], parts[1])
				if err != nil {
					return nil, fmt.Errorf("fetch ASN source %q for list %q: %w", raw, list, err)
				}
				if len(fetched) == 0 {
					return nil, fmt.Errorf("ASN source %q for list %q returned no entries", raw, list)
				}
				sources = fetched

			case isLocalSelectorFile(raw):
				content, err := os.ReadFile(raw)
				if err != nil {
					return nil, fmt.Errorf("read selector file %q for list %q: %w", raw, list, err)
				}
				sources = selectorLines(string(content))
				if len(sources) == 0 {
					return nil, fmt.Errorf("selector file %q for list %q has no entries", raw, list)
				}

			default:
				sources = []string{raw}
			}

			for _, source := range sources {
				if err := addSelector(list, source); err != nil {
					return nil, err
				}
			}
		}
	}

	wantPrefix := make(map[string]*netipx.IPSet, len(prefixBuilders))
	for list, builder := range prefixBuilders {
		set, err := builder.IPSet()
		if err != nil {
			return nil, fmt.Errorf("build CIDR selectors for list %q: %w", list, err)
		}
		wantPrefix[list] = set
	}

	if len(wantList) == 0 && len(wantPrefix) == 0 {
		return nil, fmt.Errorf("❌ [type %s | action %s] wantedList must be specified in config", TypeIPInfoASNMMDB, action)
	}

	onlyCountries := make(map[string]bool, len(tmp.OnlyCountries))
	for _, code := range tmp.OnlyCountries {
		code = strings.ToUpper(strings.TrimSpace(code))
		if code == "" {
			continue
		}
		if len(code) != 2 {
			return nil, fmt.Errorf("❌ [type %s | action %s] invalid country code %q in onlyCountries", TypeIPInfoASNMMDB, action, code)
		}
		onlyCountries[code] = true
	}

	return &IPInfoASNMMDB{
		Type:          TypeIPInfoASNMMDB,
		Action:        action,
		Description:   DescIPInfoASNMMDB,
		URI:           tmp.URI,
		Want:          wantList,
		WantPrefix:    wantPrefix,
		OnlyCountries: onlyCountries,
		OnlyIPType:    tmp.OnlyIPType,
	}, nil
}

type IPInfoASNMMDB struct {
	Type        string
	Action      lib.Action
	Description string
	URI         string
	// Want maps a normalized ASN (digits only) to the lists it belongs to.
	Want map[string][]string
	// WantPrefix holds, per list, the address space selected by CIDR
	// entries (for example a provider's registered blocks), whatever ASN
	// announces it.
	WantPrefix map[string]*netipx.IPSet
	// OnlyCountries keeps only networks whose IPinfo country_code is listed.
	OnlyCountries map[string]bool
	OnlyIPType    lib.IPType
}

func (i *IPInfoASNMMDB) GetType() string {
	return i.Type
}

func (i *IPInfoASNMMDB) GetAction() lib.Action {
	return i.Action
}

func (i *IPInfoASNMMDB) GetDescription() string {
	return i.Description
}

func (i *IPInfoASNMMDB) Input(container lib.Container) (lib.Container, error) {
	var content []byte
	var err error
	switch {
	case strings.HasPrefix(strings.ToLower(i.URI), "http://"), strings.HasPrefix(strings.ToLower(i.URI), "https://"):
		content, err = lib.GetRemoteURLContent(i.URI)
	default:
		content, err = os.ReadFile(i.URI)
	}
	if err != nil {
		return nil, err
	}

	entries := make(map[string]*lib.Entry)
	if err := i.generateEntries(content, entries); err != nil {
		return nil, err
	}

	if len(entries) == 0 {
		return nil, fmt.Errorf("❌ [type %s | action %s] no entry is generated", i.Type, i.Action)
	}

	var ignoreIPType lib.IgnoreIPOption
	switch i.OnlyIPType {
	case lib.IPv4:
		ignoreIPType = lib.IgnoreIPv6
	case lib.IPv6:
		ignoreIPType = lib.IgnoreIPv4
	}

	for _, entry := range entries {
		switch i.Action {
		case lib.ActionAdd:
			if err := container.Add(entry, ignoreIPType); err != nil {
				return nil, err
			}
		case lib.ActionRemove:
			if err := container.Remove(entry, lib.CaseRemovePrefix, ignoreIPType); err != nil {
				return nil, err
			}
		default:
			return nil, lib.ErrUnknownAction
		}
	}

	return container, nil
}

func (i *IPInfoASNMMDB) generateEntries(content []byte, entries map[string]*lib.Entry) error {
	db, err := maxminddb.FromBytes(content)
	if err != nil {
		return err
	}
	defer db.Close()

	add := func(listName string, prefix netip.Prefix, ipType lib.IPType) error {
		normalized, err := normalizeIPInfoPrefix(prefix, ipType)
		if err != nil {
			return err
		}
		entry, got := entries[listName]
		if !got {
			entry = lib.NewEntry(listName)
			entries[listName] = entry
		}
		return entry.AddPrefix(normalized)
	}

	networks := db.Networks(maxminddb.SkipAliasedNetworks)
	for networks.Next() {
		record := struct {
			ASN         string `maxminddb:"asn"`
			CountryCode string `maxminddb:"country_code"`
		}{}

		subnet, err := networks.Network(&record)
		if err != nil {
			return err
		}
		if subnet == nil {
			continue
		}

		if len(i.OnlyCountries) > 0 && !i.OnlyCountries[strings.ToUpper(strings.TrimSpace(record.CountryCode))] {
			continue
		}

		asnLists := i.Want[normalizeIPInfoASN(record.ASN)]
		if len(asnLists) == 0 && len(i.WantPrefix) == 0 {
			continue
		}

		prefix, ipType, err := prefixFromStdIPNet(subnet)
		if err != nil {
			return err
		}

		for _, listName := range asnLists {
			if err := add(listName, prefix, ipType); err != nil {
				return err
			}
		}

		for listName, selected := range i.WantPrefix {
			if !selected.OverlapsPrefix(prefix) {
				continue
			}
			if selected.ContainsPrefix(prefix) {
				if err := add(listName, prefix, ipType); err != nil {
					return err
				}
				continue
			}

			// The MMDB network is wider than the selected blocks: keep only
			// the part that lies inside them.
			var builder netipx.IPSetBuilder
			builder.AddPrefix(prefix)
			builder.Intersect(selected)
			part, err := builder.IPSet()
			if err != nil {
				return err
			}
			for _, p := range part.Prefixes() {
				if err := add(listName, p, ipType); err != nil {
					return err
				}
			}
		}
	}

	return networks.Err()
}

// parseIPInfoSelectorPrefix reports whether raw is a CIDR or a single IP
// address, and returns it as a masked prefix.
func parseIPInfoSelectorPrefix(raw string) (netip.Prefix, bool) {
	raw = strings.TrimSpace(raw)
	if strings.Contains(raw, "/") {
		prefix, err := netip.ParsePrefix(raw)
		if err != nil {
			return netip.Prefix{}, false
		}
		if prefix.Addr().Is4In6() {
			prefix = netip.PrefixFrom(prefix.Addr().Unmap(), prefix.Bits()-96)
		}
		return prefix.Masked(), prefix.IsValid()
	}
	addr, err := netip.ParseAddr(raw)
	if err != nil {
		return netip.Prefix{}, false
	}
	addr = addr.Unmap()
	return netip.PrefixFrom(addr, addr.BitLen()), true
}

// isLocalSelectorFile reports whether a wantedList entry names a local file
// of selectors (one ASN or CIDR per line).
func isLocalSelectorFile(raw string) bool {
	return strings.HasPrefix(raw, "./") || strings.HasPrefix(raw, "../") || filepath.IsAbs(raw)
}

// selectorLines returns the non-empty lines of a selector file, with "#"
// comments removed.
func selectorLines(content string) []string {
	var lines []string
	for _, line := range strings.Split(content, "\n") {
		if idx := strings.Index(line, "#"); idx >= 0 {
			line = line[:idx]
		}
		if line = strings.TrimSpace(line); line != "" {
			lines = append(lines, line)
		}
	}
	return lines
}

func normalizeIPInfoASN(raw string) string {
	entry := strings.ToLower(strings.TrimSpace(raw))
	entry = strings.TrimPrefix(entry, "as")
	return strings.TrimSpace(entry)
}
