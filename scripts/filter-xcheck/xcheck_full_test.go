// Netronym cross-check of the whole decision: runs AdGuard Home's DNSFilter.CheckHost (rewrite
// table, hosts file, rules, blocked services, safe search) over a corpus and prints one line per
// query in the format of netronym-filter's `xcheck --full`. scripts/filter-xcheck.sh copies this
// file into internal/filtering of an AdGuard Home checkout.

package filtering_test

import (
	"bufio"
	"context"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"testing/fstest"
	"time"

	"github.com/AdguardTeam/AdGuardHome/internal/aghnet"
	"github.com/AdguardTeam/AdGuardHome/internal/aghtest"
	"github.com/AdguardTeam/AdGuardHome/internal/filtering"
	"github.com/AdguardTeam/AdGuardHome/internal/filtering/safesearch"
	"github.com/AdguardTeam/golibs/logutil/slogutil"
	"github.com/miekg/dns"
)

func TestNetronymXcheckFull(t *testing.T) {
	dir := os.Getenv("XCHECK_FULL_DIR")
	if dir == "" {
		t.Skip("XCHECK_FULL_DIR not set")
	}
	read := func(name string) []byte {
		b, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	lines := func(name string) (out []string) {
		for _, l := range strings.Split(string(read(name)), "\n") {
			if l = strings.TrimSpace(l); l != "" && !strings.HasPrefix(l, "#") {
				out = append(out, l)
			}
		}
		return out
	}
	ctx := context.Background()
	logger := slogutil.NewDiscardLogger()
	filtering.InitModule(ctx, logger)

	watcher := aghtest.NewFSWatcher()
	watcher.OnEvents = func() (e <-chan struct{}) { return nil }
	watcher.OnAdd = func(name string) (err error) { return nil }
	watcher.OnShutdown = func(_ context.Context) (err error) { return nil }
	files := fstest.MapFS{"hosts": &fstest.MapFile{Data: read("hosts.txt")}}
	hc, err := aghnet.NewHostsContainer(ctx, logger, files, watcher, "hosts")
	if err != nil {
		t.Fatal(err)
	}

	var rws []*filtering.LegacyRewrite
	for _, l := range lines("rewrites.txt") {
		f := strings.Fields(l)
		rws = append(rws, &filtering.LegacyRewrite{Domain: f[0], Answer: f[1], Enabled: true})
	}

	ss, err := safesearch.NewDefault(ctx, &safesearch.DefaultConfig{
		Logger: logger,
		ServicesConfig: &filtering.SafeSearchConfig{
			Enabled: true, Bing: true, DuckDuckGo: true, Ecosia: true, Google: true,
			Pixabay: true, Yandex: true, YouTube: true,
		},
		CacheSize: 1000,
		CacheTTL:  time.Minute,
	})
	if err != nil {
		t.Fatal(err)
	}

	d, err := filtering.New(&filtering.Config{
		Logger:          logger,
		EtcHosts:        hc,
		Rewrites:        rws,
		RewritesEnabled: true,
		SafeSearch:      ss,
	}, []filtering.Filter{{ID: 1, Data: read("block.txt")}})
	if err != nil {
		t.Fatal(err)
	}
	setts := &filtering.Settings{ProtectionEnabled: true, FilteringEnabled: true, SafeSearchEnabled: true}
	d.ApplyBlockedServicesList(setts, lines("services.txt"))

	out, err := os.Create(os.Getenv("XCHECK_OUT"))
	if err != nil {
		t.Fatal(err)
	}
	defer out.Close()
	sc := bufio.NewScanner(strings.NewReader(strings.Join(lines("queries.txt"), "\n")))
	for sc.Scan() {
		f := strings.Fields(sc.Text())
		res, err := d.CheckHost(f[0], dns.StringToType[f[1]], setts)
		if err != nil {
			t.Fatal(err)
		}
		fmt.Fprintln(out, formatFull(f[0], f[1], res))
	}
}

func formatFull(host, qtype string, res filtering.Result) string {
	reason := map[string]string{
		"NotFilteredNotFound":    "NotFiltered",
		"NotFilteredWhiteList":   "AllowList",
		"FilteredBlackList":      "BlockList",
		"Rewrite":                "Rewritten",
		"RewriteEtcHosts":        "RewrittenHosts",
		"RewriteRule":            "RewrittenRule",
		"FilteredBlockedService": "BlockedService",
		"FilteredSafeSearch":     "SafeSearch",
	}[res.Reason.String()]
	var answers []string
	for _, ip := range res.IPList {
		answers = append(answers, ip.String())
	}
	if reason == "SafeSearch" {
		for _, r := range res.Rules {
			if r.IP.IsValid() {
				answers = append(answers, r.IP.String())
			}
		}
	}
	if rw := res.DNSRewriteResult; rw != nil {
		for _, vals := range [][]any{rw.Response[dns.StringToType[qtype]]} {
			for _, v := range vals {
				switch v := v.(type) {
				case netip.Addr:
					answers = append(answers, v.String())
				case string:
					answers = append(answers, strings.TrimSuffix(v, "."))
				default:
					answers = append(answers, fmt.Sprint(v))
				}
			}
		}
	}
	slices.Sort(answers)
	cname, service := "-", "-"
	if res.CanonName != "" {
		cname = res.CanonName
	}
	if res.ServiceName != "" {
		service = res.ServiceName
	}
	return fmt.Sprintf("%s %s => %s | cname=%s | answers=[%s] | service=%s",
		host, qtype, reason, cname, strings.Join(answers, " "), service)
}
