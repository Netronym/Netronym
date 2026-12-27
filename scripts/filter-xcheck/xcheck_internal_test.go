// Netronym cross-check: runs AdGuard Home's own rule matching (DNSFilter.CheckHostRules) over a
// corpus and prints one line per query in the format of netronym-filter's xcheck example.
// scripts/filter-xcheck.sh copies this file into internal/filtering of an AdGuard Home checkout.

package filtering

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

	"github.com/AdguardTeam/urlfilter/rules"
	"github.com/miekg/dns"
)

func TestNetronymXcheck(t *testing.T) {
	dir := os.Getenv("XCHECK_DIR")
	if dir == "" {
		t.Skip("XCHECK_DIR not set")
	}
	read := func(name string) []byte {
		b, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	d, setts := newForTest(t, nil, nil)
	err := d.initFiltering(
		context.Background(),
		[]Filter{{ID: 100, Data: read("allow.txt")}},
		[]Filter{{ID: 1, Data: read("block.txt")}},
	)
	if err != nil {
		t.Fatal(err)
	}
	out, err := os.Create(os.Getenv("XCHECK_OUT"))
	if err != nil {
		t.Fatal(err)
	}
	defer out.Close()

	sc := bufio.NewScanner(strings.NewReader(string(read("queries.txt"))))
	for sc.Scan() {
		line := sc.Text()
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		f := strings.Split(line, "|")
		s := *setts
		s.ClientIP = netip.Addr{}
		if f[2] != "-" {
			s.ClientIP = netip.MustParseAddr(f[2])
		}
		s.ClientName = ""
		if f[3] != "-" {
			s.ClientName = f[3]
		}
		s.ClientTags = nil
		if f[4] != "-" {
			s.ClientTags = strings.Split(f[4], ",")
		}
		qtype := dns.StringToType[f[1]]
		res, err := d.CheckHostRules(f[0], qtype, &s)
		if err != nil {
			t.Fatal(err)
		}
		fmt.Fprintln(out, format(f[0], f[1], res))
	}
}

func format(host, qtype string, res Result) string {
	reason := map[Reason]string{
		NotFilteredNotFound:  "NotFiltered",
		NotFilteredAllowList: "AllowList",
		FilteredBlockList:    "BlockList",
		RewrittenRule:        "RewrittenRule",
	}[res.Reason]
	if reason == "" {
		reason = res.Reason.String()
	}
	var rs []string
	for _, r := range res.Rules {
		s := fmt.Sprintf("%d:%s", r.FilterListID, r.Text)
		if r.IP.IsValid() {
			s += "@" + r.IP.String()
		}
		rs = append(rs, s)
	}
	rewrite := "-"
	if rw := res.DNSRewriteResult; rw != nil {
		var recs []string
		for t, vals := range rw.Response {
			for _, v := range vals {
				recs = append(recs, dns.TypeToString[t]+" "+value(v))
			}
		}
		slices.Sort(recs)
		rewrite = dns.RcodeToString[rw.RCode] + " [" + strings.Join(recs, "; ") + "]"
	}
	cname := "-"
	if res.CanonName != "" {
		cname = res.CanonName
	}
	return fmt.Sprintf("%s %s => %s | %s | cname=%s | rewrite=%s", host, qtype, reason, strings.Join(rs, " ;; "), cname, rewrite)
}

func value(v rules.RRValue) string {
	norm := func(s string) string { return strings.ToLower(strings.TrimSuffix(s, ".")) }
	switch v := v.(type) {
	case netip.Addr:
		return v.String()
	case string:
		return v
	case *rules.DNSMX:
		return fmt.Sprintf("%d %s", v.Preference, norm(v.Exchange))
	case *rules.DNSSRV:
		return fmt.Sprintf("%d %d %d %s", v.Priority, v.Weight, v.Port, norm(v.Target))
	case *rules.DNSSVCB:
		return fmt.Sprintf("%d %s", v.Priority, norm(v.Target))
	case nil:
		return "<none>"
	default:
		return fmt.Sprintf("%v", v)
	}
}
