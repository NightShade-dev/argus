package main

import (
	"context"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/devitex-soft/argus/collector/internal/asn"
	"github.com/devitex-soft/argus/collector/internal/reputation"
)

func repDuration(key string, fallback string) (time.Duration, error) {
	raw := env(key, fallback)
	d, err := time.ParseDuration(raw)
	if err != nil || d < time.Second {
		return 0, fmt.Errorf("%s: ожидается длительность не меньше 1s", key)
	}
	return d, nil
}

func openReputation(ctx context.Context) (*reputation.DB, error) {
	path := strings.TrimSpace(os.Getenv("IP_REPUTATION_FILE"))
	if path == "" {
		return nil, nil
	}
	maxAge, err := repDuration("IP_REPUTATION_MAX_AGE", "72h")
	if err != nil {
		return nil, err
	}
	every, err := repDuration("IP_REPUTATION_RELOAD", "1m")
	if err != nil {
		return nil, err
	}
	return reputation.Open(ctx, path, maxAge, every), nil
}

func reputationCheck(args []string) int {
	drop := len(args) >= 2 && args[1] == "--drop"
	compare := drop && len(args) == 4 && args[2] == "--current"
	if len(args) != 1 && !(len(args) == 2 && drop) && !compare {
		fmt.Fprintln(os.Stderr, "usage: collector reputation-check FILE [--drop [--current FILE|-]]")
		return 2
	}
	maxAge, err := repDuration("IP_REPUTATION_MAX_AGE", "72h")
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 2
	}
	now := time.Now()
	table, _, err := reputation.LoadFile(args[0], now, maxAge)
	if err != nil {
		fmt.Fprintln(os.Stderr, "reputation-check:", err)
		return 1
	}
	if (drop && table.Source() != "drop") || !table.Fresh(now) {
		fmt.Fprintln(os.Stderr, "reputation-check: просроченный файл или неверный источник")
		return 1
	}
	if compare {
		var old *reputation.Table
		if args[3] == "-" {
			// DROP trailers, not the stream's mtime, carry the publication times.
			old, err = reputation.Parse(os.Stdin, time.Time{}, now, maxAge)
		} else {
			old, _, err = reputation.LoadFile(args[3], now, maxAge)
		}
		if err != nil {
			fmt.Fprintln(os.Stderr, "reputation-check: не удалось проверить предыдущий файл:", err)
			return 1
		}
		if old.Source() != "drop" || table.OlderDROPThan(old) {
			fmt.Fprintln(os.Stderr, "reputation-check: не заменяю другой источник или более свежий список DROP")
			return 1
		}
	}
	fmt.Println(table.Rows())
	return 0
}

// Optional local snapshots have their own status. Degraded enrichment must
// not trigger a restart loop or stop collection of unclassified events.
type networkStatus struct{ asn, reputation string }

func networkHealth(a *asn.DB, db *reputation.DB, now time.Time) networkStatus {
	result := networkStatus{"disabled", "disabled"}
	if a != nil {
		result.asn = "missing"
		if a.Table() != nil {
			result.asn = "ready"
		}
	}
	if db != nil {
		result.reputation = "missing"
		if t := db.Table(); t != nil {
			result.reputation = "ready"
			if !t.Fresh(now) {
				result.reputation = "stale"
			}
		}
	}
	return result
}

// Only fixed values are public. No source paths, addresses or range counts.
func (s networkStatus) prometheus() string {
	return fmt.Sprintf("argus_collector_ip_context_info{database=%q,status=%q} 1\n"+
		"argus_collector_ip_context_info{database=%q,status=%q} 1\n", "asn", s.asn, "reputation", s.reputation)
}
