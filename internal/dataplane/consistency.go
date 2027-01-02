package dataplane

import (
	"encoding/hex"
	"errors"
	"strconv"
	"strings"

	"github.com/akam1o/arca-firewall/internal/config"
)

// Consistency is a barrier-protected snapshot. NAT and IPS report the
// busiest allocation domain, since an average could mask exhaustion.
type Consistency struct {
	Generation                                uint64
	Matches                                   bool
	IndexErrors, NATErrors, IPSErrors, Claims uint32
	Sessions, NAT, Buffers, Queue             Usage
}

type Usage struct{ Used, Limit uint32 }

func (d *VPPDataPlane) Consistency(cfg config.Config) (Consistency, error) {
	raw, err := d.probe(d.VppctlPath, "arca-fw", "show", "consistency")
	bad := errors.New("VPP consistency snapshot unavailable")
	f := strings.Fields(string(raw))
	if err != nil || len(f) != 15 || f[0] != "CONSISTENCY" {
		return Consistency{}, bad
	}
	gen, err := strconv.ParseUint(f[1], 10, 64)
	if err != nil {
		return Consistency{}, bad
	}
	if digest, err := hex.DecodeString(f[2]); err != nil || len(digest) != 32 {
		return Consistency{}, bad
	}
	c := Consistency{Generation: gen, Matches: gen != 0 && fingerprint(d.desiredVPP(cfg)) == f[2]}
	fields := []*uint32{&c.IndexErrors, &c.NATErrors, &c.IPSErrors, &c.Claims,
		&c.Sessions.Used, &c.Sessions.Limit, &c.NAT.Used, &c.NAT.Limit,
		&c.Buffers.Used, &c.Buffers.Limit, &c.Queue.Used, &c.Queue.Limit}
	for i, p := range fields {
		n, err := strconv.ParseUint(f[i+3], 10, 32)
		if err != nil {
			return Consistency{}, bad
		}
		*p = uint32(n)
	}
	if c.Sessions.Limit == 0 || c.NAT.Limit == 0 || c.Buffers.Limit == 0 || c.Queue.Limit == 0 {
		return Consistency{}, bad
	}
	return c, nil
}
