package dataplane

import (
	"bufio"
	"fmt"
	"net/netip"
	"strconv"
	"strings"
)

// SourceNATInterface is the address a new session gets from source-nat
// interface when it leaves through the interface. Address is "" while the
// interface has no IPv4 address, in which case the packet is dropped.
type SourceNATInterface struct {
	Interface string
	Zone      string
	Address   string
}

// SourceNATInterfaceStatus is what the VPP plugin reports about the rules
// that translate to the address of the output interface.
type SourceNATInterfaceStatus struct {
	Interfaces []SourceNATInterface
	// NoAddressDrops counts the packets dropped because the output
	// interface had no IPv4 address. They are also counted as NAT
	// translation failures.
	NoAddressDrops uint64
}

// SourceNATInterfaces queries vppctl arca-fw show nat-interface.
func (d *VPPDataPlane) SourceNATInterfaces() (SourceNATInterfaceStatus, error) {
	out, err := d.run(d.VppctlPath, "arca-fw", "show", "nat-interface")
	if err != nil {
		return SourceNATInterfaceStatus{}, err
	}
	st, ok := ParseVPPShowNATInterface(string(out))
	if !ok {
		return SourceNATInterfaceStatus{}, fmt.Errorf("missing NATIF_DROPS line from vpp arca-fw show nat-interface")
	}
	return st, nil
}

// ParseVPPShowNATInterface parses the NATIF and NATIF_DROPS lines of the
// plugin CLI. The NATIF_DROPS line ends the answer, so an answer without it
// is not one.
func ParseVPPShowNATInterface(output string) (SourceNATInterfaceStatus, bool) {
	var st SourceNATInterfaceStatus
	found := false
	sc := bufio.NewScanner(strings.NewReader(output))
	for sc.Scan() {
		fields := strings.Fields(sc.Text())
		switch {
		case len(fields) == 4 && fields[0] == "NATIF":
			row := SourceNATInterface{Interface: fields[1], Zone: fields[2]}
			if fields[3] != "-" {
				addr, err := netip.ParseAddr(fields[3])
				if err != nil || !addr.Is4() {
					return SourceNATInterfaceStatus{}, false
				}
				row.Address = addr.String()
			}
			st.Interfaces = append(st.Interfaces, row)
		case len(fields) == 2 && fields[0] == "NATIF_DROPS":
			n, err := strconv.ParseUint(fields[1], 10, 64)
			if err != nil {
				return SourceNATInterfaceStatus{}, false
			}
			st.NoAddressDrops = n
			found = true
		}
	}
	return st, found
}
