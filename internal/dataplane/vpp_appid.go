package dataplane

import (
	"bufio"
	"fmt"
	"strconv"
	"strings"

	"github.com/akam1o/arca-firewall/internal/config"
)

// ApplicationSessions is the number of sessions identified as one
// application since the plugin started.
type ApplicationSessions struct {
	Name     string
	Sessions uint64
}

// ApplicationIdentificationStatus is what the VPP plugin reports about
// application identification.
type ApplicationIdentificationStatus struct {
	Applications []ApplicationSessions
	// Pending is the number of sessions whose application is not known yet.
	Pending uint64
	// Denied counts the sessions closed because the policy for their
	// application did not permit them.
	Denied uint64
	// NoSynDrops counts TCP packets without a session that were not a SYN.
	// A policy that matches on the application needs the flow from its start.
	NoSynDrops uint64
	// OutOfOrderDrops counts the data that arrived before identification and
	// did not continue the bytes already seen.
	OutOfOrderDrops uint64
	// FragmentDrops counts the fragments that arrived before identification.
	FragmentDrops uint64
}

// ApplicationIdentification queries vppctl arca-fw show appid.
func (d *VPPDataPlane) ApplicationIdentification() (ApplicationIdentificationStatus, error) {
	out, err := d.run(d.VppctlPath, "arca-fw", "show", "appid")
	if err != nil {
		return ApplicationIdentificationStatus{}, err
	}
	st, ok := ParseVPPShowAppID(string(out))
	if !ok {
		return ApplicationIdentificationStatus{}, fmt.Errorf("missing APPID line from vpp arca-fw show appid")
	}
	return st, nil
}

// ParseVPPShowAppID parses the APP and APPID lines of the plugin CLI. An
// answer without the APPID line is not one.
func ParseVPPShowAppID(output string) (ApplicationIdentificationStatus, bool) {
	var st ApplicationIdentificationStatus
	found := false
	sc := bufio.NewScanner(strings.NewReader(output))
	for sc.Scan() {
		fields := strings.Fields(sc.Text())
		switch {
		case len(fields) == 3 && fields[0] == "APP":
			n, err := strconv.ParseUint(fields[2], 10, 64)
			if err != nil {
				return ApplicationIdentificationStatus{}, false
			}
			st.Applications = append(st.Applications, ApplicationSessions{Name: fields[1], Sessions: n})
		case len(fields) == 6 && fields[0] == "APPID":
			targets := []*uint64{&st.Pending, &st.Denied, &st.NoSynDrops, &st.OutOfOrderDrops, &st.FragmentDrops}
			for i, target := range targets {
				n, err := strconv.ParseUint(fields[1+i], 10, 64)
				if err != nil {
					return ApplicationIdentificationStatus{}, false
				}
				*target = n
			}
			found = true
		}
	}
	return st, found
}

// PolicyName is the policy a session is shown under. Until the application
// is identified the session belongs to no configured policy.
func (s Session) PolicyName() string {
	if s.Identifying {
		return config.PreIDDefaultPolicy
	}
	return s.Rule
}

// DynamicApplication is the application a session is shown with: the one it
// was identified as, junos:UNKNOWN while that is still open, and "" for a
// session whose policy does not depend on the application.
func (s Session) DynamicApplication() string {
	if s.Identifying {
		return config.UnknownDynamicApplication
	}
	return s.Application
}

// sessionApplication fills the application fields from the number the
// Binary API reports.
func sessionApplication(s *Session, id uint8) {
	if id == config.DynamicApplicationPendingID {
		s.Identifying = true
		return
	}
	s.Application = config.DynamicApplicationName(int(id))
}
