package dataplane

import "testing"

func TestQoSRejectsPartialCLI(t *testing.T) {
	for _, output := range []string{
		"", "ERR unknown command\n", "QOS_LINE 100\nQOS voice 2 30 0\n",
		"QOS_LINE 100\nQOS voice 2 30\nEND\n",
		"QOS_LINE 100\nQOS voice 2 invalid 0\nEND\n",
		"QOS_LINE 100\nQOS voice -1 30 0\nEND\n",
		"QOS_LINE 100\nQOS voice 2 30 18446744073709551616\nEND\n",
		"QOS_LINE 100\nEND\nQOS voice 2 30 0\n",
	} {
		dp := VPPDataPlane{Runner: func(string, ...string) ([]byte, error) { return []byte(output), nil }}
		if rows, err := dp.QoSCounters(); err == nil || len(rows) > 0 {
			t.Errorf("accepted %q: %+v", output, rows)
		}
	}
}
