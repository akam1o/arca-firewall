package qos

import (
	"fmt"
	"sort"
	"time"

	"github.com/akam1o/arca-firewall/internal/config"
)

// Packet describes one packet entering the QoS engine.
type Packet struct {
	Length   int
	DSCP     uint8
	Protocol string
	SrcIP    string
	DstIP    string
	SrcPort  int
	DstPort  int
	Arrival  time.Time
}

// Result is the processing outcome for one input packet.
type Result struct {
	Index      int
	Class      string
	InputDSCP  uint8
	OutputDSCP uint8
	Dropped    bool
	DropReason string
	Arrival    time.Time
	Depart     time.Time
	Latency    time.Duration
}

// ClassReport summarizes one forwarding class.
type ClassReport struct {
	Name           string
	PacketsIn      uint64
	PacketsOut     uint64
	PolicerDrops   uint64
	QueueDrops     uint64
	BytesIn        uint64
	BytesOut       uint64
	AvgLatency     time.Duration
	MaxLatency     time.Duration
	ThroughputKbps float64
	DSCPCounts     map[uint8]uint64
}

// Report summarizes a traffic run.
type Report struct {
	Results      []Result
	Classes      map[string]*ClassReport
	Duration     time.Duration
	TotalIn      uint64
	TotalOut     uint64
	TotalDropped uint64
	LineRate     int
}

type queuedPacket struct {
	length  int
	index   int
	arrival time.Time
	dscp    uint8
}

type classState struct {
	name       string
	cfg        config.ForwardingClass
	report     *ClassReport
	queue      []queuedPacket
	queueBytes int
	nextFree   time.Time
	tokens     float64
	lastRefill time.Time
	bucketInit bool
	latencySum time.Duration
}

// Engine classifies, marks, polices and schedules packets using a snapshot of
// the class-of-service configuration.
type Engine struct {
	lineRate    int
	defaultName string
	classes     map[string]config.ForwardingClass
	classifiers []namedClassifier
}

type namedClassifier struct {
	name string
	cfg  config.QoSClassifier
}

// New builds a QoS engine from a configuration snapshot.
func New(cfg config.Config) (*Engine, error) {
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	cp := cfg.Clone()
	e := &Engine{lineRate: config.DefaultQoSLineRate, classes: map[string]config.ForwardingClass{}}
	if cp.QoS == nil {
		e.defaultName = "best-effort"
		e.classes["best-effort"] = config.ForwardingClass{QueueLimit: config.DefaultQoSQueueLimit}
		return e, nil
	}
	q := cp.QoS
	if q.LineRate > 0 {
		e.lineRate = q.LineRate
	}
	e.defaultName = q.DefaultForwardingClass
	if e.defaultName == "" {
		e.defaultName = "best-effort"
	}
	for name, fc := range q.ForwardingClasses {
		if fc == nil {
			continue
		}
		e.classes[name] = *fc
	}
	if _, ok := e.classes[e.defaultName]; !ok {
		if q.DefaultForwardingClass != "" {
			return nil, fmt.Errorf("default forwarding-class %q is not defined", q.DefaultForwardingClass)
		}
		e.classes[e.defaultName] = config.ForwardingClass{QueueLimit: config.DefaultQoSQueueLimit}
	}
	names := make([]string, 0, len(q.Classifiers))
	for name := range q.Classifiers {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		cl := q.Classifiers[name]
		if cl == nil {
			continue
		}
		e.classifiers = append(e.classifiers, namedClassifier{name: name, cfg: *cl})
	}
	return e, nil
}

// Classify returns the forwarding class and egress DSCP for a packet.
func (e *Engine) Classify(p Packet) (string, uint8) {
	class := e.defaultName
	for _, cl := range e.classifiers {
		if cl.cfg.Matches(p.Protocol, p.DstPort, p.SrcIP, p.DstIP, int(p.DSCP)) {
			class = cl.cfg.ForwardingClass
			break
		}
	}
	out := p.DSCP
	if fc, ok := e.classes[class]; ok && fc.DSCP != nil {
		out = uint8(*fc.DSCP)
	}
	return class, out
}

// Process runs the packet list through classification, marking, policing,
// per-class shaping and priority scheduling, returning per-class and per-packet
// results.
func (e *Engine) Process(packets []Packet) Report {
	report := Report{
		Results:  make([]Result, len(packets)),
		Classes:  map[string]*ClassReport{},
		LineRate: e.lineRate,
	}
	states := map[string]*classState{}
	for name, fc := range e.classes {
		states[name] = &classState{
			name: name, cfg: fc,
			report: &ClassReport{Name: name, DSCPCounts: map[uint8]uint64{}},
		}
		report.Classes[name] = states[name].report
	}
	if len(packets) == 0 {
		return report
	}
	order := make([]int, len(packets))
	for i := range packets {
		order[i] = i
	}
	sort.SliceStable(order, func(i, j int) bool {
		a, b := packets[order[i]].Arrival, packets[order[j]].Arrival
		if a.Equal(b) {
			return order[i] < order[j]
		}
		return a.Before(b)
	})
	firstArrival := packets[order[0]].Arrival
	now := firstArrival
	var lineFree time.Time
	arrIdx := 0
	totalQueued := 0
	var lastDepart time.Time

	enqueue := func(index int) {
		pkt := packets[index]
		className, outDSCP := e.Classify(pkt)
		st := states[className]
		if st == nil {
			st = &classState{name: className, cfg: config.ForwardingClass{QueueLimit: config.DefaultQoSQueueLimit}, report: &ClassReport{Name: className, DSCPCounts: map[uint8]uint64{}}}
			states[className] = st
			report.Classes[className] = st.report
		}
		res := Result{Index: index, Class: className, InputDSCP: pkt.DSCP, OutputDSCP: outDSCP, Arrival: pkt.Arrival}
		rep := st.report
		rep.PacketsIn++
		rep.BytesIn += uint64(pkt.Length)
		report.TotalIn++
		// Ingress policing token bucket.
		if st.cfg.PoliceRate > 0 {
			capBytes := float64(st.cfg.PoliceBurst)
			if capBytes <= 0 {
				capBytes = config.DefaultQoSBurst
			}
			if !st.bucketInit {
				st.tokens = capBytes
				st.lastRefill = pkt.Arrival
				st.bucketInit = true
			} else if pkt.Arrival.After(st.lastRefill) {
				rateBytesPerSec := float64(st.cfg.PoliceRate) * 1000 / 8
				st.tokens += pkt.Arrival.Sub(st.lastRefill).Seconds() * rateBytesPerSec
				if st.tokens > capBytes {
					st.tokens = capBytes
				}
				st.lastRefill = pkt.Arrival
			}
			if st.tokens < float64(pkt.Length) {
				res.Dropped = true
				res.DropReason = "police"
				rep.PolicerDrops++
				report.TotalDropped++
				report.Results[index] = res
				return
			}
			st.tokens -= float64(pkt.Length)
		}
		// Egress queue limit.
		limit := st.cfg.QueueLimit
		if limit <= 0 {
			limit = config.DefaultQoSQueueLimit
		}
		if st.queueBytes+pkt.Length > limit {
			res.Dropped = true
			res.DropReason = "queue"
			rep.QueueDrops++
			report.TotalDropped++
			report.Results[index] = res
			return
		}
		report.Results[index] = res
		st.queue = append(st.queue, queuedPacket{length: pkt.Length, index: index, arrival: pkt.Arrival, dscp: outDSCP})
		st.queueBytes += pkt.Length
		totalQueued++
	}

	enqueueArrivals := func(upTo time.Time) {
		for arrIdx < len(order) && !packets[order[arrIdx]].Arrival.After(upTo) {
			enqueue(order[arrIdx])
			arrIdx++
		}
	}
	candidateStart := func(st *classState) time.Time {
		start := now
		if st.nextFree.After(start) {
			start = st.nextFree
		}
		if lineFree.After(start) {
			start = lineFree
		}
		return start
	}

	for arrIdx < len(order) || totalQueued > 0 {
		if totalQueued == 0 {
			nextArrival := packets[order[arrIdx]].Arrival
			if nextArrival.After(now) {
				now = nextArrival
			}
			enqueueArrivals(now)
			continue
		}
		enqueueArrivals(now)
		if totalQueued == 0 {
			continue
		}
		// Advance to the earliest class/line availability.
		var minStart time.Time
		haveStart := false
		for _, st := range states {
			if len(st.queue) == 0 {
				continue
			}
			s := candidateStart(st)
			if !haveStart || s.Before(minStart) {
				minStart = s
				haveStart = true
			}
		}
		if haveStart && minStart.After(now) {
			now = minStart
			enqueueArrivals(now)
			continue
		}
		// Choose the highest-priority class ready at now.
		var chosen *classState
		for _, st := range states {
			if len(st.queue) == 0 {
				continue
			}
			if candidateStart(st).After(now) {
				continue
			}
			if chosen == nil || st.cfg.Priority > chosen.cfg.Priority ||
				(st.cfg.Priority == chosen.cfg.Priority && (st.cfg.Queue < chosen.cfg.Queue ||
					(st.cfg.Queue == chosen.cfg.Queue && st.name < chosen.name))) {
				chosen = st
			}
		}
		if chosen == nil {
			// Should not happen, but avoid an infinite loop.
			for _, st := range states {
				if len(st.queue) > 0 {
					chosen = st
					break
				}
			}
		}
		item := chosen.queue[0]
		chosen.queue = chosen.queue[1:]
		chosen.queueBytes -= item.length
		totalQueued--
		rate := e.lineRate
		if chosen.cfg.Rate > 0 && (rate <= 0 || chosen.cfg.Rate < rate) {
			rate = chosen.cfg.Rate
		}
		if rate <= 0 {
			rate = config.DefaultQoSLineRate
		}
		serialSec := float64(item.length*8) / (float64(rate) * 1000)
		dur := time.Duration(serialSec * float64(time.Second))
		if dur < time.Nanosecond {
			dur = time.Nanosecond
		}
		depart := now.Add(dur)
		res := report.Results[item.index]
		res.Depart = depart
		res.Latency = depart.Sub(item.arrival)
		if res.Latency < 0 {
			res.Latency = 0
		}
		report.Results[item.index] = res
		rep := chosen.report
		rep.PacketsOut++
		rep.BytesOut += uint64(item.length)
		rep.DSCPCounts[item.dscp]++
		chosen.latencySum += res.Latency
		if res.Latency > rep.MaxLatency {
			rep.MaxLatency = res.Latency
		}
		report.TotalOut++
		chosen.nextFree = depart
		lineFree = depart
		now = depart
		if depart.After(lastDepart) {
			lastDepart = depart
		}
	}
	if lastDepart.After(firstArrival) {
		report.Duration = lastDepart.Sub(firstArrival)
	}
	for _, st := range states {
		rep := st.report
		if rep.PacketsOut > 0 {
			rep.AvgLatency = st.latencySum / time.Duration(rep.PacketsOut)
		}
		if report.Duration > 0 && rep.BytesOut > 0 {
			rep.ThroughputKbps = float64(rep.BytesOut*8) / report.Duration.Seconds() / 1000
		}
	}
	return report
}
