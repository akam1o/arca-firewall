//go:build ignore

// Run on two dedicated lab endpoints. A final nonzero byte requests a receipt.
package main

import (
	"encoding/binary"
	"fmt"
	"net"
	"os"
	"sort"
	"time"
)

func check(err error) {
	if err != nil {
		panic(err)
	}
}
func dial(addr string) *net.TCPConn {
	c, err := net.DialTimeout("tcp4", addr, 2*time.Second)
	check(err)
	check(c.SetDeadline(time.Now().Add(15 * time.Second)))
	return c.(*net.TCPConn)
}
func main() {
	if len(os.Args) != 3 {
		panic("usage: tcp-baseline listen|stream|connect|hold IPv4:5201")
	}
	addr := os.Args[2]
	const duration = 5 * time.Second
	switch os.Args[1] {
	case "listen":
		l, err := net.Listen("tcp4", addr)
		check(err)
		for {
			c, err := l.Accept()
			check(err)
			go func(c net.Conn) {
				defer c.Close()
				c.SetDeadline(time.Now().Add(30 * time.Second))
				var total int64
				buf := make([]byte, 65536)
				for {
					n, err := c.Read(buf)
					total += int64(n)
					if n > 0 && buf[n-1] == 1 {
						binary.Write(c, binary.BigEndian, total)
						return
					}
					if err != nil {
						return
					}
				}
			}(c)
		}
	case "stream":
		c := dial(addr)
		defer c.Close()
		data := make([]byte, 65536)
		var sent, received int64
		start := time.Now()
		for time.Since(start) < duration {
			n, err := c.Write(data)
			check(err)
			sent += int64(n)
		}
		_, err := c.Write([]byte{1})
		check(err)
		// The receipt follows the last write at once unless the path holds
		// segments back until a retransmission.
		written := time.Now()
		check(binary.Read(c, binary.BigEndian, &received))
		if received != sent+1 || sent == 0 {
			panic("incomplete stream")
		}
		fmt.Printf("bytes=%d Mbps=%.2f drain_ms=%.3f\n", received, float64(received)*8e-6/time.Since(start).Seconds(), float64(time.Since(written))/1e6)
	case "connect":
		results := make(chan []time.Duration, 8)
		start := time.Now()
		for i := 0; i < 8; i++ {
			go func() {
				var samples []time.Duration
				for time.Since(start) < duration {
					t := time.Now()
					c := dial(addr)
					samples = append(samples, time.Since(t))
					check(c.Close())
				}
				results <- samples
			}()
		}
		var all []time.Duration
		for i := 0; i < 8; i++ {
			r := <-results
			if len(r) == 0 {
				panic("empty worker")
			}
			all = append(all, r...)
		}
		elapsed := time.Since(start)
		sort.Slice(all, func(i, j int) bool { return all[i] < all[j] })
		fmt.Printf("connections=%d cps=%.2f p99_ms=%.3f\n", len(all), float64(len(all))/elapsed.Seconds(), float64(all[(99*len(all)-1)/100])/1e6)
	case "hold":
		var conns []*net.TCPConn
		for i := 0; i < 200; i++ {
			conns = append(conns, dial(addr))
		}
		fmt.Println("held=200")
		time.Sleep(duration)
		for _, c := range conns {
			_, err := c.Write([]byte{1})
			check(err)
			var n int64
			check(binary.Read(c, binary.BigEndian, &n))
			if n != 1 {
				panic("lost session")
			}
			check(c.Close())
		}
		fmt.Println("verified=200")
	default:
		panic("unknown mode")
	}
}
