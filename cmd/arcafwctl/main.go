package main

import (
	"bufio"
	"encoding/json"
	"flag"
	"fmt"
	"net"
	"os"
	"strings"

	"github.com/akam1o/arca-firewall/internal/daemon"
)

type client struct {
	socket string
}

func (c *client) exec(line, mode string) (daemon.Response, error) {
	conn, err := net.Dial("unix", c.socket)
	if err != nil {
		return daemon.Response{}, fmt.Errorf("connect to arca-firewalld: %w", err)
	}
	defer conn.Close()
	req := daemon.Request{Line: line, Mode: mode}
	if err := json.NewEncoder(conn).Encode(req); err != nil {
		return daemon.Response{}, err
	}
	var resp daemon.Response
	if err := json.NewDecoder(conn).Decode(&resp); err != nil {
		return daemon.Response{}, err
	}
	return resp, nil
}

func (c *client) run(line, mode string) bool {
	resp, err := c.exec(line, mode)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return false
	}
	if !resp.OK {
		fmt.Fprintln(os.Stderr, "error:", resp.Error)
		return false
	}
	if resp.Output != "" {
		fmt.Print(resp.Output)
		if !strings.HasSuffix(resp.Output, "\n") {
			fmt.Println()
		}
	}
	return true
}

func (c *client) interactive() {
	mode := "operational"
	in := bufio.NewScanner(os.Stdin)
	for {
		if mode == "configure" {
			fmt.Print("arca-fw# ")
		} else {
			fmt.Print("arca-fw> ")
		}
		if !in.Scan() {
			fmt.Println()
			return
		}
		line := strings.TrimSpace(in.Text())
		if line == "" {
			continue
		}
		switch line {
		case "exit":
			if mode == "configure" {
				mode = "operational"
				fmt.Println("Exiting configuration mode")
			} else {
				return
			}
			continue
		case "quit":
			return
		case "configure":
			mode = "configure"
			fmt.Println("Entering configuration mode")
			continue
		}
		c.run(line, mode)
	}
}

var version = "dev"

func main() {
	socketPath := flag.String("socket", "/run/arca-firewall/arcafw.sock", "Unix socket path")
	command := flag.String("c", "", "run semicolon-separated commands non-interactively")
	showVersion := flag.Bool("version", false, "print version and exit")
	flag.Parse()
	if *showVersion {
		fmt.Println("arcafwctl", version)
		return
	}
	c := &client{socket: *socketPath}
	args := flag.Args()

	if *command != "" {
		ok := true
		for _, part := range strings.Split(*command, ";") {
			part = strings.TrimSpace(part)
			if part == "" {
				continue
			}
			if !c.run(part, "operational") {
				ok = false
			}
		}
		if !ok {
			os.Exit(1)
		}
		return
	}
	if len(args) == 0 || (len(args) == 1 && args[0] == "configure") {
		c.interactive()
		return
	}
	line := strings.Join(args, " ")
	if !c.run(line, "operational") {
		os.Exit(1)
	}
}
