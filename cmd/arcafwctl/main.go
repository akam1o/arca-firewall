package main

import (
	"encoding/base64"
	"encoding/json"
	"flag"
	"fmt"
	"net"
	"os"
	"strings"

	"github.com/akam1o/arca-firewall/internal/buildinfo"
	"github.com/akam1o/arca-firewall/internal/cli"
	"github.com/akam1o/arca-firewall/internal/config"
	"github.com/akam1o/arca-firewall/internal/daemon"
)

type client struct {
	socket string
	author string
	conn   net.Conn
	dec    *json.Decoder
	enc    *json.Encoder
}

func (c *client) connect() error {
	if c.conn != nil {
		return nil
	}
	conn, err := net.Dial("unix", c.socket)
	if err != nil {
		return fmt.Errorf("connect to arca-firewalld: %w", err)
	}
	c.conn = conn
	c.dec = json.NewDecoder(conn)
	c.enc = json.NewEncoder(conn)
	return nil
}

func (c *client) close() {
	if c.conn != nil {
		_ = c.conn.Close()
		c.conn = nil
		c.dec = nil
		c.enc = nil
	}
}

func (c *client) execRequest(req daemon.Request) (daemon.Response, error) {
	if req.Author == "" {
		req.Author = c.author
	}
	req.ClientVersion = version
	req.ClientCommit = buildinfo.Commit(commit)
	if c.conn != nil {
		if err := c.enc.Encode(req); err != nil {
			return daemon.Response{}, err
		}
		var resp daemon.Response
		if err := c.dec.Decode(&resp); err != nil {
			return daemon.Response{}, err
		}
		return resp, nil
	}
	if err := c.connect(); err != nil {
		return daemon.Response{}, err
	}
	defer c.close()
	return c.execRequest(req)
}

func (c *client) exec(line, mode string) (daemon.Response, error) {
	return c.execRequest(daemon.Request{Line: line, Mode: mode})
}

func (c *client) runContext(line, mode string, ctx []string) bool {
	resp, err := c.execRequest(daemon.Request{Line: line, Mode: mode, Context: ctx})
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

func (c *client) run(line, mode string) bool {
	return c.runContext(line, mode, nil)
}

func (c *client) handleBackup(args []string, mode string) bool {
	resp, err := c.exec("backup", mode)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return false
	}
	if !resp.OK {
		fmt.Fprintln(os.Stderr, "error:", resp.Error)
		return false
	}
	if len(args) == 0 || args[0] == "-" {
		fmt.Print(resp.Output)
		return true
	}
	if err := os.WriteFile(args[0], []byte(resp.Output), 0600); err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		return false
	}
	fmt.Printf("backup written to %s\n", args[0])
	return true
}

func (c *client) handleRestore(args []string) bool {
	if len(args) != 1 {
		fmt.Fprintln(os.Stderr, "usage: restore <backup-file>")
		return false
	}
	data, err := os.ReadFile(args[0])
	if err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		return false
	}
	resp, err := c.execRequest(daemon.Request{Line: "restore", Content: string(data)})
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

func (c *client) handleSupportBundle(args []string) bool {
	if len(args) < 1 {
		fmt.Fprintln(os.Stderr, "usage: support-bundle <file|-> [include-secrets] [include-captures]")
		return false
	}
	line := "support-bundle"
	for _, a := range args[1:] {
		line += " " + a
	}
	resp, err := c.exec(line, "operational")
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return false
	}
	if !resp.OK {
		fmt.Fprintln(os.Stderr, "error:", resp.Error)
		return false
	}
	data, err := base64.StdEncoding.DecodeString(strings.TrimSpace(resp.Output))
	if err != nil {
		fmt.Fprintln(os.Stderr, "error: decode support bundle:", err)
		return false
	}
	if args[0] == "-" {
		_, _ = os.Stdout.Write(data)
		return true
	}
	if err := os.WriteFile(args[0], data, 0600); err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		return false
	}
	fmt.Printf("support bundle written to %s\n", args[0])
	return true
}

func (c *client) handleSave(args []string, mode string) bool {
	if len(args) != 1 {
		fmt.Fprintln(os.Stderr, "usage: save <file>")
		return false
	}
	resp, err := c.exec("show configuration | display set", mode)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return false
	}
	if !resp.OK {
		fmt.Fprintln(os.Stderr, "error:", resp.Error)
		return false
	}
	if args[0] == "-" {
		fmt.Print(resp.Output)
		return true
	}
	if err := os.WriteFile(args[0], []byte(resp.Output), 0600); err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		return false
	}
	fmt.Printf("configuration saved to %s\n", args[0])
	return true
}

func (c *client) loadContent(action, content, mode string, ctx []string) bool {
	resp, err := c.execRequest(daemon.Request{Line: "load " + action, Content: content, Mode: mode, Context: ctx})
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

var shellCommands = []string{
	"configure", "exit", "quit", "help", "backup", "restore", "load", "save",
	"show", "run", "set", "delete", "activate", "deactivate", "insert", "rename",
	"commit", "rollback", "update", "request", "edit", "up", "top", "capture", "support-bundle",
}

type shell struct {
	c      *client
	mode   string
	ctx    []string
	dyn    cli.Dynamic
	editor *cli.Editor
}

func newShell(c *client) *shell {
	return &shell{
		c:      c,
		mode:   "operational",
		editor: &cli.Editor{In: os.Stdin, Out: os.Stdout},
	}
}

func (s *shell) prompt() string {
	if s.mode != "configure" {
		return "arca-fw> "
	}
	return "arca-fw# "
}

func (s *shell) contextLine() string {
	if s.mode == "configure" && len(s.ctx) > 0 {
		return "[edit " + strings.Join(s.ctx, " ") + "]"
	}
	return ""
}

func (s *shell) refreshDynamic() {
	resp, err := s.c.exec("show configuration | display set", s.mode)
	if err != nil || !resp.OK {
		return
	}
	s.dyn = cli.ParseDynamic(resp.Output)
}

func (s *shell) complete(line string) (int, []cli.Candidate) {
	s.refreshDynamic()
	return cli.Complete(line, s.ctx, s.mode, s.dyn)
}

func transformContent(content string, ctx []string) string {
	if len(ctx) == 0 {
		return content
	}
	lines := strings.Split(content, "\n")
	for i, line := range lines {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" {
			continue
		}
		lines[i] = cli.ApplyContext(trimmed, ctx)
	}
	return strings.Join(lines, "\n")
}

func (s *shell) handleLoad(args []string) bool {
	// "relative" reads the text at the current edit level, which is what a
	// load inside an edit level does here with or without it.
	if len(args) == 3 {
		if _, err := cli.Resolve(args[2], "relative"); err != nil {
			fmt.Fprintln(os.Stderr, "usage: load set|merge|override <file|terminal> [relative]")
			return false
		}
		args = args[:2]
	}
	if len(args) < 1 || len(args) > 2 {
		fmt.Fprintln(os.Stderr, "usage: load set|merge|override <file|terminal> [relative]")
		return false
	}
	action, err := cli.Resolve(args[0], "set", "merge", "override")
	if err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		return false
	}
	var content string
	if len(args) == 2 && args[1] == "terminal" {
		fmt.Println("Enter the configuration. End with a line that holds EOF or a period, or with Ctrl-D.")
		block, err := s.editor.ReadBlock()
		if err != nil {
			fmt.Fprintln(os.Stderr, "error:", err)
			return false
		}
		content = block
	} else if len(args) == 2 {
		data, err := os.ReadFile(args[1])
		if err != nil {
			fmt.Fprintln(os.Stderr, "error:", err)
			return false
		}
		content = string(data)
	} else {
		fmt.Fprintln(os.Stderr, "usage: load set|merge|override <file|terminal> [relative]")
		return false
	}
	// The daemon places the text at the edit level. Set commands are placed
	// here as well, which a daemon of an earlier release relies on.
	if !config.IsHierarchyText(content) {
		content = transformContent(content, s.ctx)
	}
	return s.c.loadContent(action, content, s.mode, s.ctx)
}

func isAndQuit(fields []string) bool {
	if len(fields) != 2 || fields[0] != "commit" {
		return false
	}
	sub, err := cli.Resolve(fields[1], "check", "confirmed", "and-quit")
	return err == nil && sub == "and-quit"
}

// runLine executes one CLI line and returns (ok, keepRunning).
func (s *shell) runLine(line string) (bool, bool) {
	line = strings.TrimSpace(line)
	if line == "" {
		return true, true
	}
	fields := strings.Fields(line)
	cmd, err := cli.Resolve(fields[0], shellCommands...)
	if err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		return false, true
	}
	fields[0] = cmd
	line = strings.Join(fields, " ")

	if s.mode == "configure" {
		switch cmd {
		case "edit":
			if len(fields) == 1 {
				return true, true
			}
			path := fields[1:]
			if len(s.ctx) > 0 && !hasPrefix(path, s.ctx) {
				path = append(append([]string(nil), s.ctx...), path...)
			}
			normalized, err := cli.NormalizeContext(path)
			if err != nil {
				fmt.Fprintln(os.Stderr, "error:", err)
				return false, true
			}
			s.ctx = normalized
			return true, true
		case "up":
			s.ctx = cli.ParentContext(s.ctx)
			return true, true
		case "top":
			s.ctx = nil
			return true, true
		}
	}
	line = cli.ApplyContext(line, s.ctx)
	fields = strings.Fields(line)
	switch fields[0] {
	case "configure":
		if !s.c.run(line, s.mode) {
			return false, true
		}
		s.mode = "configure"
		s.ctx = nil
		return true, true
	case "exit":
		if s.mode == "configure" {
			if !s.c.run("exit", "configure") {
				return false, true
			}
			s.mode = "operational"
			s.ctx = nil
			return true, true
		}
		return true, false
	case "quit":
		return true, false
	case "backup":
		return s.c.handleBackup(fields[1:], s.mode), true
	case "restore":
		return s.c.handleRestore(fields[1:]), true
	case "save":
		return s.c.handleSave(fields[1:], s.mode), true
	case "support-bundle":
		return s.c.handleSupportBundle(fields[1:]), true
	case "load":
		return s.handleLoad(fields[1:]), true
	case "commit":
		andQuit := isAndQuit(fields)
		if !s.c.runContext(line, s.mode, s.ctx) {
			return false, true
		}
		if andQuit {
			s.mode = "operational"
			s.ctx = nil
		}
		return true, true
	}
	return s.c.runContext(line, s.mode, s.ctx), true
}

// runCommands runs the commands of -c, which semicolons separate, and
// reports whether all of them succeeded. A command that fails does not stop
// the ones after it, except configure: they were written for a mode that the
// session is not in.
func (s *shell) runCommands(command string) bool {
	ok := true
	for _, part := range strings.Split(command, ";") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		if lineOK, _ := s.runLine(part); !lineOK {
			ok = false
			if cmd, err := cli.Resolve(strings.Fields(part)[0], shellCommands...); err == nil && cmd == "configure" {
				fmt.Fprintln(os.Stderr, "error: configure failed; the remaining commands were not run")
				break
			}
		}
	}
	return ok
}

func (s *shell) interactive() {
	if err := s.c.connect(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		return
	}
	defer s.c.close()
	for {
		if cl := s.contextLine(); cl != "" {
			fmt.Fprintln(os.Stdout, cl)
		}
		line, err := s.editor.ReadLine(s.prompt(), s.complete)
		if err != nil {
			fmt.Println()
			return
		}
		_, cont := s.runLine(line)
		if !cont {
			return
		}
	}
}

func hasPrefix(args, prefix []string) bool {
	if len(args) < len(prefix) {
		return false
	}
	for i := range prefix {
		if args[i] != prefix[i] {
			return false
		}
	}
	return true
}

var version = "dev"

// commit is set by the linker; without it the revision that the Go toolchain
// recorded is used.
var commit = ""

func main() {
	socketPath := flag.String("socket", "/run/arca-firewall/arcafw.sock", "Unix socket path")
	command := flag.String("c", "", "run semicolon-separated commands non-interactively")
	user := flag.String("user", "", "author name for RBAC and audit logs (default: $USER)")
	showVersion := flag.Bool("version", false, "print version and exit")
	flag.Parse()
	if *showVersion {
		fmt.Println("arcafwctl", version)
		return
	}
	author := *user
	if author == "" {
		author = os.Getenv("USER")
	}
	if author == "" {
		author = "local"
	}
	c := &client{socket: *socketPath, author: author}
	args := flag.Args()

	if *command != "" {
		if err := c.connect(); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		defer c.close()
		if !newShell(c).runCommands(*command) {
			os.Exit(1)
		}
		return
	}
	// configure, with private or exclusive, starts a shell in that mode.
	configure := len(args) >= 1 && len(args) <= 2 && args[0] == "configure"
	if len(args) == 0 || configure {
		s := newShell(c)
		if configure {
			if err := c.connect(); err != nil {
				fmt.Fprintln(os.Stderr, err)
				os.Exit(1)
			}
			if ok, _ := s.runLine(strings.Join(args, " ")); !ok {
				os.Exit(1)
			}
		}
		s.interactive()
		return
	}
	s := newShell(c)
	line := strings.Join(args, " ")
	ok, _ := s.runLine(line)
	if !ok {
		os.Exit(1)
	}
}
