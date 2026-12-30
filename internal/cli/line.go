package cli

import (
	"bufio"
	"fmt"
	"io"
	"os"
	"strings"
	"unicode/utf8"

	"golang.org/x/term"
)

// Editor is a small readline-style line editor with history, completion and
// '?' help.
type Editor struct {
	In      *os.File
	Out     io.Writer
	History []string
	reader  *bufio.Reader
}

func (e *Editor) getReader() *bufio.Reader {
	if e.reader == nil {
		e.reader = bufio.NewReader(e.In)
	}
	return e.reader
}

// ReadLine reads one line. complete receives the line before the cursor and
// returns the token start offset and candidates.
func (e *Editor) ReadLine(prompt string, complete func(string) (int, []Candidate)) (string, error) {
	if e.In == nil || !term.IsTerminal(int(e.In.Fd())) {
		fmt.Fprint(e.Out, prompt)
		line, err := e.getReader().ReadString('\n')
		if err != nil && line == "" {
			return "", err
		}
		return strings.TrimRight(line, "\r\n"), nil
	}
	fd := int(e.In.Fd())
	oldState, err := term.MakeRaw(fd)
	if err != nil {
		return "", err
	}
	defer term.Restore(fd, oldState)

	reader := e.getReader()
	var buf []rune
	cursor := 0
	histIdx := len(e.History)
	draft := ""
	redraw := func() {
		fmt.Fprint(e.Out, "\r\x1b[K"+prompt+string(buf))
		if cursor < len(buf) {
			fmt.Fprintf(e.Out, "\x1b[%dD", len(buf)-cursor)
		}
	}
	printCandidates := func(cands []Candidate) {
		fmt.Fprint(e.Out, "\r\n")
		for _, cand := range cands {
			if cand.Desc != "" {
				fmt.Fprintf(e.Out, "  %-24s %s\r\n", cand.Text, cand.Desc)
			} else {
				fmt.Fprintf(e.Out, "  %s\r\n", cand.Text)
			}
		}
		redraw()
	}
	redraw()
	for {
		r, _, err := reader.ReadRune()
		if err != nil {
			return "", err
		}
		switch r {
		case '\r', '\n':
			fmt.Fprint(e.Out, "\r\n")
			line := string(buf)
			if strings.TrimSpace(line) != "" {
				if len(e.History) == 0 || e.History[len(e.History)-1] != line {
					e.History = append(e.History, line)
				}
			}
			return line, nil
		case 3: // Ctrl-C
			fmt.Fprint(e.Out, "^C\r\n")
			return "", nil
		case 4: // Ctrl-D
			if len(buf) == 0 {
				fmt.Fprint(e.Out, "\r\n")
				return "", io.EOF
			}
			if cursor < len(buf) {
				buf = append(buf[:cursor], buf[cursor+1:]...)
				redraw()
			}
		case 1: // Ctrl-A
			cursor = 0
			redraw()
		case 5: // Ctrl-E
			cursor = len(buf)
			redraw()
		case 2: // Ctrl-B
			if cursor > 0 {
				cursor--
				redraw()
			}
		case 6: // Ctrl-F
			if cursor < len(buf) {
				cursor++
				redraw()
			}
		case 11: // Ctrl-K
			buf = buf[:cursor]
			redraw()
		case 21: // Ctrl-U
			buf = append([]rune(nil), buf[cursor:]...)
			cursor = 0
			redraw()
		case 23: // Ctrl-W
			if cursor > 0 {
				i := cursor
				for i > 0 && buf[i-1] == ' ' {
					i--
				}
				for i > 0 && buf[i-1] != ' ' {
					i--
				}
				buf = append(buf[:i], buf[cursor:]...)
				cursor = i
				redraw()
			}
		case 12: // Ctrl-L
			fmt.Fprint(e.Out, "\x1b[2J\x1b[H")
			redraw()
		case 127, 8: // Backspace
			if cursor > 0 {
				buf = append(buf[:cursor-1], buf[cursor:]...)
				cursor--
				redraw()
			}
		case '\t':
			if complete != nil {
				start, cands := complete(string(buf[:cursor]))
				switch len(cands) {
				case 0:
					fmt.Fprint(e.Out, "\a")
				case 1:
					replaceToken(&buf, &cursor, start, cands[0].Text)
					if cursor < len(buf) && buf[cursor] != ' ' {
						// keep token separator if one already follows
					} else if cursor == len(buf) {
						buf = append(buf, ' ')
						cursor++
					}
					redraw()
				default:
					prefix := commonPrefix(cands)
					if len([]rune(prefix)) > cursor-start {
						replaceToken(&buf, &cursor, start, prefix)
						redraw()
					} else {
						printCandidates(cands)
					}
				}
			}
		case '?':
			if complete != nil {
				_, cands := complete(string(buf[:cursor]))
				if len(cands) == 0 {
					fmt.Fprint(e.Out, "\a")
				} else {
					printCandidates(cands)
				}
			}
		case 27: // escape sequence
			r2, _, err := reader.ReadRune()
			if err != nil {
				continue
			}
			if r2 != '[' && r2 != 'O' {
				continue
			}
			seq := ""
			for {
				r3, _, err := reader.ReadRune()
				if err != nil {
					break
				}
				seq += string(r3)
				if (r3 >= 'A' && r3 <= 'Z') || r3 == '~' {
					break
				}
			}
			switch seq {
			case "A": // up
				if len(e.History) > 0 && histIdx > 0 {
					if histIdx == len(e.History) {
						draft = string(buf)
					}
					histIdx--
					buf = []rune(e.History[histIdx])
					cursor = len(buf)
					redraw()
				}
			case "B": // down
				if histIdx < len(e.History) {
					histIdx++
					if histIdx == len(e.History) {
						buf = []rune(draft)
					} else {
						buf = []rune(e.History[histIdx])
					}
					cursor = len(buf)
					redraw()
				}
			case "C": // right
				if cursor < len(buf) {
					cursor++
					redraw()
				}
			case "D": // left
				if cursor > 0 {
					cursor--
					redraw()
				}
			case "H", "1~":
				cursor = 0
				redraw()
			case "F", "4~":
				cursor = len(buf)
				redraw()
			case "3~": // delete
				if cursor < len(buf) {
					buf = append(buf[:cursor], buf[cursor+1:]...)
					redraw()
				}
			}
		default:
			if r >= 32 && r != 127 {
				buf = append(buf, 0)
				copy(buf[cursor+1:], buf[cursor:])
				buf[cursor] = r
				cursor++
				redraw()
			}
		}
	}
}

// ReadBlock reads configuration lines until a line containing EOF or "." or
// end-of-input. It is used by "load ... terminal".
func (e *Editor) ReadBlock() (string, error) {
	var lines []string
	for {
		line, err := e.getReader().ReadString('\n')
		trimmed := strings.TrimRight(line, "\r\n")
		if trimmed == "EOF" || trimmed == "." {
			break
		}
		if err != nil {
			if trimmed != "" {
				lines = append(lines, trimmed)
			}
			if err == io.EOF {
				break
			}
			return "", err
		}
		lines = append(lines, trimmed)
	}
	return strings.Join(lines, "\n") + "\n", nil
}

func replaceToken(buf *[]rune, cursor *int, startByte int, text string) {
	// startByte is a byte offset in the current buffer's string form.
	s := string(*buf)
	startRune := utf8.RuneCountInString(s[:startByte])
	old := append([]rune(nil), (*buf)[startRune:*cursor]...)
	_ = old
	repl := []rune(text)
	out := append([]rune(nil), (*buf)[:startRune]...)
	out = append(out, repl...)
	out = append(out, (*buf)[*cursor:]...)
	*buf = out
	*cursor = startRune + len(repl)
}

func commonPrefix(cands []Candidate) string {
	if len(cands) == 0 {
		return ""
	}
	prefix := cands[0].Text
	for _, cand := range cands[1:] {
		for !strings.HasPrefix(cand.Text, prefix) {
			_, size := utf8.DecodeLastRuneInString(prefix)
			if size == 0 {
				return ""
			}
			prefix = prefix[:len(prefix)-size]
		}
	}
	return prefix
}
