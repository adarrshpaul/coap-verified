// Reads one datagram in hex per line, and writes how go-coap reads it. See ../run.py.
package main

import (
	"bufio"
	"encoding/hex"
	"fmt"
	"os"
	"strings"

	"github.com/plgd-dev/go-coap/v3/message"
	"github.com/plgd-dev/go-coap/v3/udp/coder"
)

func read(line string) (text string) {
	defer func() {
		if recover() != nil {
			text = "other-error"
		}
	}()
	data, _ := hex.DecodeString(line)
	m := message.Message{Options: make(message.Options, 0, 512)}
	if _, err := coder.DefaultCoder.Decode(data, &m); err != nil {
		return "error"
	}
	options := make([]string, 0, len(m.Options))
	for _, o := range m.Options {
		options = append(options, fmt.Sprintf("%d=%x", o.ID, o.Value))
	}
	return fmt.Sprintf("%d %d %d %x %s %x", m.Type, m.Code, uint16(m.MessageID), []byte(m.Token), strings.Join(options, ","), m.Payload)
}

func main() {
	lines := bufio.NewScanner(os.Stdin)
	lines.Buffer(nil, 1<<20)
	for lines.Scan() {
		fmt.Println(read(lines.Text()))
	}
}
