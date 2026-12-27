// The go-coap server for ../run.py: go-coap PORT
package main

import (
	"log"
	"os"
	"strconv"
	"strings"
	"sync/atomic"

	"github.com/plgd-dev/go-coap/v3/message"
	"github.com/plgd-dev/go-coap/v3/message/codes"
	"github.com/plgd-dev/go-coap/v3/mux"
	"github.com/plgd-dev/go-coap/v3/net"
	"github.com/plgd-dev/go-coap/v3/options"
	"github.com/plgd-dev/go-coap/v3/udp"
)

func answer(w mux.ResponseWriter, text string) {
	if err := w.SetResponse(codes.Content, message.TextPlain, strings.NewReader(text)); err != nil {
		log.Print(err)
	}
}

func main() {
	var runs atomic.Int64
	router := mux.NewRouter()
	temperature := func(w mux.ResponseWriter, _ *mux.Message) { answer(w, "22.3 C") }
	count := func(w mux.ResponseWriter, _ *mux.Message) { answer(w, strconv.FormatInt(runs.Add(1), 10)) }
	if err := router.Handle("/temperature", mux.HandlerFunc(temperature)); err != nil {
		log.Fatal(err)
	}
	if err := router.Handle("/count", mux.HandlerFunc(count)); err != nil {
		log.Fatal(err)
	}
	socket, err := net.NewListenUDP("udp4", "127.0.0.1:"+os.Args[1])
	if err != nil {
		log.Fatal(err)
	}
	log.Fatal(udp.NewServer(options.WithMux(router)).Serve(socket))
}
