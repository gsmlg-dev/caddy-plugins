// caddy-vpn-client runs the same Go client core embedded by the Caddy VPN App.
package main

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/gsmlg-dev/caddy-plugins/vpn/client"
)

func main() {
	if err := run(os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
func run(args []string) error {
	global := flag.NewFlagSet("caddy-vpn-client", flag.ContinueOnError)
	configPath := global.String("config", "", "client JSON file")
	outbound := global.String("outbound", "", "named endpoint for probes")
	transport := global.String("protocol", "", "quic, h3, or h2 probe override")
	if err := global.Parse(args); err != nil {
		return err
	}
	if *configPath == "" {
		return errors.New("--config is required")
	}
	file, err := os.Open(*configPath)
	if err != nil {
		return err
	}
	defer file.Close()
	var cfg client.Config
	decoder := json.NewDecoder(io.LimitReader(file, 1<<20))
	decoder.DisallowUnknownFields()
	if err = decoder.Decode(&cfg); err != nil {
		return err
	}
	var trailing any
	if err = decoder.Decode(&trailing); err != io.EOF {
		return errors.New("configuration must contain one JSON object")
	}
	core, err := client.New(cfg)
	if err != nil {
		return err
	}
	defer core.Close()
	command := "run"
	rest := global.Args()
	if len(rest) > 0 {
		command = rest[0]
		rest = rest[1:]
	}
	if command == "validate" {
		return json.NewEncoder(os.Stdout).Encode(map[string]any{"valid": true})
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if command == "run" {
		if len(rest) != 0 {
			return errors.New("unexpected run arguments")
		}
		if err = core.Start(ctx); err != nil {
			return err
		}
		_ = json.NewEncoder(os.Stdout).Encode(map[string]any{"status": "running", "client": core.Status()})
		err = core.Wait(ctx)
		if errors.Is(err, context.Canceled) {
			return nil
		}
		return err
	}
	name := *outbound
	if name == "" {
		name = cfg.DefaultOutbound
	}
	remote, ok := cfg.Outbounds[name]
	if !ok {
		return errors.New("probe --outbound must name an endpoint")
	}
	if *transport != "" {
		remote.Protocols = []string{*transport}
	}
	flags := flag.NewFlagSet(command, flag.ContinueOnError)
	target := flags.String("target", "", "destination host:port")
	mode := flags.String("mode", "udp", "ip or udp")
	packet := flags.String("packet", "", "hex packet payload")
	data := flags.String("data", "", "hex TCP payload")
	receive := flags.Int("receive-bytes", 0, "TCP response length; default payload length")
	if err = flags.Parse(rest); err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	switch command {
	case "packet-probe":
		payload, err := hex.DecodeString(*packet)
		if err != nil {
			return err
		}
		session, err := client.DialPacket(ctx, remote, *mode, *target, 1280)
		if err != nil {
			return err
		}
		defer session.Close()
		if err = session.WritePacket(ctx, payload); err != nil {
			return err
		}
		reply, err := session.ReadPacket(ctx)
		if err != nil {
			return err
		}
		return json.NewEncoder(os.Stdout).Encode(map[string]any{"protocol": session.Protocol(), "packet_hex": hex.EncodeToString(reply), "info": session.Info()})
	case "tcp-probe", "probe":
		payload, err := hex.DecodeString(*data)
		if err != nil {
			return err
		}
		if len(payload) > 65535 {
			return errors.New("probe payload too large")
		}
		conn, err := client.DialTCP(ctx, remote, *target)
		if err != nil {
			return err
		}
		defer conn.Close()
		_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
		if _, err = conn.Write(payload); err != nil {
			return err
		}
		n := *receive
		if n == 0 {
			n = len(payload)
		}
		if n < 0 || n > 1<<20 {
			return errors.New("receive-bytes must be 0..1048576")
		}
		reply := make([]byte, n)
		if _, err = io.ReadFull(conn, reply); err != nil {
			return err
		}
		return json.NewEncoder(os.Stdout).Encode(map[string]any{"data_hex": hex.EncodeToString(reply)})
	default:
		return fmt.Errorf("unknown command %q; use run, validate, packet-probe or tcp-probe", command)
	}
}
