package main

import (
	"context"
	_ "embed"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"

	tk "github.com/tillitis/tkeyclient"
	"golang.org/x/crypto/ssh/agent"
)

//go:embed device-app/tkey-hybrid-signer.bin
var deviceImage []byte

const (
	ussPrefix            = "tkey-hybrid-ssh-agent:v1:mldsa87-p384\x00"
	deviceTimeoutSeconds = 120
)

func main() {
	port := flag.String("device", "", "TKey serial device (auto-detect by default)")
	path := flag.String("agent-path", "", "Unix socket path in a private directory")
	ussFile := flag.String("uss-file", "", "append raw USS bytes from FILE at app load")
	flag.Parse()
	if flag.NArg() != 0 {
		flag.Usage()
		os.Exit(2)
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := run(ctx, *port, *path, *ussFile); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func run(ctx context.Context, port, path, ussFile string) error {
	if path == "" {
		dir, err := os.MkdirTemp("", "tkey-hybrid-agent-")
		if err != nil {
			return err
		}
		defer os.Remove(dir)
		path = filepath.Join(dir, "agent.sock")
	}
	dir, err := os.Stat(filepath.Dir(path))
	if err != nil {
		return err
	}
	if !dir.IsDir() || dir.Mode().Perm()&0077 != 0 {
		return errors.New("agent socket must be in a private directory (mode 0700)")
	}
	listener, err := net.Listen("unix", path)
	if err != nil {
		return fmt.Errorf("listen on agent socket: %w", err)
	}
	defer listener.Close()
	if err := os.Chmod(path, 0600); err != nil {
		return fmt.Errorf("set agent socket permissions: %w", err)
	}
	stopListener := context.AfterFunc(ctx, func() { listener.Close() })
	defer stopListener()

	if port == "" {
		port, err = tk.DetectSerialPort(false)
		if err != nil {
			return fmt.Errorf("detect TKey: %w", err)
		}
	}
	key := tk.New()
	tk.SilenceLogging()
	if err := key.Connect(port, tk.NoRemoteClose()); err != nil {
		return fmt.Errorf("connect TKey: %w", err)
	}
	defer key.Close()
	d := &device{key: key}
	rawKey, err := loadIdentity(d, ussFile)
	if err != nil {
		return err
	}
	publicKey, err := parsePublicKey(rawKey)
	if err != nil {
		return err
	}
	server := &hybridAgent{
		rawKey:    rawKey,
		publicKey: publicKey,
		signOnDevice: func(input []byte) ([]byte, error) {
			return d.sign(input, os.Stderr)
		},
	}

	fmt.Fprintf(os.Stderr, "Agent socket: %s\n", path)
	for {
		conn, err := listener.Accept()
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			return fmt.Errorf("accept agent connection: %w", err)
		}
		go func() {
			defer conn.Close()
			if err := agent.ServeAgent(server, conn); err != nil && !errors.Is(err, io.EOF) {
				fmt.Fprintln(os.Stderr, err)
			}
		}()
	}
}

func loadIdentity(d *device, ussFile string) ([]byte, error) {
	if err := d.key.SetReadTimeout(deviceTimeoutSeconds); err != nil {
		return nil, fmt.Errorf("set TKey read timeout: %w", err)
	}
	loader, err := d.key.FirmwareActive()
	if err != nil {
		return nil, fmt.Errorf("probe TKey loader: %w", err)
	}
	if !loader {
		return nil, errors.New("reconnect the TKey before starting the agent to load its SSH identity")
	}

	uss := []byte(ussPrefix)
	if ussFile != "" {
		userUSS, err := os.ReadFile(ussFile)
		if err != nil {
			clear(userUSS)
			return nil, fmt.Errorf("read USS: %w", err)
		}
		uss = append(uss, userUSS...)
		clear(userUSS)
	}
	err = d.key.LoadApp(deviceImage, uss)
	clear(uss)
	if err != nil {
		return nil, fmt.Errorf("load embedded hybrid device app: %w", err)
	}
	if err := d.checkIdentity(); err != nil {
		return nil, err
	}
	return d.publicKey()
}
