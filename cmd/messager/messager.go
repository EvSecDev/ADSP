package main

import (
	"adsp/protocol"
	v1 "adsp/protocol/v1"
	"flag"
	"fmt"
	"net"
	"os"
	"strconv"
	"time"
)

func main() {
	const encKeyVariable string = "ADSP_ENC_KEY"
	const defaultVersion int = int(v1.VersionID)
	const defaultPort int = 1818
	const defaultTimeWindow time.Duration = v1.DefaultTimeWindow

	var rawLocalAddr string
	var rawRemoteAddr string
	var port int
	var message string
	var versionID int
	var rawTimeWindow string
	var showVersions bool
	usage := `Simple CLI Messaging Utility
  Sends/Receives text messages using the ADS protocol

Environment Variables:
  ADSP_ENC_KEY=<32 bytes>      Symmetric encryption key for encrypting/decrypting packets

Options:
  -l, --local-addr  <string>   Use this address to listen for packets
  -r, --remote-addr <string>   Use this address to send packets [default: localhost]
  -p, --port        <int>      Use this UDP port for send/receive [default: ` + strconv.Itoa(defaultPort) + `]
  -m, --message     <string>   Use this text as message to send [default hello]
  -i, --version-id  <int>      Use this version ID for packets [default: ` + strconv.Itoa(defaultVersion) + `]
  -t, --time-window <dur>      Use this as the maximum time drift allowed in the packet timestamp [default: ` + defaultTimeWindow.String() + `]
  -V, --versions               Show available version IDs
  -h, --help                   Print this help menu

ADSP home page: <https://github.com/EvSecDev/ADSP>
`
	flag.StringVar(&rawLocalAddr, "l", "", "")
	flag.StringVar(&rawLocalAddr, "local-addr", "", "")
	flag.StringVar(&rawRemoteAddr, "r", "localhost", "")
	flag.StringVar(&rawRemoteAddr, "remote-addr", "localhost", "")
	flag.IntVar(&port, "p", defaultPort, "")
	flag.IntVar(&port, "port", defaultPort, "")
	flag.StringVar(&message, "m", "hello", "")
	flag.StringVar(&message, "message", "hello", "")
	flag.IntVar(&versionID, "i", defaultVersion, "")
	flag.IntVar(&versionID, "version-id", defaultVersion, "")
	flag.StringVar(&rawTimeWindow, "t", defaultTimeWindow.String(), "")
	flag.StringVar(&rawTimeWindow, "time-window", defaultTimeWindow.String(), "")
	flag.BoolVar(&showVersions, "V", false, "")
	flag.BoolVar(&showVersions, "versions", false, "")

	flag.Usage = func() { fmt.Printf("Usage: %s [OPTIONS]...\n%s", os.Args[0], usage) }
	flag.Parse()

	if showVersions {
		ids := protocol.ShowRegisteredVersions()
		fmt.Printf("Version IDs: %v\n", ids)
		return
	}

	if port > 65535 || port < 1 {
		fmt.Fprintf(os.Stderr, "Port out of range\n")
		os.Exit(1)
	}

	packetTimeWindow, err := time.ParseDuration(rawTimeWindow)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Invalid time window: %v\n", err)
		os.Exit(1)
	}

	// Get encryption key (need for both sides)
	encryptionKey := os.Getenv(encKeyVariable)
	if encryptionKey == "" {
		fmt.Fprintf(os.Stderr, "Encryption key not found in environment variable '%s'\n", encKeyVariable)
		os.Exit(1)
	}

	if rawLocalAddr != "" {
		// Receive mode
		socket := net.JoinHostPort(rawLocalAddr, strconv.Itoa(port))
		localAddr, err := net.ResolveUDPAddr("udp", socket)
		if err != nil {
			fmt.Fprintf(os.Stderr, "Invalid local address: %v\n", err)
			os.Exit(1)
		}

		conn, err := net.ListenUDP(localAddr.Network(), localAddr)
		if err != nil {
			fmt.Fprintf(os.Stderr, "Failed to open listening socket: %v\n", err)
			os.Exit(1)
		}
		defer func() {
			_ = conn.Close()
		}()

		fmt.Printf("Listening for packets on %s\n", localAddr.String())

		buf := make([]byte, 65535)
		for {
			n, remoteAddr, err := conn.ReadFromUDP(buf)
			if err != nil {
				fmt.Fprintf(os.Stderr, "Failed reading UDP packet: %v\n", err)
				continue
			}

			packet := make([]byte, n)
			copy(packet, buf[:n])

			message, err := protocol.Extract(packet, []byte(encryptionKey), packetTimeWindow)
			if err != nil {
				fmt.Fprintf(os.Stderr, "Failed to extract packet payload received from %s: %v\n",
					remoteAddr.String(), err,
				)
				continue
			}

			fmt.Printf("Successfully received message '%s' from %s\n", message, remoteAddr.String())
		}
	} else if rawRemoteAddr != "" {
		// Send mode
		socket := net.JoinHostPort(rawRemoteAddr, strconv.Itoa(port))
		remoteAddr, err := net.ResolveUDPAddr("udp", socket)
		if err != nil {
			fmt.Fprintf(os.Stderr, "Invalid remote address: %v\n", err)
			os.Exit(1)
		}

		conn, err := net.Dial(remoteAddr.Network(), remoteAddr.String())
		if err != nil {
			fmt.Fprintf(os.Stderr, "Failed to dial remote socket: %v\n", err)
			os.Exit(1)
		}
		defer func() {
			_ = conn.Close()
		}()

		packet, err := protocol.Create(message, []byte(encryptionKey), uint8(versionID))
		if err != nil {
			fmt.Fprintf(os.Stderr, "Failed to create packet payload: %v\n", err)
			os.Exit(1)
		}

		for len(packet) > 0 {
			var n int
			n, err = conn.Write(packet)
			if err != nil {
				fmt.Fprintf(os.Stderr, "Failed write to socket: %v\n", err)
				os.Exit(1)
			}
			packet = packet[n:]
		}
		_ = conn.Close()
		fmt.Printf("Successfully sent message '%s' to destination %s\n", message, remoteAddr.String())
	} else {
		fmt.Fprintf(os.Stderr, "Unsupported combinations of arguments\n")
		os.Exit(1)
	}
}
