package v1

import (
	"encoding/hex"
	"fmt"
	"io"
	"strings"
	"time"
)

// Writes rich textual representation of the current protocol internal state to supplied io writer (for debugging/inspection)
func (protocol *Protocol) DumpState(outputDestination io.Writer) (err error) {
	if protocol == nil {
		err = fmt.Errorf("cannot dump state on an uninitialized protocol object")
		return
	}

	const notSet string = "[not set]"
	const sectionSeparator string = "==========================================\n"

	var outputText strings.Builder

	outputText.WriteString(sectionSeparator)
	outputText.WriteString("Protocol Object Info:\n")

	outputText.WriteString("  Mode: ")
	if protocol.mode != "" {
		outputText.WriteString(protocol.mode)
	} else {
		outputText.WriteString(notSet)
	}
	outputText.WriteString("\n")

	outputText.WriteString("  Init Time: ")
	if !protocol.packetTime.IsZero() {
		outputText.WriteString(protocol.packetTime.Format(time.RFC3339Nano))
	} else {
		outputText.WriteString(notSet)
	}
	outputText.WriteString("\n")

	outputText.WriteString("  Validity Window: ")
	if protocol.maxTimeSkew > 0 {
		outputText.WriteString(protocol.maxTimeSkew.String())
	} else {
		outputText.WriteString(notSet)
	}
	outputText.WriteString("\n")

	outputText.WriteString(sectionSeparator)
	outputText.WriteString("Protocol Build State:\n")

	outputText.WriteString("  Raw Text Message: ")
	if protocol.rawMessage != "" {
		outputText.WriteString(protocol.rawMessage)
		outputText.WriteString("\n")
	} else {
		outputText.WriteString(notSet)
		outputText.WriteString("\n")
	}
	outputText.WriteString("\n")

	// -------------------------------------------------------------- //
	// -------------------------------------------------------------- //

	outputText.WriteString("  Inner Payload Fields:\n")

	outputText.WriteString("    Next Length: ")
	fmt.Fprintf(&outputText, "%d", protocol.inner.messageLen)
	outputText.WriteString("\n")

	outputText.WriteString("    Message: ")
	if len(protocol.inner.message) > 0 {
		fmt.Fprintf(&outputText, "(len: %d byte(s)) ", len(protocol.inner.message))
		outputText.WriteString("\n")
		outputText.WriteString(hex.Dump(protocol.inner.message))
	} else {
		outputText.WriteString(notSet)
		outputText.WriteString("\n")
	}

	outputText.WriteString("    Terminator: ")
	fmt.Fprintf(&outputText, "0x%02X", protocol.inner.terminator)
	outputText.WriteString("\n")

	outputText.WriteString("    Padding: ")
	if len(protocol.inner.padding) > 0 {
		fmt.Fprintf(&outputText, "(len: %d byte(s)) ", len(protocol.inner.padding))
		outputText.WriteString("\n")
		outputText.WriteString(hex.Dump(protocol.inner.padding))
	} else {
		outputText.WriteString(notSet)
		outputText.WriteString("\n")
	}

	outputText.WriteString("  Inner Payload Bytes: ")
	if len(protocol.innerPayload) > 0 {
		fmt.Fprintf(&outputText, "(len: %d byte(s)) ", len(protocol.innerPayload))
		outputText.WriteString("\n")
		outputText.WriteString(hex.Dump(protocol.innerPayload))
	} else {
		outputText.WriteString(notSet)
		outputText.WriteString("\n")
	}

	outputText.WriteString("\n")

	// -------------------------------------------------------------- //
	// -------------------------------------------------------------- //

	outputText.WriteString("  Outer Payload Fields:\n")
	outputText.WriteString("    Version ID: ")
	fmt.Fprintf(&outputText, "%d", protocol.outer.versionID)
	outputText.WriteString("\n")
	outputText.WriteString("    Timestamp: ")
	fmt.Fprintf(&outputText, "%d", protocol.outer.timestamp)
	outputText.WriteString("\n")
	outputText.WriteString("    Nonce: ")
	if len(protocol.outer.nonce) > 0 {
		fmt.Fprintf(&outputText, "(len: %d byte(s)) ", len(protocol.outer.nonce))
		outputText.WriteString("\n")
		outputText.WriteString(hex.Dump(protocol.outer.nonce))
	} else {
		outputText.WriteString(notSet)
	}
	outputText.WriteString("\n")
	outputText.WriteString("    Ciphertext: ")
	if len(protocol.outer.ciphertext) > 0 {
		fmt.Fprintf(&outputText, "(len: %d byte(s)) ", len(protocol.outer.ciphertext))
		outputText.WriteString("\n")
		outputText.WriteString(hex.Dump(protocol.outer.ciphertext))
	} else {
		outputText.WriteString(notSet)
	}
	outputText.WriteString("\n")

	outputText.WriteString("  Outer Payload Bytes: ")
	if len(protocol.outerPayload) > 0 {
		fmt.Fprintf(&outputText, "(len: %d byte(s)) ", len(protocol.outerPayload))
		outputText.WriteString("\n")
		outputText.WriteString(hex.Dump(protocol.outerPayload))
	} else {
		outputText.WriteString(notSet)
		outputText.WriteString("\n")
	}

	outputText.WriteString(sectionSeparator)

	outData := []byte(outputText.String())
	for len(outData) > 0 {
		var n int
		n, err = outputDestination.Write(outData)
		if err != nil {
			err = fmt.Errorf("failed write to destination: %w", err)
			return
		}
		outData = outData[n:]
	}
	return
}
