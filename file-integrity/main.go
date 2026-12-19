package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
)

const (
	success       = 0
	digestDiffers = 1
	commandError  = 2
)

func main() {
	os.Exit(run(os.Args[1:], os.Stdin, os.Stdout, os.Stderr))
}

func run(args []string, input io.Reader, output, diagnostics io.Writer) int {
	flags := flag.NewFlagSet("file-integrity", flag.ContinueOnError)
	flags.SetOutput(diagnostics)
	expectedHex := flags.String("expect", "", "expected SHA-256 digest in hexadecimal")
	flags.Usage = func() {
		fmt.Fprintln(diagnostics, "Usage: file-integrity [-expect SHA256] < file")
		flags.PrintDefaults()
	}
	if err := flags.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return success
		}
		return commandError
	}
	if flags.NArg() != 0 {
		flags.Usage()
		return commandError
	}

	var expected []byte
	var verify bool
	flags.Visit(func(option *flag.Flag) { verify = option.Name == "expect" })
	if verify {
		if len(*expectedHex) != sha256.Size*2 {
			fmt.Fprintln(diagnostics, "Expected digest must contain 64 hexadecimal digits.")
			return commandError
		}
		var err error
		expected, err = hex.DecodeString(*expectedHex)
		if err != nil {
			fmt.Fprintln(diagnostics, "Expected digest contains invalid hexadecimal characters.")
			return commandError
		}
	}

	hash := sha256.New()
	if _, err := io.Copy(hash, input); err != nil {
		fmt.Fprintf(diagnostics, "Read input: %v\n", err)
		return commandError
	}
	digest := hash.Sum(nil)
	if !verify {
		if _, err := fmt.Fprintf(output, "%x\n", digest); err != nil {
			fmt.Fprintf(diagnostics, "Write digest: %v\n", err)
			return commandError
		}
		return success
	}
	if !bytes.Equal(digest, expected) {
		fmt.Fprintf(diagnostics, "MISMATCH\nExpected: %x\nActual:   %x\n", expected, digest)
		return digestDiffers
	}
	if _, err := fmt.Fprintf(output, "MATCH %x\n", digest); err != nil {
		fmt.Fprintf(diagnostics, "Write result: %v\n", err)
		return commandError
	}
	return success
}
