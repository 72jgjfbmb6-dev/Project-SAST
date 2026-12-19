package main

import (
	"encoding/csv"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/netip"
	"os"
	"slices"
	"strconv"
	"strings"
	"time"
)

type options struct {
	method    string
	minStatus int
}

type record struct {
	timestamp time.Time
	client    netip.Addr
	method    string
	status    int
}

type summary struct {
	Rows          int            `json:"rows"`
	Matched       int            `json:"matched"`
	UniqueClients int            `json:"unique_clients"`
	ByMethod      map[string]int `json:"by_method"`
	ByStatus      map[string]int `json:"by_status"`
	FirstSeenUTC  *time.Time     `json:"first_seen_utc,omitempty"`
	LastSeenUTC   *time.Time     `json:"last_seen_utc,omitempty"`
}

func main() {
	os.Exit(run(os.Args[1:], os.Stdin, os.Stdout, os.Stderr))
}

func run(args []string, input io.Reader, output, diagnostics io.Writer) int {
	flags := flag.NewFlagSet("http-log-summary", flag.ContinueOnError)
	flags.SetOutput(diagnostics)
	var opts options
	flags.StringVar(&opts.method, "method", "", "only include the specified HTTP method")
	flags.IntVar(&opts.minStatus, "min-status", 100, "only include responses at or above this status")
	flags.Usage = func() {
		fmt.Fprintln(diagnostics, "Usage: http-log-summary [-method GET] [-min-status 400] < logs.csv")
		flags.PrintDefaults()
	}
	if err := flags.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if flags.NArg() != 0 || opts.minStatus < 100 || opts.minStatus > 599 ||
		(opts.method != "" && !validMethod(opts.method)) {
		fmt.Fprintln(diagnostics, "Invalid arguments. Use stdin and a minimum status from 100 to 599.")
		flags.Usage()
		return 2
	}
	opts.method = strings.ToUpper(opts.method)

	result, err := summarize(input, opts)
	if err != nil {
		fmt.Fprintf(diagnostics, "CSV: %v\n", err)
		return 2
	}
	encoder := json.NewEncoder(output)
	encoder.SetIndent("", "  ")
	if err := encoder.Encode(result); err != nil {
		fmt.Fprintf(diagnostics, "Write report: %v\n", err)
		return 2
	}
	return 0
}

func summarize(input io.Reader, opts options) (summary, error) {
	result := summary{ByMethod: make(map[string]int), ByStatus: make(map[string]int)}
	clients := make(map[netip.Addr]struct{})
	reader := csv.NewReader(input)
	reader.FieldsPerRecord = 4

	header, err := reader.Read()
	if err != nil {
		if errors.Is(err, io.EOF) {
			return result, errors.New("empty input, expected a header")
		}
		return result, fmt.Errorf("read header: %w", err)
	}
	header[0] = strings.TrimPrefix(header[0], "\uFEFF")
	if !slices.Equal(header, []string{"timestamp", "ip", "method", "status"}) {
		return result, errors.New("expected header timestamp,ip,method,status")
	}

	for {
		fields, err := reader.Read()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return result, err
		}
		line, _ := reader.FieldPos(0)
		entry, err := parseRecord(fields)
		if err != nil {
			return result, fmt.Errorf("line %d: %w", line, err)
		}
		result.Rows++
		if entry.status < opts.minStatus || (opts.method != "" && entry.method != opts.method) {
			continue
		}
		result.Matched++
		result.ByMethod[entry.method]++
		result.ByStatus[strconv.Itoa(entry.status)]++
		clients[entry.client] = struct{}{}
		if result.FirstSeenUTC == nil || entry.timestamp.Before(*result.FirstSeenUTC) {
			result.FirstSeenUTC = &entry.timestamp
		}
		if result.LastSeenUTC == nil || entry.timestamp.After(*result.LastSeenUTC) {
			result.LastSeenUTC = &entry.timestamp
		}
	}
	result.UniqueClients = len(clients)
	return result, nil
}

func parseRecord(fields []string) (record, error) {
	timestamp, err := time.Parse(time.RFC3339, strings.TrimSpace(fields[0]))
	if err != nil {
		return record{}, errors.New("timestamp must use RFC3339, including the time zone")
	}
	client, err := netip.ParseAddr(strings.TrimSpace(fields[1]))
	if err != nil || client.Zone() != "" {
		return record{}, errors.New("invalid IPv4 or IPv6 address")
	}
	method := strings.TrimSpace(fields[2])
	if !validMethod(method) {
		return record{}, errors.New("invalid HTTP method")
	}
	status, err := strconv.Atoi(strings.TrimSpace(fields[3]))
	if err != nil || status < 100 || status > 599 {
		return record{}, errors.New("HTTP status must be an integer from 100 to 599")
	}
	return record{timestamp.UTC(), client.Unmap(), strings.ToUpper(method), status}, nil
}

func validMethod(value string) bool {
	const token = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789!#$%&'*+-.^_`|~"
	return value != "" && strings.IndexFunc(value, func(r rune) bool {
		return !strings.ContainsRune(token, r)
	}) == -1
}
