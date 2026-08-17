package main

import (
	"context"
	"flag"
	"fmt"
	"log"
	"os"
	"time"

	"github.com/zhh2001/p4runtime-go-controller/client"
	"github.com/zhh2001/p4runtime-go-controller/codec"
	"github.com/zhh2001/p4runtime-go-controller/pipeline"
	"github.com/zhh2001/p4runtime-go-controller/tableentry"
)

const (
	ipv4Table     = "MyIngress.ipv4_lpm"
	ipv4Action    = "MyIngress.set_ecmp"
	nextHopTable  = "MyIngress.ecmp_nhop"
	nextHopAction = "MyIngress.set_nhop"
)

type routeConfig struct {
	prefix    string
	prefixLen int32
	base      uint64
	size      uint64
}

type nextHopConfig struct {
	member uint64
	dstMAC string
	srcMAC string
	port   uint64
}

type switchConfig struct {
	name     string
	address  string
	deviceID uint64
	routes   []routeConfig
	nextHops []nextHopConfig
}

var switchConfigs = []switchConfig{
	{
		name:     "s1",
		address:  "127.0.0.1:50051",
		deviceID: 1,
		routes: []routeConfig{
			{prefix: "10.0.1.0", prefixLen: 24, base: 1, size: 1},
			{prefix: "10.0.4.0", prefixLen: 24, base: 100, size: 2},
		},
		nextHops: []nextHopConfig{
			{member: 1, dstMAC: "02:00:00:00:01:01", srcMAC: "02:00:00:01:01:01", port: 1},
			{member: 100, dstMAC: "02:00:00:02:01:01", srcMAC: "02:00:00:01:02:01", port: 2},
			{member: 101, dstMAC: "02:00:00:03:01:01", srcMAC: "02:00:00:01:03:01", port: 3},
		},
	},
	{
		name:     "s2",
		address:  "127.0.0.1:50052",
		deviceID: 2,
		routes: []routeConfig{
			{prefix: "10.0.1.0", prefixLen: 24, base: 1, size: 1},
			{prefix: "10.0.4.0", prefixLen: 24, base: 2, size: 1},
		},
		nextHops: []nextHopConfig{
			{member: 1, dstMAC: "02:00:00:01:02:01", srcMAC: "02:00:00:02:01:01", port: 1},
			{member: 2, dstMAC: "02:00:00:04:02:01", srcMAC: "02:00:00:02:02:01", port: 2},
		},
	},
	{
		name:     "s3",
		address:  "127.0.0.1:50053",
		deviceID: 3,
		routes: []routeConfig{
			{prefix: "10.0.1.0", prefixLen: 24, base: 1, size: 1},
			{prefix: "10.0.4.0", prefixLen: 24, base: 2, size: 1},
		},
		nextHops: []nextHopConfig{
			{member: 1, dstMAC: "02:00:00:01:03:01", srcMAC: "02:00:00:03:01:01", port: 1},
			{member: 2, dstMAC: "02:00:00:04:03:01", srcMAC: "02:00:00:03:02:01", port: 2},
		},
	},
	{
		name:     "s4",
		address:  "127.0.0.1:50054",
		deviceID: 4,
		routes: []routeConfig{
			{prefix: "10.0.1.0", prefixLen: 24, base: 100, size: 2},
			{prefix: "10.0.4.0", prefixLen: 24, base: 1, size: 1},
		},
		nextHops: []nextHopConfig{
			{member: 1, dstMAC: "02:00:00:00:04:02", srcMAC: "02:00:00:04:01:01", port: 1},
			{member: 100, dstMAC: "02:00:00:02:02:01", srcMAC: "02:00:00:04:02:01", port: 2},
			{member: 101, dstMAC: "02:00:00:03:02:01", srcMAC: "02:00:00:04:03:01", port: 3},
		},
	},
}

func main() {
	log.SetFlags(0)
	if err := run(); err != nil {
		log.Fatal(err)
	}
}

func run() error {
	p4infoPath := flag.String("p4info", "", "P4Info text protobuf path")
	deviceConfigPath := flag.String("device-config", "", "BMv2 JSON device configuration path")
	flag.Parse()

	if flag.NArg() != 0 {
		return fmt.Errorf("unexpected argument %q", flag.Arg(0))
	}
	if *p4infoPath == "" || *deviceConfigPath == "" {
		return fmt.Errorf("--p4info and --device-config are required")
	}

	p, err := loadPipeline(*p4infoPath, *deviceConfigPath)
	if err != nil {
		return err
	}

	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()

	for _, sw := range switchConfigs {
		if err := programSwitch(ctx, p, sw); err != nil {
			return err
		}
	}

	fmt.Printf("programmed %d switches\n", len(switchConfigs))
	return nil
}

func loadPipeline(p4infoPath, deviceConfigPath string) (*pipeline.Pipeline, error) {
	p4info, err := os.ReadFile(p4infoPath)
	if err != nil {
		return nil, fmt.Errorf("read P4Info: %w", err)
	}
	deviceConfig, err := os.ReadFile(deviceConfigPath)
	if err != nil {
		return nil, fmt.Errorf("read device config: %w", err)
	}

	p, err := pipeline.LoadText(p4info, deviceConfig)
	if err != nil {
		return nil, fmt.Errorf("load pipeline: %w", err)
	}
	return p, nil
}

func programSwitch(ctx context.Context, p *pipeline.Pipeline, sw switchConfig) error {
	switchCtx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()

	c, err := client.Dial(switchCtx, sw.address,
		client.WithDeviceID(sw.deviceID),
		client.WithElectionID(client.ElectionID{Low: 1}),
		client.WithInsecure(),
	)
	if err != nil {
		return fmt.Errorf("%s: connect: %w", sw.name, err)
	}
	defer func() { _ = c.Close() }()

	if err := c.BecomePrimary(switchCtx); err != nil {
		return fmt.Errorf("%s: arbitration: %w", sw.name, err)
	}
	if _, err := c.SetPipeline(switchCtx, p, client.SetPipelineOptions{
		Action:     client.PipelineVerifyAndCommit,
		NoFallback: true,
	}); err != nil {
		return fmt.Errorf("%s: install pipeline: %w", sw.name, err)
	}

	for _, route := range sw.routes {
		if err := installRoute(switchCtx, c, p, route); err != nil {
			return fmt.Errorf("%s: %w", sw.name, err)
		}
	}
	for _, nextHop := range sw.nextHops {
		if err := installNextHop(switchCtx, c, p, nextHop); err != nil {
			return fmt.Errorf("%s: %w", sw.name, err)
		}
	}

	if err := verifyEntryCount(switchCtx, c, p, ipv4Table, len(sw.routes)); err != nil {
		return fmt.Errorf("%s: %w", sw.name, err)
	}
	if err := verifyEntryCount(switchCtx, c, p, nextHopTable, len(sw.nextHops)); err != nil {
		return fmt.Errorf("%s: %w", sw.name, err)
	}
	return nil
}

func installRoute(ctx context.Context, c *client.Client, p *pipeline.Pipeline, route routeConfig) error {
	prefix, err := codec.IPv4(route.prefix)
	if err != nil {
		return fmt.Errorf("encode route %s/%d: %w", route.prefix, route.prefixLen, err)
	}
	base, err := codec.EncodeUint(route.base, 16)
	if err != nil {
		return fmt.Errorf("encode ECMP base %d: %w", route.base, err)
	}
	size, err := codec.EncodeUint(route.size, 16)
	if err != nil {
		return fmt.Errorf("encode ECMP size %d: %w", route.size, err)
	}

	entry, err := tableentry.NewBuilder(p, ipv4Table).
		Match("hdr.ipv4.dstAddr", tableentry.LPM(prefix, route.prefixLen)).
		Action(ipv4Action,
			tableentry.Param("base", base),
			tableentry.Param("size", size)).
		Build()
	if err != nil {
		return fmt.Errorf("build route %s/%d: %w", route.prefix, route.prefixLen, err)
	}
	if err := c.WriteTableEntry(ctx, client.UpdateInsert, entry); err != nil {
		return fmt.Errorf("install route %s/%d: %w", route.prefix, route.prefixLen, err)
	}
	return nil
}

func installNextHop(ctx context.Context, c *client.Client, p *pipeline.Pipeline, nextHop nextHopConfig) error {
	member, err := codec.EncodeUint(nextHop.member, 16)
	if err != nil {
		return fmt.Errorf("encode ECMP member %d: %w", nextHop.member, err)
	}
	dstMAC, err := codec.MAC(nextHop.dstMAC)
	if err != nil {
		return fmt.Errorf("encode destination MAC for member %d: %w", nextHop.member, err)
	}
	srcMAC, err := codec.MAC(nextHop.srcMAC)
	if err != nil {
		return fmt.Errorf("encode source MAC for member %d: %w", nextHop.member, err)
	}
	port, err := codec.EncodeUint(nextHop.port, 9)
	if err != nil {
		return fmt.Errorf("encode port for member %d: %w", nextHop.member, err)
	}

	entry, err := tableentry.NewBuilder(p, nextHopTable).
		Match("meta.ecmp_member", tableentry.Exact(member)).
		Action(nextHopAction,
			tableentry.Param("dst_mac", dstMAC),
			tableentry.Param("src_mac", srcMAC),
			tableentry.Param("port", port)).
		Build()
	if err != nil {
		return fmt.Errorf("build next hop %d: %w", nextHop.member, err)
	}
	if err := c.WriteTableEntry(ctx, client.UpdateInsert, entry); err != nil {
		return fmt.Errorf("install next hop %d: %w", nextHop.member, err)
	}
	return nil
}

func verifyEntryCount(ctx context.Context, c *client.Client, p *pipeline.Pipeline, tableName string, expected int) error {
	table, ok := p.Table(tableName)
	if !ok {
		return fmt.Errorf("table %q not found in P4Info", tableName)
	}
	entries, err := c.ReadTableEntries(ctx, table.ID)
	if err != nil {
		return fmt.Errorf("read table %q: %w", tableName, err)
	}

	count := 0
	for _, entry := range entries {
		if entry != nil && !entry.GetIsDefaultAction() {
			count++
		}
	}
	if count != expected {
		return fmt.Errorf("table %q has %d entries, want %d", tableName, count, expected)
	}
	return nil
}
