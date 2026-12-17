package config

import (
	"errors"
	"fmt"
	"slices"
	"time"
)

// ResolvedInstance represents one concrete (source agent, probe, target) schedule
// produced by expanding TestSets against Inventory.
type ResolvedInstance struct {
	TestSetName string
	ProbeName   string
	TargetName  string
	TargetAddr  string
	TargetAgent string
	TargetPort  uint16
	ListenerRef string
	Probe       ProbeDef
	Labels      map[string]string
	Triggers    []ResolvedTrigger
}

// ResolvedTrigger binds a compiled trigger to a concrete target probe.
type ResolvedTrigger struct {
	Name        string
	Def         TriggerDef
	Compiled    *CompiledTrigger
	TargetProbe ProbeDef
}

// ResolvedListener binds a listener definition onto a specific agent.
type ResolvedListener struct {
	Name string
	Def  ListenerDef
}

// AgentPlan is the merged per-agent configuration view after validation and fan-out.
type AgentPlan struct {
	AgentID   string
	Listeners []ResolvedListener
	Instances []ResolvedInstance
	EstPPS    float64
}

// CapacityError indicates a resource limit ceiling was exceeded (maps to CLI exit 73).
type CapacityError struct {
	AgentID string
	Limit   string
	Detail  string
}

func (e *CapacityError) Error() string { return e.Detail }

// ValidatedMesh holds the validated mesh, compiled egress evaluator, compiled
// triggers, dangling reference warnings, and per-agent resolved plans.
type ValidatedMesh struct {
	Mesh               *MeshConfig
	Inventory          *Inventory
	Limits             Limits
	Egress             *EgressEvaluator
	Triggers           map[string]*CompiledTrigger
	AgentPlans         map[string]*AgentPlan
	DanglingReferences []string
}

// ValidateMesh performs strict two-pass cross-object validation of MeshConfig + Inventory.
func ValidateMesh(mesh *MeshConfig, inv *Inventory) (*ValidatedMesh, error) {
	return ValidateMeshWithOptions(mesh, inv, false)
}

// ValidateMeshWithOptions validates MeshConfig + Inventory. When allowDanglingAgents
// is true (used during inventory updates/deletes), missing agent references in mesh
// are recorded in ValidatedMesh.DanglingReferences rather than blocking the commit,
// while capacity limits always fail with *CapacityError.
func ValidateMeshWithOptions(mesh *MeshConfig, inv *Inventory, allowDanglingAgents bool) (*ValidatedMesh, error) {
	if mesh == nil {
		return nil, errors.New("mesh config is nil")
	}
	if mesh.SchemaVersion != 1 {
		return nil, fmt.Errorf("unsupported mesh schema_version %d (want 1)", mesh.SchemaVersion)
	}
	if inv == nil {
		inv = &Inventory{Kind: KindInventory, SchemaVersion: 1, Agents: map[string]AgentEntry{}}
	}
	if inv.SchemaVersion != 1 {
		return nil, fmt.Errorf("unsupported inventory schema_version %d (want 1)", inv.SchemaVersion)
	}

	limits, err := ValidateLimits(mesh.Limits)
	if err != nil {
		return nil, err
	}

	// Pass 1: Validate identifiers, labels, inventory, listeners, probes, target groups, address sets.
	for name := range mesh.AddressSets {
		if err := ValidateIdentifier("address_set", name); err != nil {
			return nil, err
		}
	}
	egressEval, err := NewEgressEvaluator(mesh.EgressPolicy, mesh.AddressSets)
	if err != nil {
		return nil, err
	}

	for agentID, entry := range inv.Agents {
		if err := ValidateIdentifier("agent", agentID); err != nil {
			return nil, err
		}
		if err := validateLabels("agent."+agentID, entry.Labels); err != nil {
			return nil, err
		}
		for lname, ep := range entry.AdvertisedEndpoints {
			if err := ValidateIdentifier("advertised_endpoint", lname); err != nil {
				return nil, err
			}
			ip, isIP, err := ValidateTargetAddress(ep.Address)
			if err != nil {
				return nil, fmt.Errorf("agent %s advertised_endpoint %s: %w", agentID, lname, err)
			}
			if isIP {
				if dec := egressEval.Explain(ip); !dec.Allowed {
					return nil, fmt.Errorf("agent %s advertised_endpoint %s (%s) denied by egress policy: %s", agentID, lname, ep.Address, dec.Reason)
				}
			}
		}
	}

	for name, l := range mesh.Listeners {
		if err := ValidateIdentifier("listener", name); err != nil {
			return nil, err
		}
		if l.Protocol != "udp" && l.Protocol != "tcp" {
			return nil, fmt.Errorf("listener %s: invalid protocol %q (want udp or tcp)", name, l.Protocol)
		}
		if l.Port == 0 {
			return nil, fmt.Errorf("listener %s: port must be 1..65535", name)
		}
		if l.Auth != AuthHMAC && l.Auth != AuthNone {
			return nil, fmt.Errorf("listener %s: explicit auth (hmac|none) is required", name)
		}
		if l.Bind != "" {
			if _, err := ParseStrictIP(l.Bind); err != nil {
				return nil, fmt.Errorf("listener %s: invalid bind %q: %w", name, l.Bind, err)
			}
		}
		if l.ReplayStateTotal < 0 || l.ReplayStateTotal > limits.MaxReplayStatesTotal {
			return nil, fmt.Errorf("listener %s: replay_state_total %d out of range [0, %d]", name, l.ReplayStateTotal, limits.MaxReplayStatesTotal)
		}
		if l.ReplayStatePerSource < 0 || l.ReplayStatePerSource > limits.MaxReplayStatesPerSrc {
			return nil, fmt.Errorf("listener %s: replay_state_per_source %d out of range [0, %d]", name, l.ReplayStatePerSource, limits.MaxReplayStatesPerSrc)
		}
		if l.MaxConns < 0 || l.MaxConns > limits.MaxListenerConns {
			return nil, fmt.Errorf("listener %s: max_conns %d out of range [0, %d]", name, l.MaxConns, limits.MaxListenerConns)
		}
		if l.IdleTimeout.Duration < 0 {
			return nil, fmt.Errorf("listener %s: idle_timeout must be non-negative", name)
		}
	}

	for name, p := range mesh.Probes {
		if err := ValidateIdentifier("probe", name); err != nil {
			return nil, err
		}
		if err := validateProbe(name, p, mesh.Listeners); err != nil {
			return nil, err
		}
	}

	var dangling []string
	addDangling := func(msg string) {
		if !slices.Contains(dangling, msg) {
			dangling = append(dangling, msg)
		}
	}

	for name, tg := range mesh.TargetGroups {
		if err := ValidateIdentifier("target_group", name); err != nil {
			return nil, err
		}
		if len(tg.Targets) > limits.MaxTargetsPerGroup {
			return nil, &CapacityError{Limit: "max_targets_per_group", Detail: fmt.Sprintf("target_group %s has %d targets (max %d)", name, len(tg.Targets), limits.MaxTargetsPerGroup)}
		}
		for i, t := range tg.Targets {
			if err := ValidateIdentifier(fmt.Sprintf("target_group.%s[%d].name", name, i), t.Name); err != nil {
				return nil, err
			}
			if t.Address == "" && t.Agent == "" {
				return nil, fmt.Errorf("target_group %s target %s must set address or agent", name, t.Name)
			}
			if t.Address != "" && t.Agent != "" {
				return nil, fmt.Errorf("target_group %s target %s cannot set both address and agent", name, t.Name)
			}
			if t.Agent != "" {
				if _, ok := inv.Agents[t.Agent]; !ok {
					if !allowDanglingAgents {
						return nil, fmt.Errorf("target_group %s target %s references unknown agent %q", name, t.Name, t.Agent)
					}
					addDangling(fmt.Sprintf("unknown_agent:%s (referenced by target_group.%s)", t.Agent, name))
				}
			}
			if t.Address != "" {
				ip, isIP, err := ValidateTargetAddress(t.Address)
				if err != nil {
					return nil, fmt.Errorf("target_group %s target %s: %w", name, t.Name, err)
				}
				if isIP {
					if dec := egressEval.Explain(ip); !dec.Allowed {
						return nil, fmt.Errorf("target_group %s target %s (%s) denied by egress policy: %s", name, t.Name, t.Address, dec.Reason)
					}
				}
			}
			if t.ListenerRef != "" {
				if _, ok := mesh.Listeners[t.ListenerRef]; !ok {
					return nil, fmt.Errorf("target_group %s target %s references unknown listener %q", name, t.Name, t.ListenerRef)
				}
			}
			if err := validateLabels("target."+t.Name, t.Labels); err != nil {
				return nil, err
			}
		}
	}

	// Pass 2: Compile triggers and validate trigger DAG (no cycles, max chain depth).
	compiledTriggers := make(map[string]*CompiledTrigger, len(mesh.Triggers))
	for name, tr := range mesh.Triggers {
		if err := ValidateIdentifier("trigger", name); err != nil {
			return nil, err
		}
		if _, ok := mesh.Probes[tr.SourceProbe]; !ok {
			return nil, fmt.Errorf("trigger %s references unknown source_probe %q", name, tr.SourceProbe)
		}
		if _, ok := mesh.Probes[tr.TargetProbe]; !ok {
			return nil, fmt.Errorf("trigger %s references unknown target_probe %q", name, tr.TargetProbe)
		}
		if tr.SourceProbe == tr.TargetProbe {
			return nil, fmt.Errorf("trigger %s cannot target its own source_probe %q", name, tr.SourceProbe)
		}
		if tr.MaxPerHour < 0 {
			return nil, fmt.Errorf("trigger %s max_per_hour must be non-negative", name)
		}
		if tr.Count < 0 || tr.Count > 100 {
			return nil, fmt.Errorf("trigger %s count %d out of range 0..100", name, tr.Count)
		}
		if tr.Interval.Duration < 0 {
			return nil, fmt.Errorf("trigger %s interval must be positive (got %s)", name, tr.Interval.Duration)
		}
		if tr.Interval.Duration > 0 {
			targetDef := mesh.Probes[tr.TargetProbe]
			if (targetDef.Type == ProbeICMP || targetDef.Type == ProbeUDPTwoWay || targetDef.Type == ProbeTCP) && tr.Interval.Duration < time.Millisecond {
				return nil, fmt.Errorf("trigger %s interval %s below 1ms floor for %s probe", name, tr.Interval.Duration, targetDef.Type)
			}
		}
		if tr.Cooldown.Duration < time.Second {
			return nil, fmt.Errorf("trigger %s cooldown must be >= 1s (got %s)", name, tr.Cooldown.Duration)
		}
		ct, err := CompileTriggerExpr(tr.Condition, limits.MaxTriggerWindow.Duration)
		if err != nil {
			return nil, fmt.Errorf("trigger %s: %w", name, err)
		}
		compiledTriggers[name] = ct
	}
	if err := validateTriggerDAG(mesh.Triggers, limits.MaxTriggerChainDepth); err != nil {
		return nil, err
	}

	// Build per-agent plans.
	plans := make(map[string]*AgentPlan, len(inv.Agents))
	for agentID, entry := range inv.Agents {
		if entry.Disabled != nil && bool(*entry.Disabled) {
			continue
		}
		plans[agentID] = &AgentPlan{AgentID: agentID}
	}

	// Assign listeners onto matching agents.
	listenerNames := sortedKeys(mesh.Listeners)
	for _, lname := range listenerNames {
		ldef := mesh.Listeners[lname]
		matchedAgents := selectAgents(inv, ldef.Agents, ldef.AgentSelector)
		for _, aid := range matchedAgents {
			if plan, ok := plans[aid]; ok {
				plan.Listeners = append(plan.Listeners, ResolvedListener{Name: lname, Def: ldef})
			}
		}
	}

	// Expand TestSets into concrete AgentPlans with deterministic ordering and self-pair omission.
	tsNames := sortedKeys(mesh.TestSets)
	for _, tsName := range tsNames {
		if err := ValidateIdentifier("test_set", tsName); err != nil {
			return nil, err
		}
		ts := mesh.TestSets[tsName]
		if err := validateLabels("test_set."+tsName, ts.Labels); err != nil {
			return nil, err
		}
		if len(ts.Probes) == 0 {
			return nil, fmt.Errorf("test_set %s must specify at least one probe", tsName)
		}
		for _, pname := range ts.Probes {
			if _, ok := mesh.Probes[pname]; !ok {
				return nil, fmt.Errorf("test_set %s references unknown probe %q", tsName, pname)
			}
		}
		for _, trName := range ts.Triggers {
			if _, ok := mesh.Triggers[trName]; !ok {
				return nil, fmt.Errorf("test_set %s references unknown trigger %q", tsName, trName)
			}
		}

		for _, srcName := range ts.Sources {
			if _, ok := inv.Agents[srcName]; !ok {
				if !allowDanglingAgents && len(inv.Agents) > 0 {
					return nil, fmt.Errorf("test_set %s references unknown source agent %q", tsName, srcName)
				}
				addDangling(fmt.Sprintf("unknown_agent:%s (referenced by test_set.%s.sources)", srcName, tsName))
			}
		}
		for _, tgtName := range ts.TargetAgents {
			if _, ok := inv.Agents[tgtName]; !ok {
				if !allowDanglingAgents && len(inv.Agents) > 0 {
					return nil, fmt.Errorf("test_set %s references unknown target agent %q", tsName, tgtName)
				}
				addDangling(fmt.Sprintf("unknown_agent:%s (referenced by test_set.%s.target_agents)", tgtName, tsName))
			}
		}
		sources := selectAgents(inv, ts.Sources, ts.SourceSelector)
		targets, err := resolveTestSetTargets(tsName, ts, mesh, inv)
		if err != nil {
			return nil, err
		}

		for _, srcAgent := range sources {
			plan, ok := plans[srcAgent]
			if !ok {
				continue
			}
			for _, pname := range ts.Probes {
				pdef := mesh.Probes[pname]
				if pdef.OnDemandOnly != nil && bool(*pdef.OnDemandOnly) {
					continue
				}
				var boundTriggers []ResolvedTrigger
				for _, trName := range ts.Triggers {
					tr := mesh.Triggers[trName]
					if tr.SourceProbe == pname {
						boundTriggers = append(boundTriggers, ResolvedTrigger{
							Name:        trName,
							Def:         tr,
							Compiled:    compiledTriggers[trName],
							TargetProbe: mesh.Probes[tr.TargetProbe],
						})
					}
				}
				if len(boundTriggers) > limits.MaxTriggersPerProbe {
					return nil, fmt.Errorf("test_set %s probe %s binds %d triggers (max %d)", tsName, pname, len(boundTriggers), limits.MaxTriggersPerProbe)
				}

				for _, tgt := range targets {
					// Deterministic self-pair omission.
					if tgt.Agent != "" && tgt.Agent == srcAgent {
						continue
					}
					if tgt.Agent != "" {
						if _, ok := inv.Agents[tgt.Agent]; !ok && allowDanglingAgents {
							continue
						}
					}
					addr, port, lref, err := resolveEndpoint(tgt, pdef, mesh, inv)
					if err != nil {
						return nil, fmt.Errorf("test_set %s probe %s target %s: %w", tsName, pname, tgt.Name, err)
					}
					mergedLabels := mergeLabels(ts.Labels, pdef.Labels, tgt.Labels)
					plan.Instances = append(plan.Instances, ResolvedInstance{
						TestSetName: tsName,
						ProbeName:   pname,
						TargetName:  tgt.Name,
						TargetAddr:  addr,
						TargetAgent: tgt.Agent,
						TargetPort:  port,
						ListenerRef: lref,
						Probe:       pdef,
						Labels:      mergedLabels,
						Triggers:    boundTriggers,
					})
					plan.EstPPS += estimateProbePPS(pdef)
				}
			}
		}
	}

	// Enforce per-agent merged capacity caps.
	for _, aid := range sortedKeys(plans) {
		plan := plans[aid]
		uniqueProbes := make(map[string]struct{})
		for _, inst := range plan.Instances {
			uniqueProbes[inst.ProbeName] = struct{}{}
		}
		if len(uniqueProbes) > limits.MaxProbesPerAgent {
			return nil, &CapacityError{AgentID: aid, Limit: "max_probes_per_agent", Detail: fmt.Sprintf("agent %s exceeds max_probes_per_agent (%d > %d)", aid, len(uniqueProbes), limits.MaxProbesPerAgent)}
		}
		if len(plan.Instances) > limits.MaxInstancesPerAgent {
			return nil, &CapacityError{AgentID: aid, Limit: "max_instances_per_agent", Detail: fmt.Sprintf("agent %s exceeds max_instances_per_agent (%d > %d)", aid, len(plan.Instances), limits.MaxInstancesPerAgent)}
		}
		if plan.EstPPS > float64(limits.MaxPPSPerAgent) {
			return nil, &CapacityError{AgentID: aid, Limit: "max_pps_per_agent", Detail: fmt.Sprintf("agent %s estimated PPS %.1f exceeds max_pps_per_agent %d", aid, plan.EstPPS, limits.MaxPPSPerAgent)}
		}
		// Check total replay state across all HMAC listeners on this agent.
		totalReplay := 0
		for _, l := range plan.Listeners {
			if l.Def.Auth == AuthHMAC {
				capVal := l.Def.ReplayStateTotal
				if capVal <= 0 {
					capVal = limits.MaxReplayStatesTotal / 2
				}
				totalReplay += capVal
			}
		}
		if totalReplay > limits.MaxReplayStatesTotal {
			return nil, &CapacityError{AgentID: aid, Limit: "max_replay_states_total", Detail: fmt.Sprintf("agent %s combined listener replay_state_total %d exceeds limit %d", aid, totalReplay, limits.MaxReplayStatesTotal)}
		}
	}

	slices.Sort(dangling)
	return &ValidatedMesh{
		Mesh:               mesh,
		Inventory:          inv,
		Limits:             limits,
		Egress:             egressEval,
		Triggers:           compiledTriggers,
		AgentPlans:         plans,
		DanglingReferences: dangling,
	}, nil
}

func validateProbe(name string, p ProbeDef, listeners map[string]ListenerDef) error {
	if err := validateLabels("probe."+name, p.Labels); err != nil {
		return err
	}
	onDemand := p.OnDemandOnly != nil && bool(*p.OnDemandOnly)
	if !onDemand && p.Interval.Duration < 100*time.Millisecond {
		return fmt.Errorf("probe %s: interval %s must be >= 100ms", name, p.Interval.Duration)
	}
	if p.Timeout.Duration < 50*time.Millisecond {
		return fmt.Errorf("probe %s: timeout %s must be >= 50ms", name, p.Timeout.Duration)
	}
	if !onDemand && p.Timeout.Duration > p.Interval.Duration*4 {
		return fmt.Errorf("probe %s: timeout %s exceeds 4x interval %s", name, p.Timeout.Duration, p.Interval.Duration)
	}
	if p.DSCP > 63 {
		return fmt.Errorf("probe %s: dscp %d out of range 0..63", name, p.DSCP)
	}
	if p.ListenerRef != "" {
		ldef, ok := listeners[p.ListenerRef]
		if !ok {
			return fmt.Errorf("probe %s: unknown listener_ref %q", name, p.ListenerRef)
		}
		if p.Type == ProbeUDPTwoWay && ldef.Protocol != "udp" {
			return fmt.Errorf("probe %s (udp_twoway) cannot reference %s listener %q", name, ldef.Protocol, p.ListenerRef)
		}
		if p.Type == ProbeTCP && ldef.Protocol != "tcp" {
			return fmt.Errorf("probe %s (tcp) cannot reference %s listener %q", name, ldef.Protocol, p.ListenerRef)
		}
		if p.Auth != "" && ldef.Auth != p.Auth {
			return fmt.Errorf("probe %s auth %q mismatches listener %q auth %q", name, p.Auth, p.ListenerRef, ldef.Auth)
		}
	}
	switch p.Type {
	case ProbeICMP:
		if p.PayloadBytes < 0 || p.PayloadBytes > 1400 {
			return fmt.Errorf("probe %s: icmp payload_bytes %d out of range 0..1400", name, p.PayloadBytes)
		}
	case ProbeUDPTwoWay:
		if p.Auth != AuthHMAC && p.Auth != AuthNone {
			return fmt.Errorf("probe %s: udp_twoway requires explicit auth (hmac|none)", name)
		}
		if p.ListenerRef == "" && p.Port == 0 {
			return fmt.Errorf("probe %s: udp_twoway requires listener_ref or port", name)
		}
		if p.BurstSize < 0 || p.BurstSize > 64 {
			return fmt.Errorf("probe %s: burst_size %d out of range 0..64", name, p.BurstSize)
		}
		minUDP := 46
		if p.Auth == AuthHMAC {
			minUDP = 62
		}
		if p.PayloadBytes < 0 || p.PayloadBytes > 1472 {
			return fmt.Errorf("probe %s: udp_twoway payload_bytes %d out of range 0 or %d..1472", name, p.PayloadBytes, minUDP)
		}
		if p.PayloadBytes > 0 && p.PayloadBytes < minUDP {
			return fmt.Errorf("probe %s: udp_twoway payload_bytes %d below minimum %d for auth=%s", name, p.PayloadBytes, minUDP, p.Auth)
		}
	case ProbeTCP:
		appPing := p.AppPing != nil && bool(*p.AppPing)
		bare := p.Bare != nil && bool(*p.Bare)
		if appPing && bare {
			return fmt.Errorf("probe %s: tcp cannot set both app_ping: true and bare: true", name)
		}
		if appPing && p.Auth != AuthHMAC && p.Auth != AuthNone {
			return fmt.Errorf("probe %s: tcp app_ping requires explicit auth (hmac|none)", name)
		}
		if p.ListenerRef == "" && p.Port == 0 {
			return fmt.Errorf("probe %s: tcp requires listener_ref or port", name)
		}
		if appPing {
			minTCP := 43
			if p.Auth == AuthHMAC {
				minTCP = 59
			}
			if p.PayloadBytes < 0 || p.PayloadBytes > 256 {
				return fmt.Errorf("probe %s: tcp app_ping payload_bytes %d out of range 0 or %d..256", name, p.PayloadBytes, minTCP)
			}
			if p.PayloadBytes > 0 && p.PayloadBytes < minTCP {
				return fmt.Errorf("probe %s: tcp app_ping payload_bytes %d below minimum %d for auth=%s", name, p.PayloadBytes, minTCP, p.Auth)
			}
		}
	case ProbePath:
		if p.PathProtocol != "" && p.PathProtocol != "icmp" && p.PathProtocol != "udp" && p.PathProtocol != "tcp" {
			return fmt.Errorf("probe %s: invalid path_protocol %q", name, p.PathProtocol)
		}
		if p.MaxHops < 0 || p.MaxHops > 64 {
			return fmt.Errorf("probe %s: max_hops %d out of range 0..64", name, p.MaxHops)
		}
	case ProbePMTUD:
		if p.MinMTU != 0 && (p.MinMTU < 576 || p.MinMTU > 9216) {
			return fmt.Errorf("probe %s: min_mtu %d out of range 576..9216", name, p.MinMTU)
		}
		if p.MaxMTU != 0 && (p.MaxMTU < 576 || p.MaxMTU > 9216) {
			return fmt.Errorf("probe %s: max_mtu %d out of range 576..9216", name, p.MaxMTU)
		}
		if p.MinMTU > 0 && p.MaxMTU > 0 && p.MinMTU > p.MaxMTU {
			return fmt.Errorf("probe %s: min_mtu %d > max_mtu %d", name, p.MinMTU, p.MaxMTU)
		}
	default:
		return fmt.Errorf("probe %s: unknown probe type %q", name, p.Type)
	}
	return nil
}

func validateTriggerDAG(triggers map[string]TriggerDef, maxDepth int) error {
	adj := make(map[string][]string)
	for _, tr := range triggers {
		adj[tr.SourceProbe] = append(adj[tr.SourceProbe], tr.TargetProbe)
	}
	const (
		unvisited = 0
		visiting  = 1
		visited   = 2
	)
	color := make(map[string]int)
	memo := make(map[string]int)

	var dfs func(node string) (int, error)
	dfs = func(node string) (int, error) {
		if color[node] == visiting {
			return 0, fmt.Errorf("trigger cycle detected involving probe %q", node)
		}
		if color[node] == visited {
			return memo[node], nil
		}
		color[node] = visiting
		best := 0
		for _, nxt := range adj[node] {
			d, err := dfs(nxt)
			if err != nil {
				return 0, err
			}
			if d+1 > best {
				best = d + 1
			}
		}
		color[node] = visited
		memo[node] = best
		if best > maxDepth {
			return 0, fmt.Errorf("trigger chain from probe %q reaches depth %d (max %d)", node, best, maxDepth)
		}
		return best, nil
	}

	for _, src := range sortedKeys(adj) {
		if _, err := dfs(src); err != nil {
			return err
		}
	}
	return nil
}

func selectAgents(inv *Inventory, explicit []string, selector map[string]string) []string {
	seen := make(map[string]struct{})
	var out []string
	for _, aid := range explicit {
		if entry, ok := inv.Agents[aid]; ok && (entry.Disabled == nil || !bool(*entry.Disabled)) {
			if _, dup := seen[aid]; !dup {
				seen[aid] = struct{}{}
				out = append(out, aid)
			}
		}
	}
	if len(selector) > 0 {
		for _, aid := range sortedKeys(inv.Agents) {
			entry := inv.Agents[aid]
			if entry.Disabled != nil && bool(*entry.Disabled) {
				continue
			}
			if matchesLabels(entry.Labels, selector) {
				if _, dup := seen[aid]; !dup {
					seen[aid] = struct{}{}
					out = append(out, aid)
				}
			}
		}
	}
	slices.Sort(out)
	return out
}

func resolveTestSetTargets(tsName string, ts TestSetDef, mesh *MeshConfig, inv *Inventory) ([]TargetEntry, error) {
	var out []TargetEntry
	if ts.TargetGroup != "" {
		tg, ok := mesh.TargetGroups[ts.TargetGroup]
		if !ok {
			return nil, fmt.Errorf("test_set %s references unknown target_group %q", tsName, ts.TargetGroup)
		}
		out = append(out, tg.Targets...)
	}
	agentTargets := selectAgents(inv, ts.TargetAgents, ts.TargetSelector)
	for _, aid := range agentTargets {
		out = append(out, TargetEntry{Name: aid, Agent: aid, Labels: inv.Agents[aid].Labels})
	}
	return out, nil
}

func resolveEndpoint(tgt TargetEntry, pdef ProbeDef, mesh *MeshConfig, inv *Inventory) (string, uint16, string, error) {
	lref := tgt.ListenerRef
	if lref == "" {
		lref = pdef.ListenerRef
	}
	port := tgt.Port
	if port == 0 {
		port = pdef.Port
	}
	if lref != "" {
		if ldef, ok := mesh.Listeners[lref]; ok && port == 0 {
			port = ldef.Port
		}
	}
	if tgt.Address != "" {
		return tgt.Address, port, lref, nil
	}
	agentEntry, ok := inv.Agents[tgt.Agent]
	if !ok {
		return "", 0, "", fmt.Errorf("unknown target agent %q", tgt.Agent)
	}
	if lref != "" {
		if adv, ok := agentEntry.AdvertisedEndpoints[lref]; ok {
			p := port
			if adv.Port != 0 {
				p = adv.Port
			}
			return adv.Address, p, lref, nil
		}
	}
	if adv, ok := agentEntry.AdvertisedEndpoints["default"]; ok {
		p := port
		if adv.Port != 0 {
			p = adv.Port
		}
		return adv.Address, p, lref, nil
	}
	return "", 0, "", fmt.Errorf("target agent %q has no advertised_endpoint for listener %q or \"default\"", tgt.Agent, lref)
}

func estimateProbePPS(p ProbeDef) float64 {
	if p.Interval.Duration <= 0 {
		return 0
	}
	burst := p.BurstSize
	if burst < 1 {
		burst = 1
	}
	pkts := burst
	switch p.Type {
	case ProbePath:
		hops := p.MaxHops
		if hops <= 0 {
			hops = 30
		}
		pkts = hops
	case ProbePMTUD:
		pkts = 10
	}
	return float64(pkts) / p.Interval.Seconds()
}

func matchesLabels(have, want map[string]string) bool {
	for k, v := range want {
		if have[k] != v {
			return false
		}
	}
	return true
}

func mergeLabels(maps ...map[string]string) map[string]string {
	out := make(map[string]string)
	for _, m := range maps {
		for k, v := range m {
			out[k] = v
		}
	}
	return out
}

func validateLabels(prefix string, m map[string]string) error {
	for k, v := range m {
		if err := ValidateIdentifier(prefix+".label_key", k); err != nil {
			return err
		}
		if err := ValidateLabelValue(prefix+".label."+k, v); err != nil {
			return err
		}
	}
	return nil
}

func sortedKeys[V any](m map[string]V) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	return keys
}
