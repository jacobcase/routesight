package config

import (
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"time"
)

// PreconditionError indicates a non-cap, non-generation precondition failure (maps to CLI exit 66).
type PreconditionError struct {
	Code   string
	Detail string
}

func (e *PreconditionError) Error() string { return e.Detail }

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
	return ValidateMeshWithHostPolicy(mesh, inv, nil, false)
}

// ValidateMeshWithOptions validates MeshConfig + Inventory without HostPolicy bounds.
func ValidateMeshWithOptions(mesh *MeshConfig, inv *Inventory, allowDanglingAgents bool) (*ValidatedMesh, error) {
	return ValidateMeshWithHostPolicy(mesh, inv, nil, allowDanglingAgents)
}

// ValidateMeshWithHostPolicy validates MeshConfig + Inventory under optional HostPolicy
// ceilings and Layer-0 egress bounds (docs/security-spec.md §Host policy, §Egress policy).
func ValidateMeshWithHostPolicy(mesh *MeshConfig, inv *Inventory, hp *HostPolicy, allowDanglingAgents bool) (*ValidatedMesh, error) {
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
	if len(mesh.PSKs) > 1 {
		return nil, fmt.Errorf("psks holds %d entries (at most 1 mesh PSK allowed in v1)", len(mesh.PSKs))
	}
	for _, psk := range mesh.PSKs {
		if err := ValidateIdentifier("psk", psk.Name); err != nil {
			return nil, err
		}
	}

	// Enforce HostPolicy ceilings on limits/timings when hp is provided.
	allowedDSCP := []uint8{0}
	if hp != nil && hp.Ceilings != nil {
		c := hp.Ceilings
		if len(c.DSCP) > 0 {
			allowedDSCP = c.DSCP
		}
		if c.ProbeInstancesPerAgent > 0 && limits.MaxInstancesPerAgent > c.ProbeInstancesPerAgent {
			return nil, &CapacityError{Limit: "probe_instances_per_agent", Detail: fmt.Sprintf("max_instances_per_agent %d exceeds host_policy ceiling %d", limits.MaxInstancesPerAgent, c.ProbeInstancesPerAgent)}
		}
		if c.ExpectedPPSPerAgent > 0 && limits.MaxPPSPerAgent > c.ExpectedPPSPerAgent {
			return nil, &CapacityError{Limit: "expected_pps_per_agent", Detail: fmt.Sprintf("max_pps_per_agent %d exceeds host_policy ceiling %d", limits.MaxPPSPerAgent, c.ExpectedPPSPerAgent)}
		}
		if c.ReplayStateMaxTotal > 0 && limits.MaxReplayStatesTotal > c.ReplayStateMaxTotal {
			return nil, &CapacityError{Limit: "replay_state_max_total", Detail: fmt.Sprintf("max_replay_states_total %d exceeds host_policy ceiling %d", limits.MaxReplayStatesTotal, c.ReplayStateMaxTotal)}
		}
		if c.ReplayStateMaxPerSource > 0 && limits.MaxReplayStatesPerSrc > c.ReplayStateMaxPerSource {
			return nil, &CapacityError{Limit: "replay_state_max_per_source", Detail: fmt.Sprintf("max_replay_states_per_source %d exceeds host_policy ceiling %d", limits.MaxReplayStatesPerSrc, c.ReplayStateMaxPerSource)}
		}
		if c.TCPListenerMaxConns > 0 && limits.MaxListenerConns > c.TCPListenerMaxConns {
			return nil, &CapacityError{Limit: "tcp_listener_max_connections", Detail: fmt.Sprintf("max_listener_conns %d exceeds host_policy ceiling %d", limits.MaxListenerConns, c.TCPListenerMaxConns)}
		}
		if c.AgentsTotal > 0 && len(inv.Agents) > c.AgentsTotal {
			return nil, &CapacityError{Limit: "agents_total", Detail: fmt.Sprintf("inventory has %d agents (host_policy ceiling %d)", len(inv.Agents), c.AgentsTotal)}
		}
		if c.OverlapWindow.Duration > 0 && mesh.OverlapWindow.Duration > c.OverlapWindow.Duration {
			return nil, &CapacityError{Limit: "overlap_window", Detail: fmt.Sprintf("overlap_window %s exceeds host_policy ceiling %s", mesh.OverlapWindow.Duration, c.OverlapWindow.Duration)}
		}
		if c.InboundSkewGrace.Duration > 0 && mesh.InboundSkewGrace.Duration > c.InboundSkewGrace.Duration {
			return nil, &CapacityError{Limit: "inbound_skew_grace", Detail: fmt.Sprintf("inbound_skew_grace %s exceeds host_policy ceiling %s", mesh.InboundSkewGrace.Duration, c.InboundSkewGrace.Duration)}
		}
		if c.InboundDriftGrace.Duration > 0 && mesh.InboundDriftGrace.Duration > c.InboundDriftGrace.Duration {
			return nil, &CapacityError{Limit: "inbound_drift_grace", Detail: fmt.Sprintf("inbound_drift_grace %s exceeds host_policy ceiling %s", mesh.InboundDriftGrace.Duration, c.InboundDriftGrace.Duration)}
		}
		if c.AgentReconcileInterval.Duration > 0 && mesh.ReconcileInterval.Duration > c.AgentReconcileInterval.Duration {
			return nil, &CapacityError{Limit: "agent_reconcile_interval", Detail: fmt.Sprintf("agent_reconcile_interval %s exceeds host_policy ceiling %s", mesh.ReconcileInterval.Duration, c.AgentReconcileInterval.Duration)}
		}
	}
	// Fixed reconcile bound: agent_reconcile_interval <= overlap_window / 3 (security-spec.md §303).
	effOverlap := mesh.OverlapWindow.Duration
	if effOverlap <= 0 {
		effOverlap = 24 * time.Hour
	}
	effReconcile := mesh.ReconcileInterval.Duration
	if effReconcile <= 0 {
		effReconcile = 60 * time.Second
	}
	if effReconcile > effOverlap/3 {
		return nil, &CapacityError{Limit: "agent_reconcile_interval", Detail: fmt.Sprintf("agent_reconcile_interval %s exceeds overlap_window/3 (%s)", effReconcile, effOverlap/3)}
	}

	// Pass 1: Validate identifiers, TLS options, labels, inventory, listeners, probes, target groups, address sets.
	for name := range mesh.AddressSets {
		if err := ValidateIdentifier("address_set", name); err != nil {
			return nil, err
		}
	}
	for name, opt := range mesh.TLSOptions {
		if err := ValidateIdentifier("tls_option", name); err != nil {
			return nil, err
		}
		if opt.CABundlePath != "" && opt.CABundlePEM != "" {
			return nil, fmt.Errorf("tls_option %s: ca_bundle_path and ca_bundle_pem are mutually exclusive", name)
		}
		if opt.CABundlePath == "" && opt.CABundlePEM == "" {
			return nil, fmt.Errorf("tls_option %s: ca_bundle_path or ca_bundle_pem is required (system CA fallback forbidden)", name)
		}
		if (opt.CertPath != "") != (opt.KeyPath != "") {
			return nil, fmt.Errorf("tls_option %s: cert_path and key_path must both be set or both omitted", name)
		}
	}

	var egressEval *EgressEvaluator
	if hp != nil {
		egressEval, err = NewEgressEvaluatorWithBounds(mesh.EgressPolicy, EgressBounds{
			Relaxable: hp.EgressRelaxable,
			Ceiling:   hp.EgressCeiling,
		}, mesh.AddressSets)
	} else {
		egressEval, err = NewEgressEvaluator(mesh.EgressPolicy, mesh.AddressSets)
	}
	if err != nil {
		return nil, err
	}
	if hp != nil {
		probeAllows := make(map[string][]string, len(mesh.Probes))
		for pname, p := range mesh.Probes {
			if len(p.AllowEgress) > 0 {
				probeAllows[pname] = p.AllowEgress
			}
		}
		if err := egressEval.ValidateRelaxationBounds(probeAllows); err != nil {
			return nil, &PreconditionError{Code: "egress_relaxable", Detail: err.Error()}
		}
	}

	distinctAllowlistHosts := make(map[string]struct{})
	for agentID, entry := range inv.Agents {
		if err := ValidateIdentifier("agent", agentID); err != nil {
			return nil, err
		}
		if err := validateLabels("agent."+agentID, entry.Labels); err != nil {
			return nil, err
		}
		if entry.ReconcileInterval.Duration > 0 {
			if entry.ReconcileInterval.Duration > effReconcile {
				return nil, &CapacityError{AgentID: agentID, Limit: "agent_reconcile_interval", Detail: fmt.Sprintf("agent %s agent_reconcile_interval %s exceeds mesh agent_reconcile_interval %s", agentID, entry.ReconcileInterval.Duration, effReconcile)}
			}
			if entry.ReconcileInterval.Duration > effOverlap/3 {
				return nil, &CapacityError{AgentID: agentID, Limit: "agent_reconcile_interval", Detail: fmt.Sprintf("agent %s agent_reconcile_interval %s exceeds overlap_window/3", agentID, entry.ReconcileInterval.Duration)}
			}
		}
		if err := validateAgentAllowlist(agentID, entry.AgentAllowlist, mesh.AddressSets, distinctAllowlistHosts); err != nil {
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
					return nil, &PreconditionError{Code: "egress_denied", Detail: fmt.Sprintf("agent %s advertised_endpoint %s (%s) denied by egress policy: %s", agentID, lname, ep.Address, dec.Reason)}
				}
			}
		}
	}

	var dangling []string
	addDangling := func(msg string) {
		if !slices.Contains(dangling, msg) {
			dangling = append(dangling, msg)
		}
	}

	// Copy listeners map with typed default Auth=hmac when omitted (security-spec.md §513).
	effectiveListeners := make(map[string]ListenerDef, len(mesh.Listeners))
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
		if l.Auth == "" {
			l.Auth = AuthHMAC
		}
		if l.Auth != AuthHMAC && l.Auth != AuthNone {
			return nil, fmt.Errorf("listener %s: invalid auth %q (want hmac or none)", name, l.Auth)
		}
		if l.Auth == AuthNone {
			var cidrs []string
			if l.ACL != nil {
				cidrs = l.ACL.SourceCIDRs
			}
			if _, err := CompileACLSet(cidrs, mesh.AddressSets); err != nil {
				return nil, fmt.Errorf("listener %s: %w", name, err)
			}
		}
		if l.TLSOption != "" {
			if l.Protocol != "tcp" {
				return nil, fmt.Errorf("listener %s: tls_option is only valid on tcp listeners", name)
			}
			if _, ok := mesh.TLSOptions[l.TLSOption]; !ok {
				return nil, fmt.Errorf("listener %s: unknown tls_option %q", name, l.TLSOption)
			}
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
		if l.IdleTimeout.Duration < 0 || l.IdleTimeout.Duration > time.Hour {
			return nil, fmt.Errorf("listener %s: idle_timeout %s out of range [0, 1h]", name, l.IdleTimeout.Duration)
		}
		for _, aid := range l.Agents {
			if _, ok := inv.Agents[aid]; !ok {
				if !allowDanglingAgents && len(inv.Agents) > 0 {
					return nil, fmt.Errorf("listener %s references unknown agent %q", name, aid)
				}
				addDangling(fmt.Sprintf("unknown_agent:%s (referenced by listener.%s.agents)", aid, name))
			}
		}
		effectiveListeners[name] = l
	}

	for name, p := range mesh.Probes {
		if err := ValidateIdentifier("probe", name); err != nil {
			return nil, err
		}
		if err := validateProbe(name, p, effectiveListeners, mesh.TLSOptions, hp != nil, allowedDSCP); err != nil {
			return nil, err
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
					if !allowDanglingAgents && len(inv.Agents) > 0 {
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
						return nil, &PreconditionError{Code: "egress_denied", Detail: fmt.Sprintf("target_group %s target %s (%s) denied by egress policy: %s", name, t.Name, t.Address, dec.Reason)}
					}
				}
			}
			if t.ListenerRef != "" {
				if _, ok := effectiveListeners[t.ListenerRef]; !ok {
					return nil, fmt.Errorf("target_group %s target %s references unknown listener %q", name, t.Name, t.ListenerRef)
				}
			}
			if err := validateLabels("target."+t.Name, t.Labels); err != nil {
				return nil, err
			}
		}
	}

	// Pass 2: Compile triggers and validate trigger DAG (no cycles, max chain depth).
	maxTriggerCount := 100
	if hp != nil && hp.Ceilings != nil && hp.Ceilings.TriggerMaxCount > 0 {
		maxTriggerCount = hp.Ceilings.TriggerMaxCount
	}
	compiledTriggers := make(map[string]*CompiledTrigger, len(mesh.Triggers))
	for name, tr := range mesh.Triggers {
		if err := ValidateIdentifier("trigger", name); err != nil {
			return nil, err
		}
		srcProbe, ok := mesh.Probes[tr.SourceProbe]
		if !ok {
			return nil, fmt.Errorf("trigger %s references unknown source_probe %q", name, tr.SourceProbe)
		}
		tgtProbe, ok := mesh.Probes[tr.TargetProbe]
		if !ok {
			return nil, fmt.Errorf("trigger %s references unknown target_probe %q", name, tr.TargetProbe)
		}
		if tr.SourceProbe == tr.TargetProbe {
			return nil, fmt.Errorf("trigger %s cannot target its own source_probe %q", name, tr.SourceProbe)
		}
		if tr.MaxPerHour < 0 {
			return nil, fmt.Errorf("trigger %s max_per_hour must be non-negative", name)
		}
		if tr.Count < 0 {
			return nil, fmt.Errorf("trigger %s count must be >= 1 when set", name)
		}
		if tr.Count > maxTriggerCount {
			return nil, &CapacityError{Limit: "trigger_max_count", Detail: fmt.Sprintf("trigger %s count %d exceeds trigger_max_count %d", name, tr.Count, maxTriggerCount)}
		}
		if tr.Interval.Duration < 0 {
			return nil, fmt.Errorf("trigger %s interval must be > 0 when set", name)
		}
		if tr.Interval.Duration > 0 && (tgtProbe.Type == ProbeICMP || tgtProbe.Type == ProbeUDPTwoWay || tgtProbe.Type == ProbeTCP) && tr.Interval.Duration < time.Millisecond {
			return nil, &CapacityError{Limit: "interval_floor", Detail: fmt.Sprintf("trigger %s interval %s below 1ms fixed floor", name, tr.Interval.Duration)}
		}
		if tr.Cooldown.Duration <= 0 {
			tr.Cooldown.Duration = 60 * time.Second
		}
		if tr.TargetHost != "" {
			if ip, isIP, err := ValidateTargetAddress(tr.TargetHost); err != nil {
				return nil, fmt.Errorf("trigger %s target_host: %w", name, err)
			} else if isIP {
				if dec := egressEval.ExplainForProbe(ip, tgtProbe.AllowEgress); !dec.Allowed {
					return nil, &PreconditionError{Code: "egress_denied", Detail: fmt.Sprintf("trigger %s target_host %s denied by egress policy: %s", name, tr.TargetHost, dec.Reason)}
				}
			}
		}
		ct, err := CompileTriggerExprForProbe(tr.Condition, srcProbe.Type, limits.MaxTriggerWindow.Duration)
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
	listenerNames := sortedKeys(effectiveListeners)
	for _, lname := range listenerNames {
		ldef := effectiveListeners[lname]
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

	// Count sender instances targeting each (agent, listener) for replay-state headroom verification.
	listenerSenders := make(map[string]int) // key: targetAgent + "\x00" + listenerRef
	for _, plan := range plans {
		for _, inst := range plan.Instances {
			if inst.TargetAgent != "" && inst.ListenerRef != "" {
				listenerSenders[inst.TargetAgent+"\x00"+inst.ListenerRef]++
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
		// Per-listener replay state check (security-spec.md §536):
		// sender_instances targeting each auth: hmac listener <= replay_state_max_total - 1024.
		for _, l := range plan.Listeners {
			if l.Def.Auth == AuthHMAC {
				capVal := l.Def.ReplayStateTotal
				if capVal <= 0 {
					capVal = limits.MaxReplayStatesTotal
				}
				headroom := capVal - 1024
				if headroom < 1 {
					headroom = capVal
				}
				senders := listenerSenders[aid+"\x00"+l.Name]
				if senders > headroom {
					return nil, &CapacityError{AgentID: aid, Limit: "replay_state_max_total", Detail: fmt.Sprintf("agent %s listener %s has %d sender instances exceeding replay_state_max_total headroom %d", aid, l.Name, senders, headroom)}
				}
			}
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

func validateAgentAllowlist(agentID string, entries []string, addrSets map[string][]string, distinctHosts map[string]struct{}) error {
	if len(entries) > 16 {
		return fmt.Errorf("agent %s agent_allowlist has %d entries (max 16)", agentID, len(entries))
	}
	for _, raw := range entries {
		if raw == "@all" {
			return fmt.Errorf("agent %s agent_allowlist forbids @all", agentID)
		}
		if strings.ContainsRune(raw, '%') {
			return fmt.Errorf("agent %s agent_allowlist forbids zoned IPv6 %q", agentID, raw)
		}
		if strings.HasPrefix(raw, "@") {
			total := 0
			prefixes, err := resolveAddressToken(raw, addrSets, 0, map[string]bool{}, map[string][]netip.Prefix{}, &total)
			if err != nil {
				return fmt.Errorf("agent %s agent_allowlist %q: %w", agentID, raw, err)
			}
			for _, p := range prefixes {
				if err := checkAllowlistPrefixWidth(agentID, p); err != nil {
					return err
				}
			}
			continue
		}
		if strings.ContainsRune(raw, '/') {
			p, err := netip.ParsePrefix(raw)
			if err != nil {
				return fmt.Errorf("agent %s agent_allowlist invalid CIDR %q: %w", agentID, raw, err)
			}
			if err := checkAllowlistPrefixWidth(agentID, p.Masked()); err != nil {
				return err
			}
			continue
		}
		_, isIP, err := ValidateTargetAddress(raw)
		if err != nil {
			return fmt.Errorf("agent %s agent_allowlist %q: %w", agentID, raw, err)
		}
		if !isIP {
			lower := strings.ToLower(strings.TrimSuffix(raw, "."))
			if lower == "local" || strings.HasSuffix(lower, ".local") {
				return fmt.Errorf("agent %s agent_allowlist forbids .local mDNS hostname %q", agentID, raw)
			}
			distinctHosts[lower] = struct{}{}
			if len(distinctHosts) > 1024 {
				return fmt.Errorf("agent_allowlist exceeds 1024 distinct hostnames across fleet")
			}
		}
	}
	return nil
}

func checkAllowlistPrefixWidth(agentID string, p netip.Prefix) error {
	if p.Addr().Is4() && p.Bits() < 16 {
		return fmt.Errorf("agent %s agent_allowlist prefix %s broader than /16", agentID, p)
	}
	if p.Addr().Is6() && p.Bits() < 48 {
		return fmt.Errorf("agent %s agent_allowlist prefix %s broader than /48", agentID, p)
	}
	return nil
}

// ValidateHostPolicy performs structural and security validation of HostPolicy
// (docs/security-spec.md §Host policy, §Certificate revocation).
func ValidateHostPolicy(hp *HostPolicy) error {
	if hp == nil {
		return errors.New("host policy is nil")
	}
	if hp.SchemaVersion != 1 {
		return fmt.Errorf("unsupported host_policy schema_version %d (want 1)", hp.SchemaVersion)
	}
	if hp.WriterCertMaxLifetime.Duration < 0 {
		return fmt.Errorf("writer_cert_max_lifetime must be positive")
	}
	for _, tok := range hp.EgressRelaxable {
		total := 0
		if _, err := resolveAddressToken(tok, nil, 0, map[string]bool{}, map[string][]netip.Prefix{}, &total); err != nil {
			return fmt.Errorf("egress_relaxable %q: %w", tok, err)
		}
	}
	for _, tok := range hp.EgressCeiling {
		total := 0
		if _, err := resolveAddressToken(tok, nil, 0, map[string]bool{}, map[string][]netip.Prefix{}, &total); err != nil {
			return fmt.Errorf("egress_ceiling %q: %w", tok, err)
		}
	}
	if hp.Ceilings != nil {
		if len(hp.Ceilings.DSCP) > 0 {
			hasZero := false
			for _, d := range hp.Ceilings.DSCP {
				if d > 63 {
					return fmt.Errorf("ceilings.dscp value %d out of range 0..63", d)
				}
				if d == 0 {
					hasZero = true
				}
			}
			if !hasZero {
				return errors.New("ceilings.dscp must always include 0")
			}
		}
	}
	for _, ent := range hp.DenyList {
		if err := ValidateDenyListEntry(ent); err != nil {
			return err
		}
	}
	return nil
}

// ValidateDenyListEntry validates a HostPolicy deny_list entry:
// "sha256:<64 hex>", "spki-sha256:<64 hex>", or "agent:<identifier>" with non-empty reason.
func ValidateDenyListEntry(ent DenyListEntry) error {
	if strings.TrimSpace(ent.Reason) == "" {
		return fmt.Errorf("deny_list entry %q requires a non-empty reason", ent.Entry)
	}
	if hexPart, ok := strings.CutPrefix(ent.Entry, "sha256:"); ok {
		if !isLowerHex64(hexPart) {
			return fmt.Errorf("deny_list entry %q: sha256 must be 64 lowercase hex chars", ent.Entry)
		}
		return nil
	}
	if hexPart, ok := strings.CutPrefix(ent.Entry, "spki-sha256:"); ok {
		if !isLowerHex64(hexPart) {
			return fmt.Errorf("deny_list entry %q: spki-sha256 must be 64 lowercase hex chars", ent.Entry)
		}
		return nil
	}
	if agentName, ok := strings.CutPrefix(ent.Entry, "agent:"); ok {
		if err := ValidateIdentifier("deny_list.agent", agentName); err != nil {
			return err
		}
		return nil
	}
	return fmt.Errorf(`deny_list entry %q must start with "sha256:", "spki-sha256:", or "agent:"`, ent.Entry)
}

func isLowerHex64(s string) bool {
	if len(s) != 64 {
		return false
	}
	for i := 0; i < 64; i++ {
		c := s[i]
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	return true
}

func validateProbe(name string, p ProbeDef, listeners map[string]ListenerDef, tlsOptions map[string]TLSOptionDef, enforceDSCP bool, allowedDSCP []uint8) error {
	if err := validateLabels("probe."+name, p.Labels); err != nil {
		return err
	}
	if p.Family != "" && p.Family != "ipv4" && p.Family != "ipv6" {
		return fmt.Errorf("probe %s: invalid family %q (want ipv4 or ipv6)", name, p.Family)
	}
	if p.Histograms != "" && p.Histograms != "full" && p.Histograms != "mean" {
		return fmt.Errorf("probe %s: invalid histograms mode %q (want full or mean)", name, p.Histograms)
	}
	onDemand := p.OnDemandOnly != nil && bool(*p.OnDemandOnly)
	if !onDemand {
		if p.Type == ProbeICMP || p.Type == ProbeUDPTwoWay || p.Type == ProbeTCP {
			if p.Interval.Duration < time.Millisecond {
				return &CapacityError{Limit: "interval_floor", Detail: fmt.Sprintf("probe %s: interval %s below 1ms fixed floor", name, p.Interval.Duration)}
			}
		} else if p.Interval.Duration < 50*time.Millisecond && p.SweepInterval.Duration <= 0 {
			return fmt.Errorf("probe %s: interval %s must be >= 50ms", name, p.Interval.Duration)
		}
	}
	if p.Timeout.Duration < 50*time.Millisecond || p.Timeout.Duration > 60*time.Second {
		return fmt.Errorf("probe %s: timeout %s out of range [50ms, 60s]", name, p.Timeout.Duration)
	}
	if p.DSCP > 63 {
		return fmt.Errorf("probe %s: dscp %d out of range 0..63", name, p.DSCP)
	}
	if p.Type == ProbePMTUD && p.DSCP != 0 {
		return fmt.Errorf("probe %s: pmtud does not support non-zero dscp", name)
	}
	if enforceDSCP && !slices.Contains(allowedDSCP, p.DSCP) {
		return &CapacityError{Limit: "dscp", Detail: fmt.Sprintf("probe %s: dscp %d not in host_policy ceilings.dscp %v", name, p.DSCP, allowedDSCP)}
	}
	if p.TLSOption != "" {
		if p.Type != ProbeTCP {
			return fmt.Errorf("probe %s: tls_option is only valid on tcp probes", name)
		}
		if _, ok := tlsOptions[p.TLSOption]; !ok {
			return fmt.Errorf("probe %s: unknown tls_option %q", name, p.TLSOption)
		}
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
		if p.AppPingInterval.Duration > 0 && p.AppPingInterval.Duration < time.Millisecond {
			return &CapacityError{Limit: "interval_floor", Detail: fmt.Sprintf("probe %s: app_ping_interval %s below 1ms fixed floor", name, p.AppPingInterval.Duration)}
		}
	case ProbePath:
		if p.PathProtocol != "" && p.PathProtocol != "icmp" && p.PathProtocol != "udp" && p.PathProtocol != "tcp" {
			return fmt.Errorf("probe %s: invalid path_protocol %q", name, p.PathProtocol)
		}
		if p.MaxHops < 0 || p.MaxHops > 64 {
			return fmt.Errorf("probe %s: max_hops %d out of range 0..64", name, p.MaxHops)
		}
	case ProbePMTUD:
		if p.MinMTU != 0 && (p.MinMTU < 48 || p.MinMTU > 65535) {
			return fmt.Errorf("probe %s: min_mtu %d out of range 48..65535", name, p.MinMTU)
		}
		if p.MaxMTU != 0 && (p.MaxMTU < 48 || p.MaxMTU > 65535) {
			return fmt.Errorf("probe %s: max_mtu %d out of range 48..65535", name, p.MaxMTU)
		}
		if p.MinMTU > 0 && p.MaxMTU > 0 && p.MinMTU > p.MaxMTU {
			return fmt.Errorf("probe %s: min_mtu %d > max_mtu %d", name, p.MinMTU, p.MaxMTU)
		}
		minAllowed := 48
		if p.Family == "ipv6" {
			minAllowed = 68
		}
		for _, sz := range p.PMTUDSizes {
			if sz < minAllowed || sz > 65535 {
				return fmt.Errorf("probe %s: pmtud size %d out of range [%d, 65535]", name, sz, minAllowed)
			}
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
