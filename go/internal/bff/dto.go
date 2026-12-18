package bff

import (
	"bytes"
	"fmt"
	"slices"
	"time"

	"github.com/jacobcase/routesight/go/internal/config"
	"gopkg.in/yaml.v3"
)

// MeshDTO is the ergonomic JSON representation of config.MeshConfig used by the
// Web UI and Probe/Trigger Studio, round-tripping cleanly to canonical RouteSight YAML.
type MeshDTO struct {
	Kind              string                         `json:"kind"`
	SchemaVersion     int                            `json:"schema_version"`
	PSKs              []config.PSKDecl               `json:"psks,omitempty"`
	TLSOptions        map[string]config.TLSOptionDef `json:"tls_options,omitempty"`
	ReconcileInterval string                         `json:"agent_reconcile_interval,omitempty"`
	OverlapWindow     string                         `json:"overlap_window,omitempty"`
	InboundSkewGrace  string                         `json:"inbound_skew_grace,omitempty"`
	InboundDriftGrace string                         `json:"inbound_drift_grace,omitempty"`
	TriggersConfig    *config.TriggersRuntimeConfig  `json:"triggers_config,omitempty"`
	Limits            *LimitsDTO                     `json:"limits,omitempty"`
	AddressSets       map[string][]string            `json:"address_sets,omitempty"`
	EgressPolicy      EgressPolicyDTO                `json:"egress_policy"`
	TargetGroups      map[string]TargetGroupDTO      `json:"target_groups,omitempty"`
	Listeners         map[string]ListenerDTO         `json:"listeners,omitempty"`
	Probes            map[string]ProbeDTO            `json:"probes,omitempty"`
	TestSets          map[string]TestSetDTO          `json:"test_sets,omitempty"`
	Triggers          map[string]TriggerDTO          `json:"triggers,omitempty"`
}

type LimitsDTO struct {
	MaxProbesPerAgent     int    `json:"max_probes_per_agent,omitempty"`
	MaxInstancesPerAgent  int    `json:"max_instances_per_agent,omitempty"`
	MaxPPSPerAgent        int    `json:"max_pps_per_agent,omitempty"`
	MaxTriggersPerProbe   int    `json:"max_triggers_per_probe,omitempty"`
	MaxTriggerChainDepth  int    `json:"max_trigger_chain_depth,omitempty"`
	MaxTriggerWindow      string `json:"max_trigger_window,omitempty"`
	MaxReplayStatesTotal  int    `json:"max_replay_states_total,omitempty"`
	MaxReplayStatesPerSrc int    `json:"max_replay_states_per_source,omitempty"`
	MaxListenerConns      int    `json:"max_listener_conns,omitempty"`
	MaxConfigBytes        int    `json:"max_config_bytes,omitempty"`
	MaxTargetsPerGroup    int    `json:"max_targets_per_group,omitempty"`
}

type EgressPolicyDTO struct {
	DenylistExclude []string `json:"egress_denylist_exclude,omitempty"`
	Deny            []string `json:"deny,omitempty"`
	Allow           []string `json:"allow,omitempty"`
}

type TargetGroupDTO struct {
	Targets []TargetEntryDTO `json:"targets"`
}

type TargetEntryDTO struct {
	Name        string            `json:"name"`
	Address     string            `json:"address,omitempty"`
	Agent       string            `json:"agent,omitempty"`
	ListenerRef string            `json:"listener_ref,omitempty"`
	Port        uint16            `json:"port,omitempty"`
	Labels      map[string]string `json:"labels,omitempty"`
}

type ListenerDTO struct {
	Protocol             string            `json:"protocol"`
	Bind                 string            `json:"bind"`
	Port                 uint16            `json:"port"`
	Auth                 string            `json:"auth"`
	ACLSourceCIDRs       []string          `json:"acl_source_cidrs,omitempty"`
	TLSOption            string            `json:"tls_option,omitempty"`
	MaxConns             int               `json:"max_conns,omitempty"`
	MaxConnsPerSource    int               `json:"max_conns_per_source,omitempty"`
	IdleTimeout          string            `json:"idle_timeout,omitempty"`
	ReplayStateTotal     int               `json:"replay_state_total,omitempty"`
	ReplayStatePerSource int               `json:"replay_state_per_source,omitempty"`
	ReplayStateIdleGC    string            `json:"replay_state_idle_gc,omitempty"`
	TCPPostAcceptRate    float64           `json:"tcp_post_accept_rate,omitempty"`
	TCPPostAcceptBurst   int               `json:"tcp_post_accept_burst,omitempty"`
	Agents               []string          `json:"agents,omitempty"`
	AgentSelector        map[string]string `json:"agent_selector,omitempty"`
}

type ProbeDTO struct {
	Type                  string            `json:"type"`
	Family                string            `json:"family,omitempty"`
	Interval              string            `json:"interval,omitempty"`
	Timeout               string            `json:"timeout"`
	PayloadBytes          int               `json:"payload_bytes,omitempty"`
	DSCP                  uint8             `json:"dscp,omitempty"`
	DontFragment          *bool             `json:"dont_fragment,omitempty"`
	Auth                  string            `json:"auth,omitempty"`
	ListenerRef           string            `json:"listener_ref,omitempty"`
	Port                  uint16            `json:"port,omitempty"`
	AppPing               *bool             `json:"app_ping,omitempty"`
	AppPingInterval       string            `json:"app_ping_interval,omitempty"`
	ConnectionMaxLifetime string            `json:"connection_max_lifetime,omitempty"`
	TCPUserTimeout        string            `json:"tcp_user_timeout,omitempty"`
	Bare                  *bool             `json:"bare,omitempty"`
	TLS                   *bool             `json:"tls,omitempty"`
	TLSOption             string            `json:"tls_option,omitempty"`
	TLSServerName         string            `json:"tls_server_name,omitempty"`
	BurstSize             int               `json:"burst_size,omitempty"`
	BurstSpacing          string            `json:"burst_spacing,omitempty"`
	MaxHops               int               `json:"max_hops,omitempty"`
	PathProtocol          string            `json:"path_protocol,omitempty"`
	MinMTU                int               `json:"min_mtu,omitempty"`
	MaxMTU                int               `json:"max_mtu,omitempty"`
	PMTUDSizes            []int             `json:"pmtud_sizes,omitempty"`
	SweepInterval         string            `json:"sweep_interval,omitempty"`
	IntraSweepPace        string            `json:"intra_sweep_pace,omitempty"`
	Histograms            string            `json:"histograms,omitempty"`
	AllowEgress           []string          `json:"allow_egress,omitempty"`
	ScheduleJitterMax     string            `json:"schedule_jitter_max,omitempty"`
	LogICMPAnomalyEvents  *bool             `json:"log_icmp_anomaly_events,omitempty"`
	OnDemandOnly          *bool             `json:"on_demand_only,omitempty"`
	Labels                map[string]string `json:"labels,omitempty"`
}

type TestSetDTO struct {
	Sources        []string          `json:"sources,omitempty"`
	SourceSelector map[string]string `json:"source_selector,omitempty"`
	TargetGroup    string            `json:"target_group,omitempty"`
	TargetAgents   []string          `json:"target_agents,omitempty"`
	TargetSelector map[string]string `json:"target_selector,omitempty"`
	Probes         []string          `json:"probes"`
	Triggers       []string          `json:"triggers,omitempty"`
	Labels         map[string]string `json:"labels,omitempty"`
}

type TriggerDTO struct {
	SourceProbe string `json:"source_probe"`
	TargetProbe string `json:"target_probe"`
	Condition   string `json:"condition"`
	Count       int    `json:"count,omitempty"`
	Interval    string `json:"interval,omitempty"`
	Cooldown    string `json:"cooldown"`
	MaxPerHour  int    `json:"max_per_hour,omitempty"`
	PinDstAddr  *bool  `json:"pin_dst_addr,omitempty"`
	TargetAgent string `json:"target_agent,omitempty"`
	TargetHost  string `json:"target_host,omitempty"`
}

type InventoryDTO struct {
	Kind          string                   `json:"kind"`
	SchemaVersion int                      `json:"schema_version"`
	Agents        map[string]AgentEntryDTO `json:"agents"`
}

type AgentEntryDTO struct {
	Labels              map[string]string                `json:"labels,omitempty"`
	AdvertisedEndpoints map[string]AdvertisedEndpointDTO `json:"advertised_endpoints,omitempty"`
	AgentAllowlist      []string                         `json:"agent_allowlist,omitempty"`
	ReconcileInterval   string                           `json:"agent_reconcile_interval,omitempty"`
	Disabled            *bool                            `json:"disabled,omitempty"`
}

type AdvertisedEndpointDTO struct {
	Address string `json:"address"`
	Port    uint16 `json:"port,omitempty"`
}

type PlanSummaryDTO struct {
	TotalInstances     int                   `json:"total_instances"`
	TotalEstPPS        float64               `json:"total_est_pps"`
	Agents             []AgentPlanSummaryDTO `json:"agents"`
	TriggerEdges       []TriggerEdgeDTO      `json:"trigger_edges"`
	DanglingReferences []string              `json:"dangling_references"`
	Limits             LimitsDTO             `json:"limits"`
	BuiltinDenySets    map[string][]string   `json:"builtin_deny_sets"`
}

type AgentPlanSummaryDTO struct {
	AgentID       string   `json:"agent_id"`
	ListenerCount int      `json:"listener_count"`
	InstanceCount int      `json:"instance_count"`
	EstPPS        float64  `json:"est_pps"`
	Listeners     []string `json:"listeners"`
	Probes        []string `json:"probes"`
}

type TriggerEdgeDTO struct {
	Name        string `json:"name"`
	SourceProbe string `json:"source_probe"`
	TargetProbe string `json:"target_probe"`
	Condition   string `json:"condition"`
	Cooldown    string `json:"cooldown"`
	MaxWindow   string `json:"max_window,omitempty"`
	MaxPerHour  int    `json:"max_per_hour,omitempty"`
	PinDstAddr  bool   `json:"pin_dst_addr"`
}

func strictBoolToPtr(b *config.StrictBool) *bool {
	if b == nil {
		return nil
	}
	v := bool(*b)
	return &v
}

func ptrToStrictBool(b *bool) *config.StrictBool {
	if b == nil {
		return nil
	}
	v := config.StrictBool(*b)
	return &v
}

func durToStr(d config.Duration) string {
	if d.Duration == 0 {
		return ""
	}
	return d.String()
}

func strToDur(s string) (config.Duration, error) {
	if s == "" {
		return config.Duration{}, nil
	}
	d, err := time.ParseDuration(s)
	if err != nil {
		return config.Duration{}, err
	}
	return config.Duration{Duration: d}, nil
}

func meshToDTO(m *config.MeshConfig) *MeshDTO {
	if m == nil {
		return nil
	}
	out := &MeshDTO{
		Kind:              string(m.Kind),
		SchemaVersion:     m.SchemaVersion,
		PSKs:              m.PSKs,
		TLSOptions:        m.TLSOptions,
		ReconcileInterval: durToStr(m.ReconcileInterval),
		OverlapWindow:     durToStr(m.OverlapWindow),
		InboundSkewGrace:  durToStr(m.InboundSkewGrace),
		InboundDriftGrace: durToStr(m.InboundDriftGrace),
		TriggersConfig:    m.TriggersConfig,
		AddressSets:       m.AddressSets,
		EgressPolicy: EgressPolicyDTO{
			DenylistExclude: m.EgressPolicy.DenylistExclude,
			Deny:            m.EgressPolicy.Deny,
			Allow:           m.EgressPolicy.Allow,
		},
		TargetGroups: make(map[string]TargetGroupDTO, len(m.TargetGroups)),
		Listeners:    make(map[string]ListenerDTO, len(m.Listeners)),
		Probes:       make(map[string]ProbeDTO, len(m.Probes)),
		TestSets:     make(map[string]TestSetDTO, len(m.TestSets)),
		Triggers:     make(map[string]TriggerDTO, len(m.Triggers)),
	}
	if m.Limits != nil {
		l := limitsToDTO(*m.Limits)
		out.Limits = &l
	}
	for k, tg := range m.TargetGroups {
		entries := make([]TargetEntryDTO, 0, len(tg.Targets))
		for _, t := range tg.Targets {
			entries = append(entries, TargetEntryDTO{
				Name:        t.Name,
				Address:     t.Address,
				Agent:       t.Agent,
				ListenerRef: t.ListenerRef,
				Port:        t.Port,
				Labels:      t.Labels,
			})
		}
		out.TargetGroups[k] = TargetGroupDTO{Targets: entries}
	}
	for k, l := range m.Listeners {
		var aclCIDRs []string
		if l.ACL != nil {
			aclCIDRs = l.ACL.SourceCIDRs
		}
		out.Listeners[k] = ListenerDTO{
			Protocol:             l.Protocol,
			Bind:                 l.Bind,
			Port:                 l.Port,
			Auth:                 string(l.Auth),
			ACLSourceCIDRs:       aclCIDRs,
			TLSOption:            l.TLSOption,
			MaxConns:             l.MaxConns,
			MaxConnsPerSource:    l.MaxConnsPerSource,
			IdleTimeout:          durToStr(l.IdleTimeout),
			ReplayStateTotal:     l.ReplayStateTotal,
			ReplayStatePerSource: l.ReplayStatePerSource,
			ReplayStateIdleGC:    durToStr(l.ReplayStateIdleGC),
			TCPPostAcceptRate:    l.TCPPostAcceptRate,
			TCPPostAcceptBurst:   l.TCPPostAcceptBurst,
			Agents:               l.Agents,
			AgentSelector:        l.AgentSelector,
		}
	}
	for k, p := range m.Probes {
		out.Probes[k] = ProbeDTO{
			Type:                  string(p.Type),
			Family:                p.Family,
			Interval:              durToStr(p.Interval),
			Timeout:               durToStr(p.Timeout),
			PayloadBytes:          p.PayloadBytes,
			DSCP:                  p.DSCP,
			DontFragment:          strictBoolToPtr(p.DontFragment),
			Auth:                  string(p.Auth),
			ListenerRef:           p.ListenerRef,
			Port:                  p.Port,
			AppPing:               strictBoolToPtr(p.AppPing),
			AppPingInterval:       durToStr(p.AppPingInterval),
			ConnectionMaxLifetime: durToStr(p.ConnectionMaxLifetime),
			TCPUserTimeout:        durToStr(p.TCPUserTimeout),
			Bare:                  strictBoolToPtr(p.Bare),
			TLS:                   strictBoolToPtr(p.TLS),
			TLSOption:             p.TLSOption,
			TLSServerName:         p.TLSServerName,
			BurstSize:             p.BurstSize,
			BurstSpacing:          durToStr(p.BurstSpacing),
			MaxHops:               p.MaxHops,
			PathProtocol:          p.PathProtocol,
			MinMTU:                p.MinMTU,
			MaxMTU:                p.MaxMTU,
			PMTUDSizes:            p.PMTUDSizes,
			SweepInterval:         durToStr(p.SweepInterval),
			IntraSweepPace:        durToStr(p.IntraSweepPace),
			Histograms:            p.Histograms,
			AllowEgress:           p.AllowEgress,
			ScheduleJitterMax:     durToStr(p.ScheduleJitterMax),
			LogICMPAnomalyEvents:  strictBoolToPtr(p.LogICMPAnomalyEvents),
			OnDemandOnly:          strictBoolToPtr(p.OnDemandOnly),
			Labels:                p.Labels,
		}
	}
	for k, ts := range m.TestSets {
		out.TestSets[k] = TestSetDTO{
			Sources:        ts.Sources,
			SourceSelector: ts.SourceSelector,
			TargetGroup:    ts.TargetGroup,
			TargetAgents:   ts.TargetAgents,
			TargetSelector: ts.TargetSelector,
			Probes:         ts.Probes,
			Triggers:       ts.Triggers,
			Labels:         ts.Labels,
		}
	}
	for k, tr := range m.Triggers {
		out.Triggers[k] = TriggerDTO{
			SourceProbe: tr.SourceProbe,
			TargetProbe: tr.TargetProbe,
			Condition:   tr.Condition,
			Count:       tr.Count,
			Interval:    durToStr(tr.Interval),
			Cooldown:    durToStr(tr.Cooldown),
			MaxPerHour:  tr.MaxPerHour,
			PinDstAddr:  strictBoolToPtr(tr.PinDstAddr),
			TargetAgent: tr.TargetAgent,
			TargetHost:  tr.TargetHost,
		}
	}
	return out
}

func limitsToDTO(l config.Limits) LimitsDTO {
	return LimitsDTO{
		MaxProbesPerAgent:     l.MaxProbesPerAgent,
		MaxInstancesPerAgent:  l.MaxInstancesPerAgent,
		MaxPPSPerAgent:        l.MaxPPSPerAgent,
		MaxTriggersPerProbe:   l.MaxTriggersPerProbe,
		MaxTriggerChainDepth:  l.MaxTriggerChainDepth,
		MaxTriggerWindow:      durToStr(l.MaxTriggerWindow),
		MaxReplayStatesTotal:  l.MaxReplayStatesTotal,
		MaxReplayStatesPerSrc: l.MaxReplayStatesPerSrc,
		MaxListenerConns:      l.MaxListenerConns,
		MaxConfigBytes:        l.MaxConfigBytes,
		MaxTargetsPerGroup:    l.MaxTargetsPerGroup,
	}
}

func dtoToMesh(d *MeshDTO) (*config.MeshConfig, error) {
	if d == nil {
		return nil, fmt.Errorf("mesh payload is nil")
	}
	kind := config.KindMeshConfig
	if d.Kind != "" {
		kind = config.Kind(d.Kind)
	}
	sv := d.SchemaVersion
	if sv == 0 {
		sv = 1
	}
	recInt, err := strToDur(d.ReconcileInterval)
	if err != nil {
		return nil, fmt.Errorf("agent_reconcile_interval: %w", err)
	}
	ovWin, err := strToDur(d.OverlapWindow)
	if err != nil {
		return nil, fmt.Errorf("overlap_window: %w", err)
	}
	skewG, err := strToDur(d.InboundSkewGrace)
	if err != nil {
		return nil, fmt.Errorf("inbound_skew_grace: %w", err)
	}
	driftG, err := strToDur(d.InboundDriftGrace)
	if err != nil {
		return nil, fmt.Errorf("inbound_drift_grace: %w", err)
	}
	out := &config.MeshConfig{
		Kind:              kind,
		SchemaVersion:     sv,
		PSKs:              d.PSKs,
		TLSOptions:        d.TLSOptions,
		ReconcileInterval: recInt,
		OverlapWindow:     ovWin,
		InboundSkewGrace:  skewG,
		InboundDriftGrace: driftG,
		TriggersConfig:    d.TriggersConfig,
		AddressSets:       d.AddressSets,
		EgressPolicy: config.EgressPolicy{
			DenylistExclude: d.EgressPolicy.DenylistExclude,
			Deny:            d.EgressPolicy.Deny,
			Allow:           d.EgressPolicy.Allow,
		},
	}
	if d.Limits != nil {
		mw, err := strToDur(d.Limits.MaxTriggerWindow)
		if err != nil {
			return nil, fmt.Errorf("limits.max_trigger_window: %w", err)
		}
		out.Limits = &config.Limits{
			MaxProbesPerAgent:     d.Limits.MaxProbesPerAgent,
			MaxInstancesPerAgent:  d.Limits.MaxInstancesPerAgent,
			MaxPPSPerAgent:        d.Limits.MaxPPSPerAgent,
			MaxTriggersPerProbe:   d.Limits.MaxTriggersPerProbe,
			MaxTriggerChainDepth:  d.Limits.MaxTriggerChainDepth,
			MaxTriggerWindow:      mw,
			MaxReplayStatesTotal:  d.Limits.MaxReplayStatesTotal,
			MaxReplayStatesPerSrc: d.Limits.MaxReplayStatesPerSrc,
			MaxListenerConns:      d.Limits.MaxListenerConns,
			MaxConfigBytes:        d.Limits.MaxConfigBytes,
			MaxTargetsPerGroup:    d.Limits.MaxTargetsPerGroup,
		}
	}
	if len(d.TargetGroups) > 0 {
		out.TargetGroups = make(map[string]config.TargetGroup, len(d.TargetGroups))
		for k, tg := range d.TargetGroups {
			entries := make([]config.TargetEntry, 0, len(tg.Targets))
			for _, t := range tg.Targets {
				entries = append(entries, config.TargetEntry{
					Name:        t.Name,
					Address:     t.Address,
					Agent:       t.Agent,
					ListenerRef: t.ListenerRef,
					Port:        t.Port,
					Labels:      t.Labels,
				})
			}
			out.TargetGroups[k] = config.TargetGroup{Targets: entries}
		}
	}
	if len(d.Listeners) > 0 {
		out.Listeners = make(map[string]config.ListenerDef, len(d.Listeners))
		for k, l := range d.Listeners {
			idle, err := strToDur(l.IdleTimeout)
			if err != nil {
				return nil, fmt.Errorf("listener %s idle_timeout: %w", k, err)
			}
			idleGC, err := strToDur(l.ReplayStateIdleGC)
			if err != nil {
				return nil, fmt.Errorf("listener %s replay_state_idle_gc: %w", k, err)
			}
			var acl *config.ListenerACL
			if len(l.ACLSourceCIDRs) > 0 {
				acl = &config.ListenerACL{SourceCIDRs: l.ACLSourceCIDRs}
			}
			out.Listeners[k] = config.ListenerDef{
				Protocol:             l.Protocol,
				Bind:                 l.Bind,
				Port:                 l.Port,
				Auth:                 config.AuthMode(l.Auth),
				ACL:                  acl,
				TLSOption:            l.TLSOption,
				MaxConns:             l.MaxConns,
				MaxConnsPerSource:    l.MaxConnsPerSource,
				IdleTimeout:          idle,
				ReplayStateTotal:     l.ReplayStateTotal,
				ReplayStatePerSource: l.ReplayStatePerSource,
				ReplayStateIdleGC:    idleGC,
				TCPPostAcceptRate:    l.TCPPostAcceptRate,
				TCPPostAcceptBurst:   l.TCPPostAcceptBurst,
				Agents:               l.Agents,
				AgentSelector:        l.AgentSelector,
			}
		}
	}
	if len(d.Probes) > 0 {
		out.Probes = make(map[string]config.ProbeDef, len(d.Probes))
		for k, p := range d.Probes {
			iv, err := strToDur(p.Interval)
			if err != nil {
				return nil, fmt.Errorf("probe %s interval: %w", k, err)
			}
			to, err := strToDur(p.Timeout)
			if err != nil {
				return nil, fmt.Errorf("probe %s timeout: %w", k, err)
			}
			bs, err := strToDur(p.BurstSpacing)
			if err != nil {
				return nil, fmt.Errorf("probe %s burst_spacing: %w", k, err)
			}
			api, err := strToDur(p.AppPingInterval)
			if err != nil {
				return nil, fmt.Errorf("probe %s app_ping_interval: %w", k, err)
			}
			cml, err := strToDur(p.ConnectionMaxLifetime)
			if err != nil {
				return nil, fmt.Errorf("probe %s connection_max_lifetime: %w", k, err)
			}
			tut, err := strToDur(p.TCPUserTimeout)
			if err != nil {
				return nil, fmt.Errorf("probe %s tcp_user_timeout: %w", k, err)
			}
			swi, err := strToDur(p.SweepInterval)
			if err != nil {
				return nil, fmt.Errorf("probe %s sweep_interval: %w", k, err)
			}
			isp, err := strToDur(p.IntraSweepPace)
			if err != nil {
				return nil, fmt.Errorf("probe %s intra_sweep_pace: %w", k, err)
			}
			sjm, err := strToDur(p.ScheduleJitterMax)
			if err != nil {
				return nil, fmt.Errorf("probe %s schedule_jitter_max: %w", k, err)
			}
			out.Probes[k] = config.ProbeDef{
				Type:                  config.ProbeType(p.Type),
				Family:                p.Family,
				Interval:              iv,
				Timeout:               to,
				PayloadBytes:          p.PayloadBytes,
				DSCP:                  p.DSCP,
				DontFragment:          ptrToStrictBool(p.DontFragment),
				Auth:                  config.AuthMode(p.Auth),
				ListenerRef:           p.ListenerRef,
				Port:                  p.Port,
				AppPing:               ptrToStrictBool(p.AppPing),
				AppPingInterval:       api,
				ConnectionMaxLifetime: cml,
				TCPUserTimeout:        tut,
				Bare:                  ptrToStrictBool(p.Bare),
				TLS:                   ptrToStrictBool(p.TLS),
				TLSOption:             p.TLSOption,
				TLSServerName:         p.TLSServerName,
				BurstSize:             p.BurstSize,
				BurstSpacing:          bs,
				MaxHops:               p.MaxHops,
				PathProtocol:          p.PathProtocol,
				MinMTU:                p.MinMTU,
				MaxMTU:                p.MaxMTU,
				PMTUDSizes:            p.PMTUDSizes,
				SweepInterval:         swi,
				IntraSweepPace:        isp,
				Histograms:            p.Histograms,
				AllowEgress:           p.AllowEgress,
				ScheduleJitterMax:     sjm,
				LogICMPAnomalyEvents:  ptrToStrictBool(p.LogICMPAnomalyEvents),
				OnDemandOnly:          ptrToStrictBool(p.OnDemandOnly),
				Labels:                p.Labels,
			}
		}
	}
	if len(d.TestSets) > 0 {
		out.TestSets = make(map[string]config.TestSetDef, len(d.TestSets))
		for k, ts := range d.TestSets {
			out.TestSets[k] = config.TestSetDef{
				Sources:        ts.Sources,
				SourceSelector: ts.SourceSelector,
				TargetGroup:    ts.TargetGroup,
				TargetAgents:   ts.TargetAgents,
				TargetSelector: ts.TargetSelector,
				Probes:         ts.Probes,
				Triggers:       ts.Triggers,
				Labels:         ts.Labels,
			}
		}
	}
	if len(d.Triggers) > 0 {
		out.Triggers = make(map[string]config.TriggerDef, len(d.Triggers))
		for k, tr := range d.Triggers {
			cd, err := strToDur(tr.Cooldown)
			if err != nil {
				return nil, fmt.Errorf("trigger %s cooldown: %w", k, err)
			}
			iv, err := strToDur(tr.Interval)
			if err != nil {
				return nil, fmt.Errorf("trigger %s interval: %w", k, err)
			}
			out.Triggers[k] = config.TriggerDef{
				SourceProbe: tr.SourceProbe,
				TargetProbe: tr.TargetProbe,
				Condition:   tr.Condition,
				Count:       tr.Count,
				Interval:    iv,
				Cooldown:    cd,
				MaxPerHour:  tr.MaxPerHour,
				PinDstAddr:  ptrToStrictBool(tr.PinDstAddr),
				TargetAgent: tr.TargetAgent,
				TargetHost:  tr.TargetHost,
			}
		}
	}
	return out, nil
}

func marshalYAML(v any) ([]byte, error) {
	var buf bytes.Buffer
	enc := yaml.NewEncoder(&buf)
	enc.SetIndent(2)
	if err := enc.Encode(v); err != nil {
		return nil, err
	}
	if err := enc.Close(); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

func inventoryToDTO(inv *config.Inventory) *InventoryDTO {
	if inv == nil {
		return nil
	}
	out := &InventoryDTO{
		Kind:          string(inv.Kind),
		SchemaVersion: inv.SchemaVersion,
		Agents:        make(map[string]AgentEntryDTO, len(inv.Agents)),
	}
	for k, a := range inv.Agents {
		eps := make(map[string]AdvertisedEndpointDTO, len(a.AdvertisedEndpoints))
		for ek, ev := range a.AdvertisedEndpoints {
			eps[ek] = AdvertisedEndpointDTO{
				Address: ev.Address,
				Port:    ev.Port,
			}
		}
		out.Agents[k] = AgentEntryDTO{
			Labels:              a.Labels,
			AdvertisedEndpoints: eps,
			AgentAllowlist:      a.AgentAllowlist,
			ReconcileInterval:   durToStr(a.ReconcileInterval),
			Disabled:            strictBoolToPtr(a.Disabled),
		}
	}
	return out
}

func dtoToInventory(d *InventoryDTO) (*config.Inventory, error) {
	if d == nil {
		return nil, fmt.Errorf("inventory payload is nil")
	}
	sv := d.SchemaVersion
	if sv == 0 {
		sv = 1
	}
	out := &config.Inventory{
		Kind:          config.KindInventory,
		SchemaVersion: sv,
		Agents:        make(map[string]config.AgentEntry, len(d.Agents)),
	}
	for k, a := range d.Agents {
		eps := make(map[string]config.AdvertisedEndpoint, len(a.AdvertisedEndpoints))
		for ek, ev := range a.AdvertisedEndpoints {
			eps[ek] = config.AdvertisedEndpoint{
				Address: ev.Address,
				Port:    ev.Port,
			}
		}
		recInt, err := strToDur(a.ReconcileInterval)
		if err != nil {
			return nil, fmt.Errorf("agent %s agent_reconcile_interval: %w", k, err)
		}
		out.Agents[k] = config.AgentEntry{
			Labels:              a.Labels,
			AdvertisedEndpoints: eps,
			AgentAllowlist:      a.AgentAllowlist,
			ReconcileInterval:   recInt,
			Disabled:            ptrToStrictBool(a.Disabled),
		}
	}
	return out, nil
}

func buildPlanSummary(vm *config.ValidatedMesh) *PlanSummaryDTO {
	if vm == nil {
		return nil
	}
	out := &PlanSummaryDTO{
		DanglingReferences: vm.DanglingReferences,
		Limits:             limitsToDTO(vm.Limits),
		BuiltinDenySets:    config.BuiltinDefaultDenySets,
	}
	if out.DanglingReferences == nil {
		out.DanglingReferences = []string{}
	}
	aids := make([]string, 0, len(vm.AgentPlans))
	for k := range vm.AgentPlans {
		aids = append(aids, k)
	}
	slices.Sort(aids)
	for _, aid := range aids {
		p := vm.AgentPlans[aid]
		lNames := make([]string, 0, len(p.Listeners))
		for _, l := range p.Listeners {
			lNames = append(lNames, l.Name)
		}
		pSet := make(map[string]struct{})
		for _, inst := range p.Instances {
			pSet[inst.ProbeName] = struct{}{}
		}
		pNames := make([]string, 0, len(pSet))
		for pn := range pSet {
			pNames = append(pNames, pn)
		}
		slices.Sort(pNames)
		out.TotalInstances += len(p.Instances)
		out.TotalEstPPS += p.EstPPS
		out.Agents = append(out.Agents, AgentPlanSummaryDTO{
			AgentID:       aid,
			ListenerCount: len(p.Listeners),
			InstanceCount: len(p.Instances),
			EstPPS:        p.EstPPS,
			Listeners:     lNames,
			Probes:        pNames,
		})
	}
	trNames := make([]string, 0, len(vm.Mesh.Triggers))
	for k := range vm.Mesh.Triggers {
		trNames = append(trNames, k)
	}
	slices.Sort(trNames)
	for _, name := range trNames {
		tr := vm.Mesh.Triggers[name]
		mw := ""
		if ct := vm.Triggers[name]; ct != nil && ct.MaxWindow > 0 {
			mw = ct.MaxWindow.String()
		}
		pin := true
		if tr.PinDstAddr != nil {
			pin = bool(*tr.PinDstAddr)
		}
		out.TriggerEdges = append(out.TriggerEdges, TriggerEdgeDTO{
			Name:        name,
			SourceProbe: tr.SourceProbe,
			TargetProbe: tr.TargetProbe,
			Condition:   tr.Condition,
			Cooldown:    durToStr(tr.Cooldown),
			MaxWindow:   mw,
			MaxPerHour:  tr.MaxPerHour,
			PinDstAddr:  pin,
		})
	}
	if out.Agents == nil {
		out.Agents = []AgentPlanSummaryDTO{}
	}
	if out.TriggerEdges == nil {
		out.TriggerEdges = []TriggerEdgeDTO{}
	}
	return out
}
