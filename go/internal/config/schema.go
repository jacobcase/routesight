// Package config implements strict YAML schema parsing, validation, egress
// evaluation, and trigger expression compilation (docs/design.md §Configuration,
// docs/security-spec.md §Configuration and validation).
package config

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"strings"
	"time"
	"unicode/utf8"

	"gopkg.in/yaml.v3"
)

// Kind discriminates top-level YAML documents.
type Kind string

const (
	KindMeshConfig Kind = "MeshConfig"
	KindInventory  Kind = "Inventory"
	KindHostPolicy Kind = "HostPolicy"
	KindCPConfig   Kind = "CPConfig"
	KindAgentCfg   Kind = "AgentConfig"
	KindCLIConfig  Kind = "CLIConfig"
)

// AuthMode is the closed probe wire-authentication enum.
type AuthMode string

const (
	AuthHMAC AuthMode = "hmac"
	AuthNone AuthMode = "none"
)

// UnmarshalYAML enforces the closed enum {hmac, none}.
func (a *AuthMode) UnmarshalYAML(value *yaml.Node) error {
	if value.Kind != yaml.ScalarNode || value.ShortTag() != "!!str" {
		return fmt.Errorf("auth must be string \"hmac\" or \"none\"")
	}
	switch AuthMode(value.Value) {
	case AuthHMAC, AuthNone:
		*a = AuthMode(value.Value)
		return nil
	default:
		return fmt.Errorf("invalid auth mode %q: must be \"hmac\" or \"none\"", value.Value)
	}
}

// StrictBool rejects YAML 1.1 boolean-like strings (yes/no/on/off) and only
// accepts canonical YAML 1.2 true/false scalars.
type StrictBool bool

// UnmarshalYAML enforces canonical true/false booleans.
func (b *StrictBool) UnmarshalYAML(value *yaml.Node) error {
	if value.Kind != yaml.ScalarNode || value.ShortTag() != "!!bool" {
		return fmt.Errorf("boolean field must be true or false (got %q)", value.Value)
	}
	switch value.Value {
	case "true":
		*b = true
		return nil
	case "false":
		*b = false
		return nil
	default:
		return fmt.Errorf("boolean field must be lowercase true or false (got %q)", value.Value)
	}
}

// Duration wraps time.Duration for strict YAML string parsing.
type Duration struct {
	time.Duration
}

// UnmarshalYAML parses a Go duration string and rejects bare numbers.
func (d *Duration) UnmarshalYAML(value *yaml.Node) error {
	if value.Kind != yaml.ScalarNode || value.ShortTag() != "!!str" {
		return fmt.Errorf("duration must be a string (e.g. \"5s\"), got %q", value.Value)
	}
	parsed, err := time.ParseDuration(value.Value)
	if err != nil {
		return fmt.Errorf("invalid duration %q: %w", value.Value, err)
	}
	d.Duration = parsed
	return nil
}

// MarshalYAML emits the canonical Go duration string.
func (d Duration) MarshalYAML() (any, error) {
	return d.String(), nil
}

// StringOrSlice accepts either a single YAML string or a YAML sequence of strings.
type StringOrSlice []string

// UnmarshalYAML parses either a scalar string or a sequence of strings.
func (s *StringOrSlice) UnmarshalYAML(value *yaml.Node) error {
	switch value.Kind {
	case yaml.ScalarNode:
		if value.ShortTag() != "!!str" || value.Value == "" {
			return fmt.Errorf("expected non-empty string or string list, got %q", value.Value)
		}
		*s = []string{value.Value}
		return nil
	case yaml.SequenceNode:
		out := make([]string, 0, len(value.Content))
		for _, item := range value.Content {
			if item.Kind != yaml.ScalarNode || item.ShortTag() != "!!str" || item.Value == "" {
				return fmt.Errorf("list element must be a non-empty string, got %q", item.Value)
			}
			out = append(out, item.Value)
		}
		*s = out
		return nil
	default:
		return fmt.Errorf("expected string or list of strings")
	}
}

// Limits holds closed system resource limits with non-zero validation and hard ceilings.
type Limits struct {
	MaxProbesPerAgent     int      `yaml:"max_probes_per_agent,omitempty"`
	MaxInstancesPerAgent  int      `yaml:"max_instances_per_agent,omitempty"`
	MaxPPSPerAgent        int      `yaml:"max_pps_per_agent,omitempty"`
	MaxTriggersPerProbe   int      `yaml:"max_triggers_per_probe,omitempty"`
	MaxTriggerChainDepth  int      `yaml:"max_trigger_chain_depth,omitempty"`
	MaxTriggerWindow      Duration `yaml:"max_trigger_window,omitempty"`
	MaxReplayStatesTotal  int      `yaml:"max_replay_states_total,omitempty"`
	MaxReplayStatesPerSrc int      `yaml:"max_replay_states_per_source,omitempty"`
	MaxListenerConns      int      `yaml:"max_listener_conns,omitempty"`
	MaxConfigBytes        int      `yaml:"max_config_bytes,omitempty"`
	MaxTargetsPerGroup    int      `yaml:"max_targets_per_group,omitempty"`
}

// UnmarshalYAML rejects explicit 0 or negative values for any limit field
// ("0 never means unlimited or off" per docs/security-spec.md §Limit ceilings).
func (l *Limits) UnmarshalYAML(value *yaml.Node) error {
	if value.Kind != yaml.MappingNode {
		return errors.New("limits must be a YAML mapping")
	}
	type rawLimits struct {
		MaxProbesPerAgent     *int      `yaml:"max_probes_per_agent,omitempty"`
		MaxInstancesPerAgent  *int      `yaml:"max_instances_per_agent,omitempty"`
		MaxPPSPerAgent        *int      `yaml:"max_pps_per_agent,omitempty"`
		MaxTriggersPerProbe   *int      `yaml:"max_triggers_per_probe,omitempty"`
		MaxTriggerChainDepth  *int      `yaml:"max_trigger_chain_depth,omitempty"`
		MaxTriggerWindow      *Duration `yaml:"max_trigger_window,omitempty"`
		MaxReplayStatesTotal  *int      `yaml:"max_replay_states_total,omitempty"`
		MaxReplayStatesPerSrc *int      `yaml:"max_replay_states_per_source,omitempty"`
		MaxListenerConns      *int      `yaml:"max_listener_conns,omitempty"`
		MaxConfigBytes        *int      `yaml:"max_config_bytes,omitempty"`
		MaxTargetsPerGroup    *int      `yaml:"max_targets_per_group,omitempty"`
	}
	var raw rawLimits
	// Re-encode node and decode with KnownFields(true).
	buf, err := yaml.Marshal(value)
	if err != nil {
		return err
	}
	dec := yaml.NewDecoder(bytes.NewReader(buf))
	dec.KnownFields(true)
	if err := dec.Decode(&raw); err != nil {
		return err
	}
	checkNonZero := func(name string, p *int, dst *int) error {
		if p == nil {
			return nil
		}
		if *p <= 0 {
			return fmt.Errorf("limits.%s must be > 0 (0 never means unlimited)", name)
		}
		*dst = *p
		return nil
	}
	for _, item := range []struct {
		name string
		src  *int
		dst  *int
	}{
		{"max_probes_per_agent", raw.MaxProbesPerAgent, &l.MaxProbesPerAgent},
		{"max_instances_per_agent", raw.MaxInstancesPerAgent, &l.MaxInstancesPerAgent},
		{"max_pps_per_agent", raw.MaxPPSPerAgent, &l.MaxPPSPerAgent},
		{"max_triggers_per_probe", raw.MaxTriggersPerProbe, &l.MaxTriggersPerProbe},
		{"max_trigger_chain_depth", raw.MaxTriggerChainDepth, &l.MaxTriggerChainDepth},
		{"max_replay_states_total", raw.MaxReplayStatesTotal, &l.MaxReplayStatesTotal},
		{"max_replay_states_per_source", raw.MaxReplayStatesPerSrc, &l.MaxReplayStatesPerSrc},
		{"max_listener_conns", raw.MaxListenerConns, &l.MaxListenerConns},
		{"max_config_bytes", raw.MaxConfigBytes, &l.MaxConfigBytes},
		{"max_targets_per_group", raw.MaxTargetsPerGroup, &l.MaxTargetsPerGroup},
	} {
		if err := checkNonZero(item.name, item.src, item.dst); err != nil {
			return err
		}
	}
	if raw.MaxTriggerWindow != nil {
		if raw.MaxTriggerWindow.Duration <= 0 {
			return errors.New("limits.max_trigger_window must be > 0")
		}
		l.MaxTriggerWindow = *raw.MaxTriggerWindow
	}
	return nil
}

// DefaultLimits returns v1 defaults matching docs/security-spec.md §Resource limits.
func DefaultLimits() Limits {
	return Limits{
		MaxProbesPerAgent:     256,
		MaxInstancesPerAgent:  2048,
		MaxPPSPerAgent:        1000,
		MaxTriggersPerProbe:   8,
		MaxTriggerChainDepth:  4,
		MaxTriggerWindow:      Duration{5 * time.Minute},
		MaxReplayStatesTotal:  65536,
		MaxReplayStatesPerSrc: 256,
		MaxListenerConns:      1024,
		MaxConfigBytes:        4 * 1024 * 1024,
		MaxTargetsPerGroup:    1024,
	}
}

// ValidateLimits merges omitted fields with defaults, rejects explicit 0, and
// enforces hard upper ceilings.
func ValidateLimits(in *Limits) (Limits, error) {
	def := DefaultLimits()
	if in == nil {
		return def, nil
	}
	out := *in
	checkInt := func(name string, v *int, d, max int) error {
		if *v == 0 {
			*v = d
			return nil
		}
		if *v < 0 || *v > max {
			return fmt.Errorf("limits.%s=%d out of range [1, %d]", name, *v, max)
		}
		return nil
	}
	checks := []struct {
		name   string
		ptr    *int
		def    int
		maxVal int
	}{
		{"max_probes_per_agent", &out.MaxProbesPerAgent, def.MaxProbesPerAgent, 1024},
		{"max_instances_per_agent", &out.MaxInstancesPerAgent, def.MaxInstancesPerAgent, 8192},
		{"max_pps_per_agent", &out.MaxPPSPerAgent, def.MaxPPSPerAgent, 10000},
		{"max_triggers_per_probe", &out.MaxTriggersPerProbe, def.MaxTriggersPerProbe, 32},
		{"max_trigger_chain_depth", &out.MaxTriggerChainDepth, def.MaxTriggerChainDepth, 4},
		{"max_replay_states_total", &out.MaxReplayStatesTotal, def.MaxReplayStatesTotal, 262144},
		{"max_replay_states_per_source", &out.MaxReplayStatesPerSrc, def.MaxReplayStatesPerSrc, 4096},
		{"max_listener_conns", &out.MaxListenerConns, def.MaxListenerConns, 8192},
		{"max_config_bytes", &out.MaxConfigBytes, def.MaxConfigBytes, 16 * 1024 * 1024},
		{"max_targets_per_group", &out.MaxTargetsPerGroup, def.MaxTargetsPerGroup, 4096},
	}
	for _, c := range checks {
		if err := checkInt(c.name, c.ptr, c.def, c.maxVal); err != nil {
			return Limits{}, err
		}
	}
	if out.MaxTriggerWindow.Duration == 0 {
		out.MaxTriggerWindow = def.MaxTriggerWindow
	} else if out.MaxTriggerWindow.Duration < time.Second || out.MaxTriggerWindow.Duration > 30*time.Minute {
		return Limits{}, fmt.Errorf("limits.max_trigger_window=%s out of range [1s, 30m]", out.MaxTriggerWindow.Duration)
	}
	return out, nil
}

// PSKDecl declares the mesh PSK name in MeshConfig.psks (at most one in v1).
type PSKDecl struct {
	Name string `yaml:"name"`
}

// TLSOptionDef defines a Named TLS Option for Probe 3 (TCP+TLS) measurement targets.
// ca_bundle_path (CLI-read) and ca_bundle_pem (inline) are mutually exclusive on input.
type TLSOptionDef struct {
	CABundlePath string `yaml:"ca_bundle_path,omitempty"`
	CABundlePEM  string `yaml:"ca_bundle_pem,omitempty"`
	ServerName   string `yaml:"server_name,omitempty"`
	CertPath     string `yaml:"cert_path,omitempty"`
	KeyPath      string `yaml:"key_path,omitempty"`
}

// TriggersRuntimeConfig configures agent-side trigger runtime bounds.
type TriggersRuntimeConfig struct {
	MaxWindowSamples             int      `yaml:"max_window_samples,omitempty"`
	EvalDeadline                 Duration `yaml:"eval_deadline,omitempty"`
	MaxConcurrentFires           int      `yaml:"max_concurrent_fires,omitempty"`
	FireBudget                   int      `yaml:"fire_budget,omitempty"`
	MaxCount                     int      `yaml:"max_count,omitempty"`
	UnscheduledInstancesPerAgent int      `yaml:"unscheduled_instances_per_agent,omitempty"`
}

// ListenerACL defines source-IP CIDRs / @named-set entries for auth: none listeners.
type ListenerACL struct {
	SourceCIDRs []string `yaml:"source_cidrs,omitempty"`
}

// MeshConfig is the declarative fleet measurement configuration.
type MeshConfig struct {
	Kind              Kind                    `yaml:"kind"`
	SchemaVersion     int                     `yaml:"schema_version"`
	PSKs              []PSKDecl               `yaml:"psks,omitempty"`
	TLSOptions        map[string]TLSOptionDef `yaml:"tls_options,omitempty"`
	ReconcileInterval Duration                `yaml:"agent_reconcile_interval,omitempty"`
	OverlapWindow     Duration                `yaml:"overlap_window,omitempty"`
	InboundSkewGrace  Duration                `yaml:"inbound_skew_grace,omitempty"`
	InboundDriftGrace Duration                `yaml:"inbound_drift_grace,omitempty"`
	TriggersConfig    *TriggersRuntimeConfig  `yaml:"triggers_config,omitempty"`
	Limits            *Limits                 `yaml:"limits,omitempty"`
	AddressSets       map[string][]string     `yaml:"address_sets,omitempty"`
	EgressPolicy      EgressPolicy            `yaml:"egress_policy,omitempty"`
	TargetGroups      map[string]TargetGroup  `yaml:"target_groups,omitempty"`
	Listeners         map[string]ListenerDef  `yaml:"listeners,omitempty"`
	Probes            map[string]ProbeDef     `yaml:"probes,omitempty"`
	TestSets          map[string]TestSetDef   `yaml:"test_sets,omitempty"`
	Triggers          map[string]TriggerDef   `yaml:"triggers,omitempty"`
}

// EgressPolicy defines explicit deny/allow rules layered atop the 7 built-in default-deny sets.
type EgressPolicy struct {
	DenylistExclude []string `yaml:"egress_denylist_exclude,omitempty"`
	Deny            []string `yaml:"deny,omitempty"`
	Allow           []string `yaml:"allow,omitempty"`
}

// TargetGroup groups static IPs, hostnames, or agent-selector references.
type TargetGroup struct {
	Targets []TargetEntry `yaml:"targets"`
}

// TargetEntry represents one static target or agent reference.
type TargetEntry struct {
	Name        string            `yaml:"name"`
	Address     string            `yaml:"address,omitempty"`
	Agent       string            `yaml:"agent,omitempty"`
	ListenerRef string            `yaml:"listener_ref,omitempty"`
	Port        uint16            `yaml:"port,omitempty"`
	Labels      map[string]string `yaml:"labels,omitempty"`
}

// ListenerDef defines a Probe 2 (UDP two-way) or Probe 3 (TCP app-ping) reflector listener.
type ListenerDef struct {
	Protocol             string            `yaml:"protocol"` // "udp" | "tcp"
	Bind                 string            `yaml:"bind"`
	Port                 uint16            `yaml:"port"`
	Auth                 AuthMode          `yaml:"auth,omitempty"`
	ACL                  *ListenerACL      `yaml:"acl,omitempty"`
	TLSOption            string            `yaml:"tls_option,omitempty"`
	MaxConns             int               `yaml:"max_conns,omitempty"`
	MaxConnsPerSource    int               `yaml:"max_conns_per_source,omitempty"`
	IdleTimeout          Duration          `yaml:"idle_timeout,omitempty"`
	ReplayStateTotal     int               `yaml:"replay_state_total,omitempty"`
	ReplayStatePerSource int               `yaml:"replay_state_per_source,omitempty"`
	ReplayStateIdleGC    Duration          `yaml:"replay_state_idle_gc,omitempty"`
	TCPPostAcceptRate    float64           `yaml:"tcp_post_accept_rate,omitempty"`
	TCPPostAcceptBurst   int               `yaml:"tcp_post_accept_burst,omitempty"`
	Agents               []string          `yaml:"agents,omitempty"`
	AgentSelector        map[string]string `yaml:"agent_selector,omitempty"`
}

// ProbeType enumerates the 5 v1 probe types.
type ProbeType string

const (
	ProbeICMP      ProbeType = "icmp"
	ProbeUDPTwoWay ProbeType = "udp_twoway"
	ProbeTCP       ProbeType = "tcp"
	ProbePath      ProbeType = "path"
	ProbePMTUD     ProbeType = "pmtud"
)

// ProbeDef defines a reusable probe template.
type ProbeDef struct {
	Type                  ProbeType         `yaml:"type"`
	Family                string            `yaml:"family,omitempty"` // "ipv4" | "ipv6"
	Interval              Duration          `yaml:"interval"`
	Timeout               Duration          `yaml:"timeout"`
	Count                 int               `yaml:"count,omitempty"` // deprecated; trigger count lives on TriggerDef
	PayloadBytes          int               `yaml:"payload_bytes,omitempty"`
	DSCP                  uint8             `yaml:"dscp,omitempty"`
	DontFragment          *StrictBool       `yaml:"dont_fragment,omitempty"`
	Auth                  AuthMode          `yaml:"auth,omitempty"`
	ListenerRef           string            `yaml:"listener_ref,omitempty"`
	Port                  uint16            `yaml:"port,omitempty"`
	AppPing               *StrictBool       `yaml:"app_ping,omitempty"`
	AppPingInterval       Duration          `yaml:"app_ping_interval,omitempty"`
	ConnectionMaxLifetime Duration          `yaml:"connection_max_lifetime,omitempty"`
	TCPUserTimeout        Duration          `yaml:"tcp_user_timeout,omitempty"`
	Bare                  *StrictBool       `yaml:"bare,omitempty"`
	TLS                   *StrictBool       `yaml:"tls,omitempty"`
	TLSOption             string            `yaml:"tls_option,omitempty"`
	TLSServerName         string            `yaml:"tls_server_name,omitempty"`
	BurstSize             int               `yaml:"burst_size,omitempty"`
	BurstSpacing          Duration          `yaml:"burst_spacing,omitempty"`
	MaxHops               int               `yaml:"max_hops,omitempty"`
	PathProtocol          string            `yaml:"path_protocol,omitempty"` // "icmp" | "udp" | "tcp"
	MinMTU                int               `yaml:"min_mtu,omitempty"`
	MaxMTU                int               `yaml:"max_mtu,omitempty"`
	PMTUDSizes            []int             `yaml:"pmtud_sizes,omitempty"`
	SweepInterval         Duration          `yaml:"sweep_interval,omitempty"`
	IntraSweepPace        Duration          `yaml:"intra_sweep_pace,omitempty"`
	Histograms            string            `yaml:"histograms,omitempty"` // "full" | "mean"
	AllowEgress           []string          `yaml:"allow_egress,omitempty"`
	ScheduleJitterMax     Duration          `yaml:"schedule_jitter_max,omitempty"`
	LogICMPAnomalyEvents  *StrictBool       `yaml:"log_icmp_anomaly_events,omitempty"`
	OnDemandOnly          *StrictBool       `yaml:"on_demand_only,omitempty"`
	Labels                map[string]string `yaml:"labels,omitempty"`
}

// TestSetDef binds source agents, targets, and probes (plus optional triggers).
type TestSetDef struct {
	Sources        []string          `yaml:"sources,omitempty"`
	SourceSelector map[string]string `yaml:"source_selector,omitempty"`
	TargetGroup    string            `yaml:"target_group,omitempty"`
	TargetAgents   []string          `yaml:"target_agents,omitempty"`
	TargetSelector map[string]string `yaml:"target_selector,omitempty"`
	Probes         []string          `yaml:"probes"`
	Triggers       []string          `yaml:"triggers,omitempty"`
	Labels         map[string]string `yaml:"labels,omitempty"`
}

// TriggerDef defines a cross-probe reactive trigger evaluated on the agent.
type TriggerDef struct {
	SourceProbe string      `yaml:"source_probe"`
	TargetProbe string      `yaml:"target_probe"`
	Condition   string      `yaml:"condition"`
	Cooldown    Duration    `yaml:"cooldown"`
	Count       int         `yaml:"count,omitempty"`
	Interval    Duration    `yaml:"interval,omitempty"`
	MaxPerHour  int         `yaml:"max_per_hour,omitempty"`
	PinDstAddr  *StrictBool `yaml:"pin_dst_addr,omitempty"`
	TargetAgent string      `yaml:"target_agent,omitempty"`
	TargetHost  string      `yaml:"target_host,omitempty"`
}

// Inventory holds the fleet agent roster and split-horizon advertised endpoints.
type Inventory struct {
	Kind          Kind                  `yaml:"kind"`
	SchemaVersion int                   `yaml:"schema_version"`
	Agents        map[string]AgentEntry `yaml:"agents"`
}

// AgentEntry describes one registered agent in Inventory.
type AgentEntry struct {
	Labels              map[string]string             `yaml:"labels,omitempty"`
	AdvertisedEndpoints map[string]AdvertisedEndpoint `yaml:"advertised_endpoints,omitempty"`
	AgentAllowlist      []string                      `yaml:"agent_allowlist,omitempty"`
	ReconcileInterval   Duration                      `yaml:"agent_reconcile_interval,omitempty"`
	Disabled            *StrictBool                   `yaml:"disabled,omitempty"`
}

// AdvertisedEndpoint overrides a listener's reachable host/port for split-horizon peers.
type AdvertisedEndpoint struct {
	Address string `yaml:"address"`
	Port    uint16 `yaml:"port,omitempty"`
}

// DenyListEntry represents a certificate/SPKI revocation or agent quarantine entry in HostPolicy.
type DenyListEntry struct {
	Entry  string `yaml:"entry"` // "sha256:<hex>" | "spki-sha256:<hex>" | "agent:<name>"
	Reason string `yaml:"reason"`
}

// HostPolicyCeilings bounds what applied config may raise above defaults (docs/security-spec.md §Limit ceilings).
type HostPolicyCeilings struct {
	DSCP                         []uint8  `yaml:"dscp,omitempty"`
	ProbeInstancesPerAgent       int      `yaml:"probe_instances_per_agent,omitempty"`
	ExpectedPPSPerAgent          int      `yaml:"expected_pps_per_agent,omitempty"`
	AgentsPerInventorySource     int      `yaml:"agents_per_inventory_source,omitempty"`
	AgentsTotal                  int      `yaml:"agents_total,omitempty"`
	TriggerMaxConcurrentFires    int      `yaml:"trigger_max_concurrent_fires,omitempty"`
	TriggerFireBudget            int      `yaml:"trigger_fire_budget,omitempty"`
	TriggerMaxCount              int      `yaml:"trigger_max_count,omitempty"`
	TriggerUnscheduledPerAgent   int      `yaml:"trigger_unscheduled_instances_per_agent,omitempty"`
	TriggerMaxWindowSamples      int      `yaml:"trigger_max_window_samples,omitempty"`
	TriggerEvalDeadline          Duration `yaml:"trigger_eval_deadline,omitempty"`
	OverlapWindow                Duration `yaml:"overlap_window,omitempty"`
	InboundSkewGrace             Duration `yaml:"inbound_skew_grace,omitempty"`
	InboundDriftGrace            Duration `yaml:"inbound_drift_grace,omitempty"`
	AgentReconcileInterval       Duration `yaml:"agent_reconcile_interval,omitempty"`
	ReplayStateMaxTotal          int      `yaml:"replay_state_max_total,omitempty"`
	ReplayStateMaxPerSource      int      `yaml:"replay_state_max_per_source,omitempty"`
	ReplayStateIdleGC            Duration `yaml:"replay_state_idle_gc,omitempty"`
	TCPListenerMaxConns          int      `yaml:"tcp_listener_max_connections,omitempty"`
	TCPListenerMaxConnsPerSource int      `yaml:"tcp_listener_max_connections_per_source,omitempty"`
	TCPListenerPostAcceptRate    float64  `yaml:"tcp_listener_post_accept_rate,omitempty"`
	TCPListenerPostAcceptBurst   int      `yaml:"tcp_listener_post_accept_burst,omitempty"`
	ICMPErrQueueDepth            int      `yaml:"icmperr_queue_depth,omitempty"`
	StaleQuoteWindow             Duration `yaml:"stale_quote_window,omitempty"`
	StaleQuoteFutureTolerance    Duration `yaml:"stale_quote_future_tolerance,omitempty"`
	CPPreTLSRate                 float64  `yaml:"cp_pre_tls_rate,omitempty"`
	CPPreTLSBurst                int      `yaml:"cp_pre_tls_burst,omitempty"`
	CPPreTLSExemptCIDRs          []string `yaml:"cp_pre_tls_exempt_cidrs,omitempty"`
}

// HostPolicy is the CP mesh-wide security policy replicated via Raft (docs/security-spec.md §Host policy).
// Inbound client-cert trust anchors stay in local CP trust_bundle_path (Option B) while deny_list
// revocations (including root/intermediate SPKIs) replicate atomically via Raft.
type HostPolicy struct {
	Kind                  Kind                `yaml:"kind"`
	SchemaVersion         int                 `yaml:"schema_version"`
	Serial                uint64              `yaml:"serial"`
	Reason                string              `yaml:"reason,omitempty"`
	Principals            PrincipalBindings   `yaml:"principals"`
	WriterCertMaxLifetime Duration            `yaml:"writer_cert_max_lifetime,omitempty"`
	EgressRelaxable       []string            `yaml:"egress_relaxable,omitempty"`
	EgressCeiling         []string            `yaml:"egress_ceiling,omitempty"`
	Ceilings              *HostPolicyCeilings `yaml:"ceilings,omitempty"`
	DenyList              []DenyListEntry     `yaml:"deny_list,omitempty"`
	Unrevoke              []string            `yaml:"unrevoke,omitempty"`
	CRLPaths              []string            `yaml:"crl_paths,omitempty"`
	ClusterPeers          []ClusterPeer       `yaml:"cluster_peers,omitempty"`
	HostAdminUIDs         []uint32            `yaml:"host_admin_uids,omitempty"`
}

// PrincipalBindings maps role names to client certificate SAN templates (accepting
// either a single string or a list of templates per role, using `{name}` capture syntax).
type PrincipalBindings struct {
	Operators StringOrSlice `yaml:"operators,omitempty"`
	Inventory StringOrSlice `yaml:"inventory,omitempty"`
	Admins    StringOrSlice `yaml:"admins,omitempty"`
	Agents    StringOrSlice `yaml:"agents,omitempty"`
	Operator  StringOrSlice `yaml:"operator,omitempty"`
	Admin     StringOrSlice `yaml:"admin,omitempty"`
	Agent     StringOrSlice `yaml:"agent,omitempty"`
}

// EffectiveOperators returns the combined operator templates (both singular and plural keys).
func (p PrincipalBindings) EffectiveOperators() []string {
	return append(append([]string(nil), p.Operator...), p.Operators...)
}

// EffectiveInventory returns the inventory templates.
func (p PrincipalBindings) EffectiveInventory() []string {
	return append([]string(nil), p.Inventory...)
}

// EffectiveAdmins returns the combined admin templates.
func (p PrincipalBindings) EffectiveAdmins() []string {
	return append(append([]string(nil), p.Admin...), p.Admins...)
}

// EffectiveAgents returns the combined agent templates.
func (p PrincipalBindings) EffectiveAgents() []string {
	return append(append([]string(nil), p.Agent...), p.Agents...)
}

// ClusterPeer describes an authorized Raft peer certificate SAN and address.
type ClusterPeer struct {
	NodeID  string `yaml:"node_id"`
	Address string `yaml:"address"`
	SAN     string `yaml:"san"`
}

// APIListenerConfig configures one CP gRPC listener (TCP mTLS or Unix domain socket).
type APIListenerConfig struct {
	Name               string   `yaml:"name"`
	Network            string   `yaml:"network"` // "tcp" | "unix"
	Address            string   `yaml:"address"`
	AuthMode           string   `yaml:"auth_mode"` // "mtls" | "local_uid"
	AllowedServices    []string `yaml:"allowed_services"`
	SocketMode         string   `yaml:"socket_mode,omitempty"`          // octal e.g. "0600"
	TrustBundlePath    string   `yaml:"trust_bundle_path,omitempty"`    // dedicated trust bundle for opt-in HostAdmin TCP listener
	HostAdminPrincipal string   `yaml:"host_admin_principal,omitempty"` // SAN template for opt-in HostAdmin TCP listener
}

// CPConfig configures a `routesight serve` control-plane node.
type CPConfig struct {
	Kind               Kind                `yaml:"kind"`
	SchemaVersion      int                 `yaml:"schema_version"`
	NodeID             string              `yaml:"node_id"`
	ConfigDir          string              `yaml:"config_dir,omitempty"`
	StateDir           string              `yaml:"state_dir,omitempty"`
	RuntimeDir         string              `yaml:"runtime_dir,omitempty"`
	MasterKeyPath      string              `yaml:"master_key_path,omitempty"`
	HostPolicyPath     string              `yaml:"host_policy_path"`
	CertPath           string              `yaml:"cert_path"`
	KeyPath            string              `yaml:"key_path"`
	TrustBundlePath    string              `yaml:"trust_bundle_path"`
	RevocationCRLPaths []string            `yaml:"revocation_crl_paths,omitempty"`
	ClusterBind        string              `yaml:"cluster_bind,omitempty"`
	ClusterAdvertise   string              `yaml:"cluster_advertise,omitempty"`
	ClusterIdentity    string              `yaml:"cluster_identity,omitempty"`
	ClusterJoin        []string            `yaml:"cluster_join,omitempty"`
	ClusterCertPath    string              `yaml:"cluster_cert_path,omitempty"`
	ClusterKeyPath     string              `yaml:"cluster_key_path,omitempty"`
	ClusterTrustPath   string              `yaml:"cluster_trust_path,omitempty"`
	APIListeners       []APIListenerConfig `yaml:"api_listeners,omitempty"`
	MetricsPush        MetricsPushConfig   `yaml:"metrics_push,omitempty"`
	EventLog           EventLogConfig      `yaml:"event_log,omitempty"`
	AuditLog           AuditLogConfig      `yaml:"audit_log,omitempty"`
}

// AgentConfig configures a `routesight agent` daemon.
type AgentConfig struct {
	Kind            Kind              `yaml:"kind"`
	SchemaVersion   int               `yaml:"schema_version"`
	AgentID         string            `yaml:"agent_id"`
	CPEndpoints     []string          `yaml:"cp_endpoints"`
	StateDir        string            `yaml:"state_dir,omitempty"`
	RuntimeDir      string            `yaml:"runtime_dir,omitempty"`
	AdminSocket     string            `yaml:"admin_socket,omitempty"`
	CertPath        string            `yaml:"cert_path"`
	KeyPath         string            `yaml:"key_path"`
	TrustBundlePath string            `yaml:"trust_bundle_path"`
	ServerName      string            `yaml:"server_name,omitempty"`
	MetricsPush     MetricsPushConfig `yaml:"metrics_push,omitempty"`
	EventLog        EventLogConfig    `yaml:"event_log,omitempty"`
}

// MetricsPushConfig configures Prometheus Remote-Write 1.0 pushing with isolated outbound TLS.
type MetricsPushConfig struct {
	Endpoint              string      `yaml:"endpoint,omitempty"`
	FlushInterval         Duration    `yaml:"flush_interval,omitempty"`
	BufferCapacity        int         `yaml:"buffer_capacity,omitempty"`
	AllowInsecureLoopback *StrictBool `yaml:"allow_insecure_loopback,omitempty"`
	BearerTokenPath       string      `yaml:"bearer_token_path,omitempty"`
	AuthorizationFile     string      `yaml:"authorization_file,omitempty"`
	CertPath              string      `yaml:"cert_path,omitempty"`
	KeyPath               string      `yaml:"key_path,omitempty"`
	TrustBundlePath       string      `yaml:"trust_bundle,omitempty"`
}

// EventLogConfig configures JSONL event log output and optional VictoriaLogs forwarding.
type EventLogConfig struct {
	Path              string      `yaml:"path,omitempty"`
	MaxSizeMB         int         `yaml:"max_size_mb,omitempty"`
	MaxBackups        int         `yaml:"max_backups,omitempty"`
	ForwardEndpoint   string      `yaml:"forward_endpoint,omitempty"`
	AllowInsecure     *StrictBool `yaml:"allow_insecure_loopback,omitempty"`
	BearerTokenPath   string      `yaml:"bearer_token_path,omitempty"`
	AuthorizationFile string      `yaml:"authorization_file,omitempty"`
	CertPath          string      `yaml:"cert_path,omitempty"`
	KeyPath           string      `yaml:"key_path,omitempty"`
	TrustBundlePath   string      `yaml:"trust_bundle,omitempty"`
}

// AuditLogConfig configures CP group-commit audit logging and optional forwarding.
type AuditLogConfig struct {
	Dir                   string      `yaml:"dir,omitempty"`
	MaxSizeMB             int         `yaml:"max_size_mb,omitempty"`
	MaxBackups            int         `yaml:"max_backups,omitempty"`
	MinFreeBytes          uint64      `yaml:"min_free_bytes,omitempty"`
	ForwardEndpoint       string      `yaml:"forward_endpoint,omitempty"`
	AllowInsecure         *StrictBool `yaml:"allow_insecure_loopback,omitempty"`
	AuthorizationFile     string      `yaml:"authorization_file,omitempty"`
	CertPath              string      `yaml:"cert_path,omitempty"`
	KeyPath               string      `yaml:"key_path,omitempty"`
	TrustBundlePath       string      `yaml:"trust_bundle,omitempty"`
	ExpectedClientCertSAN string      `yaml:"expected_client_cert_san,omitempty"`
}

// CLIConfig configures client profiles for `routesight` CLI commands.
type CLIConfig struct {
	Kind           Kind                  `yaml:"kind"`
	SchemaVersion  int                   `yaml:"schema_version"`
	DefaultProfile string                `yaml:"default_profile,omitempty"`
	Profiles       map[string]CLIProfile `yaml:"profiles"`
}

// CLIProfile holds connection credentials and endpoints for one CP environment.
type CLIProfile struct {
	CPEndpoints        []string `yaml:"cp_endpoints,omitempty"`
	HostAdminSocket    string   `yaml:"host_admin_socket,omitempty"`
	AgentSocket        string   `yaml:"agent_socket,omitempty"`
	CertPath           string   `yaml:"cert_path,omitempty"`
	KeyPath            string   `yaml:"key_path,omitempty"`
	TrustBundlePath    string   `yaml:"trust_bundle_path,omitempty"`
	ServerName         string   `yaml:"server_name,omitempty"`
	CertCommand        []string `yaml:"cert_command,omitempty"`
	CertRefreshMargin  Duration `yaml:"cert_refresh_margin,omitempty"`
	CertCommandTimeout Duration `yaml:"cert_command_timeout,omitempty"`
}

// ScanSafeConfigBytes rejects invalid UTF-8, embedded NUL, C0 controls (except \t, \n, \r),
// DEL (0x7F), C1 controls (U+0080..U+009F), UTF-8 BOM (U+FEFF), zero-width chars,
// and Unicode bidi override/isolate controls per docs/security-spec.md §Config-load byte scan.
func ScanSafeConfigBytes(data []byte) error {
	if !utf8.Valid(data) {
		return errors.New("config contains invalid UTF-8 bytes")
	}
	if bytes.HasPrefix(data, []byte{0xEF, 0xBB, 0xBF}) {
		return errors.New("config contains disallowed UTF-8 BOM")
	}
	for i := 0; i < len(data); {
		r, sz := utf8.DecodeRune(data[i:])
		if r == 0 || (r < 0x20 && r != '\t' && r != '\n' && r != '\r') || r == 0x7F {
			return fmt.Errorf("config contains disallowed control byte U+%04X at offset %d", r, i)
		}
		if r >= 0x80 && r <= 0x9F {
			return fmt.Errorf("config contains disallowed C1 control U+%04X at offset %d", r, i)
		}
		switch r {
		case 0xFEFF, 0x200B, 0x200C, 0x200D, 0x2060,
			0x202A, 0x202B, 0x202C, 0x202D, 0x202E,
			0x2066, 0x2067, 0x2068, 0x2069, 0x200E, 0x200F, 0x061C:
			return fmt.Errorf("config contains disallowed zero-width/bidi rune U+%04X at offset %d", r, i)
		}
		i += sz
	}
	return nil
}

// ValidateLabelValue enforces safe Prometheus/log label strings: non-empty, <= 128 bytes,
// matching [a-zA-Z0-9._:/-].
func ValidateLabelValue(field, v string) error {
	if len(v) == 0 || len(v) > 128 {
		return fmt.Errorf("%s %q must be 1..128 characters", field, v)
	}
	for i := 0; i < len(v); i++ {
		c := v[i]
		ok := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
			(c >= '0' && c <= '9') || c == '.' || c == '_' || c == '-' || c == ':' || c == '/'
		if !ok {
			return fmt.Errorf("%s %q contains invalid character %q", field, v, c)
		}
	}
	return nil
}

// ValidateIdentifier enforces object names: 1..64 bytes, [a-zA-Z0-9._-], starting with alnum.
func ValidateIdentifier(field, v string) error {
	if len(v) == 0 || len(v) > 64 {
		return fmt.Errorf("%s %q must be 1..64 characters", field, v)
	}
	for i := 0; i < len(v); i++ {
		c := v[i]
		alnum := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9')
		if i == 0 && !alnum {
			return fmt.Errorf("%s %q must start with an ASCII letter or digit", field, v)
		}
		if !alnum && c != '.' && c != '_' && c != '-' {
			return fmt.Errorf("%s %q contains invalid character %q", field, v, c)
		}
	}
	return nil
}

// DecodeStrict scans raw bytes AND decoded YAML scalar values (blocking
// YAML double-quoted escapes like \x1b, \u202e, \0), enforces single YAML
// document + KnownFields(true) + expected Kind.
func DecodeStrict[T any](data []byte, expectedKind Kind, getKind func(*T) Kind) (*T, error) {
	if err := ScanSafeConfigBytes(data); err != nil {
		return nil, err
	}
	var doc yaml.Node
	nodeDec := yaml.NewDecoder(bytes.NewReader(data))
	if err := nodeDec.Decode(&doc); err != nil {
		return nil, fmt.Errorf("yaml decode (%s): %w", expectedKind, err)
	}
	var extra yaml.Node
	if err := nodeDec.Decode(&extra); err != io.EOF {
		return nil, fmt.Errorf("yaml decode (%s): multiple YAML documents are not allowed", expectedKind)
	}
	if err := scanYAMLNodeValues(&doc); err != nil {
		return nil, err
	}

	dec := yaml.NewDecoder(bytes.NewReader(data))
	dec.KnownFields(true)
	var out T
	if err := dec.Decode(&out); err != nil {
		return nil, fmt.Errorf("yaml decode (%s): %w", expectedKind, err)
	}
	if expectedKind != "" && getKind != nil && getKind(&out) != expectedKind {
		return nil, fmt.Errorf("unexpected kind %q: expected %q", getKind(&out), expectedKind)
	}
	return &out, nil
}

func scanYAMLNodeValues(n *yaml.Node) error {
	if n == nil {
		return nil
	}
	if n.Kind == yaml.ScalarNode && n.Value != "" {
		if err := ScanSafeConfigBytes([]byte(n.Value)); err != nil {
			return fmt.Errorf("decoded YAML scalar at line %d: %w", n.Line, err)
		}
	}
	for _, c := range n.Content {
		if err := scanYAMLNodeValues(c); err != nil {
			return err
		}
	}
	return nil
}

// ValidateTargetAddress verifies s is either a canonical IP (no %zone) or a
// legal RFC 1123 DNS hostname (no brackets, ports, non-canonical numeric IPs, or control chars).
func ValidateTargetAddress(s string) (netip.Addr, bool, error) {
	if s == "" || len(s) > 253 {
		return netip.Addr{}, false, fmt.Errorf("address %q must be 1..253 chars", s)
	}
	if strings.ContainsAny(s, "%[]/\\ \t\r\n") {
		return netip.Addr{}, false, fmt.Errorf("address %q contains forbidden characters", s)
	}
	if ip, err := netip.ParseAddr(s); err == nil {
		return ip, true, nil
	}
	// Reject host:port or malformed IPv6 strings (colons cannot appear in hostnames).
	if strings.ContainsRune(s, ':') {
		return netip.Addr{}, false, fmt.Errorf("invalid IP address %q", s)
	}
	// Validate DNS hostname labels (also rejects non-canonical numeric IPv4 like 127.1 or 0177.0.0.1).
	host := strings.TrimSuffix(s, ".")
	labels := strings.Split(host, ".")
	allNumeric := true
	for _, lbl := range labels {
		if len(lbl) == 0 || len(lbl) > 63 || lbl[0] == '-' || lbl[len(lbl)-1] == '-' {
			return netip.Addr{}, false, fmt.Errorf("invalid hostname label %q in %q", lbl, s)
		}
		for i := 0; i < len(lbl); i++ {
			c := lbl[i]
			isDigit := c >= '0' && c <= '9'
			isAlpha := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')
			if !isDigit {
				allNumeric = false
			}
			if !isDigit && !isAlpha && c != '-' {
				return netip.Addr{}, false, fmt.Errorf("invalid character %q in hostname %q", c, s)
			}
		}
	}
	if allNumeric {
		return netip.Addr{}, false, fmt.Errorf("non-canonical numeric address %q is forbidden", s)
	}
	return netip.Addr{}, false, nil
}

// ParseMeshConfig decodes and validates raw MeshConfig YAML.
func ParseMeshConfig(data []byte) (*MeshConfig, error) {
	return DecodeStrict(data, KindMeshConfig, func(m *MeshConfig) Kind { return m.Kind })
}

// ParseInventory decodes raw Inventory YAML.
func ParseInventory(data []byte) (*Inventory, error) {
	return DecodeStrict(data, KindInventory, func(m *Inventory) Kind { return m.Kind })
}

// ParseHostPolicy decodes raw HostPolicy YAML.
func ParseHostPolicy(data []byte) (*HostPolicy, error) {
	return DecodeStrict(data, KindHostPolicy, func(m *HostPolicy) Kind { return m.Kind })
}

// ParseCPConfig decodes raw CPConfig YAML.
func ParseCPConfig(data []byte) (*CPConfig, error) {
	return DecodeStrict(data, KindCPConfig, func(m *CPConfig) Kind { return m.Kind })
}

// ParseAgentConfig decodes raw AgentConfig YAML.
func ParseAgentConfig(data []byte) (*AgentConfig, error) {
	return DecodeStrict(data, KindAgentCfg, func(m *AgentConfig) Kind { return m.Kind })
}

// ParseCLIConfig decodes raw CLIConfig YAML.
func ParseCLIConfig(data []byte) (*CLIConfig, error) {
	return DecodeStrict(data, KindCLIConfig, func(m *CLIConfig) Kind { return m.Kind })
}

// ParseStrictIP parses an IP address rejecting IPv6 zone IDs.
func ParseStrictIP(s string) (netip.Addr, error) {
	if strings.ContainsRune(s, '%') {
		return netip.Addr{}, fmt.Errorf("zoned IPv6 address %q is forbidden", s)
	}
	addr, err := netip.ParseAddr(s)
	if err != nil {
		return netip.Addr{}, err
	}
	if addr.Zone() != "" {
		return netip.Addr{}, fmt.Errorf("zoned IPv6 address %q is forbidden", s)
	}
	return addr, nil
}
