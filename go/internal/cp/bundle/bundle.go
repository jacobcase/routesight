// Package bundle renders per-agent AgentBundles with scoped HKDF pair keys,
// deterministic SHA-256 version tokens, and analytic 32 MiB size bounds
// (docs/design.md §Config delivery, docs/security-spec.md §Pair keys).
package bundle

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"slices"

	"github.com/jacobcase/routesight/go/internal/config"
	"github.com/jacobcase/routesight/go/internal/cp/keys"
	"github.com/jacobcase/routesight/go/internal/cp/store"
	"github.com/jacobcase/routesight/go/internal/crypto"
	v1 "github.com/jacobcase/routesight/go/internal/proto/v1"
	"google.golang.org/protobuf/proto"
)

// MaxBundleBytes is the hard 32 MiB 2-generation serialized AgentBundle ceiling.
const MaxBundleBytes = 32 * 1024 * 1024

// RenderInput collects the immutable snapshot inputs required to render one AgentBundle.
type RenderInput struct {
	AgentID     string
	Validated   *config.ValidatedMesh
	Meta        store.MetaSnapshot
	RegMap      map[string]store.AgentRegRecord
	KeyMgr      *keys.Manager
	RedactKeys  bool
}

// Render builds a self-contained, content-hashed AgentBundle for in.AgentID.
func Render(in RenderInput) (*v1.AgentBundle, error) {
	reg, ok := in.RegMap[in.AgentID]
	if !ok {
		return nil, fmt.Errorf("agent %q is not registered", in.AgentID)
	}

	b := &v1.AgentBundle{
		AgentId:             in.AgentID,
		SenderAgentId:       reg.SenderAgentID,
		KeyEpoch:            reg.KeyEpoch,
		ConfigGeneration:    in.Meta.MeshGen,
		InventoryGeneration: in.Meta.InventoryGen,
		PskGeneration:       in.Meta.PSKGen,
	}

	if in.Validated != nil {
		b.MaxTriggerChainDepth = uint32(in.Validated.Limits.MaxTriggerChainDepth)
		b.MaxTriggerWindowMs = uint64(in.Validated.Limits.MaxTriggerWindow.Milliseconds())
		b.EgressPolicy = snapshotEgress(in.Validated.Mesh)

		if plan, hasPlan := in.Validated.AgentPlans[in.AgentID]; hasPlan {
			for _, l := range plan.Listeners {
				b.Listeners = append(b.Listeners, toListenerSpec(l))
			}
			for _, inst := range plan.Instances {
				b.Probes = append(b.Probes, toProbeSpec(inst, in.RegMap))
			}
		}
	}

	// Derive scoped HKDF pair keys for:
	//   - Outbound HMAC probes targeting another registered agent (src=self, dst=peer)
	//   - Inbound HMAC listeners accepting probes from all other registered agents (src=peer, dst=self)
	if in.KeyMgr != nil {
		activeKeys, _, err := in.KeyMgr.ActiveKeys()
		if err != nil {
			return nil, fmt.Errorf("load active PSKs: %w", err)
		}
		hasHMACListener := false
		for _, l := range b.Listeners {
			if l.Auth == v1.AuthMode_AUTH_MODE_HMAC {
				hasHMACListener = true
				break
			}
		}

		type pairNeed struct {
			srcID, dstID       uint32
			srcEpoch, dstEpoch uint32
		}
		needed := make(map[pairNeed]struct{})

		for _, p := range b.Probes {
			if p.Auth == v1.AuthMode_AUTH_MODE_HMAC && p.TargetAgentId != 0 {
				if peerReg, ok := in.RegMap[p.TargetAgent]; ok {
					needed[pairNeed{
						srcID:    reg.SenderAgentID,
						dstID:    peerReg.SenderAgentID,
						srcEpoch: reg.KeyEpoch,
						dstEpoch: peerReg.KeyEpoch,
					}] = struct{}{}
				}
			}
		}
		if hasHMACListener {
			peerIDs := make([]string, 0, len(in.RegMap))
			for aid := range in.RegMap {
				peerIDs = append(peerIDs, aid)
			}
			slices.Sort(peerIDs)
			for _, aid := range peerIDs {
				peerReg := in.RegMap[aid]
				if peerReg.SenderAgentID == reg.SenderAgentID {
					continue
				}
				needed[pairNeed{
					srcID:    peerReg.SenderAgentID,
					dstID:    reg.SenderAgentID,
					srcEpoch: peerReg.KeyEpoch,
					dstEpoch: reg.KeyEpoch,
				}] = struct{}{}
			}
		}

		// Deterministic ordering of derived KeyEntries.
		needsList := make([]pairNeed, 0, len(needed))
		for n := range needed {
			needsList = append(needsList, n)
		}
		slices.SortFunc(needsList, func(a, b pairNeed) int {
			if a.srcID != b.srcID {
				return cmpU32(a.srcID, b.srcID)
			}
			return cmpU32(a.dstID, b.dstID)
		})

		for _, ak := range activeKeys {
			for _, pn := range needsList {
				var mat []byte
				if !in.RedactKeys {
					dk, err := in.KeyMgr.DerivePairKey(ak.KeyID, crypto.ProtocolUDP, crypto.DirectionRequest, pn.srcID, pn.dstID, uint64(pn.srcEpoch), uint64(pn.dstEpoch))
					if err != nil {
						return nil, err
					}
					mat = dk[:]
				}
				b.Keys = append(b.Keys, &v1.KeyEntry{
					KeyId:         ak.KeyID,
					KeyEpoch:      pn.srcEpoch,
					SenderAgentId: pn.srcID,
					PeerAgentId:   pn.dstID,
					PairKey:       mat,
					Primary:       ak.Primary,
				})
			}
		}
	}

	// Compute deterministic SHA-256 version token over serialized bundle (with empty VersionToken).
	b.VersionToken = ""
	raw, err := proto.MarshalOptions{Deterministic: true}.Marshal(b)
	if err != nil {
		return nil, fmt.Errorf("marshal bundle: %w", err)
	}
	if len(raw) > MaxBundleBytes {
		return nil, fmt.Errorf("rendered bundle for %s is %d bytes (exceeds 32 MiB ceiling)", in.AgentID, len(raw))
	}
	sum := sha256.Sum256(raw)
	b.VersionToken = hex.EncodeToString(sum[:])
	return b, nil
}

func snapshotEgress(m *config.MeshConfig) *v1.EgressPolicySnapshot {
	if m == nil {
		return nil
	}
	snap := &v1.EgressPolicySnapshot{
		DenylistExclude: append([]string(nil), m.EgressPolicy.DenylistExclude...),
		Deny:            append([]string(nil), m.EgressPolicy.Deny...),
		Allow:           append([]string(nil), m.EgressPolicy.Allow...),
		AddressSets:     make(map[string]*v1.StringList, len(m.AddressSets)),
	}
	for k, v := range m.AddressSets {
		snap.AddressSets[k] = &v1.StringList{Values: append([]string(nil), v...)}
	}
	return snap
}

func toListenerSpec(l config.ResolvedListener) *v1.ListenerSpec {
	spec := &v1.ListenerSpec{
		Name:     l.Name,
		Protocol: l.Def.Protocol,
		Bind:     l.Def.Bind,
		Port:     uint32(l.Def.Port),
		Auth:     toProtoAuth(l.Def.Auth),
	}
	if l.Def.MaxConns > 0 {
		v := uint32(l.Def.MaxConns)
		spec.MaxConns = &v
	}
	if l.Def.IdleTimeout.Duration > 0 {
		v := uint64(l.Def.IdleTimeout.Milliseconds())
		spec.IdleTimeoutMs = &v
	}
	if l.Def.ReplayStateTotal > 0 {
		v := uint32(l.Def.ReplayStateTotal)
		spec.ReplayStateTotal = &v
	}
	if l.Def.ReplayStatePerSource > 0 {
		v := uint32(l.Def.ReplayStatePerSource)
		spec.ReplayStatePerSource = &v
	}
	return spec
}

func toProbeSpec(inst config.ResolvedInstance, regMap map[string]store.AgentRegRecord) *v1.ProbeSpec {
	var targetAgentID uint32
	if inst.TargetAgent != "" {
		if r, ok := regMap[inst.TargetAgent]; ok {
			targetAgentID = r.SenderAgentID
		}
	}
	spec := probeDefToProto(inst.Probe)
	spec.TestSetName = inst.TestSetName
	spec.ProbeName = inst.ProbeName
	spec.TargetName = inst.TargetName
	spec.TargetAddress = inst.TargetAddr
	spec.TargetAgent = inst.TargetAgent
	spec.TargetAgentId = targetAgentID
	spec.TargetPort = uint32(inst.TargetPort)
	spec.ListenerRef = inst.ListenerRef
	if len(inst.Labels) > 0 {
		spec.Labels = make(map[string]string, len(inst.Labels))
		for k, v := range inst.Labels {
			spec.Labels[k] = v
		}
	}
	for _, tr := range inst.Triggers {
		ts := &v1.TriggerSpec{
			Name:            tr.Name,
			SourceProbe:     tr.Def.SourceProbe,
			TargetProbe:     tr.Def.TargetProbe,
			Condition:       tr.Def.Condition,
			CooldownMs:      uint64(tr.Def.Cooldown.Milliseconds()),
			TargetProbeSpec: probeDefToProto(tr.TargetProbe),
		}
		if tr.Def.MaxPerHour > 0 {
			v := uint32(tr.Def.MaxPerHour)
			ts.MaxPerHour = &v
		}
		if tr.Def.PinDstAddr != nil {
			v := bool(*tr.Def.PinDstAddr)
			ts.PinDstAddr = &v
		}
		spec.Triggers = append(spec.Triggers, ts)
	}
	return spec
}

func probeDefToProto(p config.ProbeDef) *v1.ProbeSpec {
	spec := &v1.ProbeSpec{
		Type:          toProtoProbeType(p.Type),
		IntervalMs:    uint64(p.Interval.Milliseconds()),
		TimeoutMs:     uint64(p.Timeout.Milliseconds()),
		Auth:          toProtoAuth(p.Auth),
		TlsServerName: p.TLSServerName,
		PathProtocol:  p.PathProtocol,
	}
	if p.Count > 0 {
		v := uint32(p.Count)
		spec.Count = &v
	}
	if p.PayloadBytes > 0 {
		v := uint32(p.PayloadBytes)
		spec.PayloadBytes = &v
	}
	if p.DSCP > 0 {
		v := uint32(p.DSCP)
		spec.Dscp = &v
	}
	if p.DontFragment != nil {
		v := bool(*p.DontFragment)
		spec.DontFragment = &v
	}
	if p.AppPing != nil {
		v := bool(*p.AppPing)
		spec.AppPing = &v
	}
	if p.Bare != nil {
		v := bool(*p.Bare)
		spec.Bare = &v
	}
	if p.TLS != nil {
		v := bool(*p.TLS)
		spec.Tls = &v
	}
	if p.BurstSize > 0 {
		v := uint32(p.BurstSize)
		spec.BurstSize = &v
	}
	if p.BurstSpacing.Duration > 0 {
		v := uint64(p.BurstSpacing.Milliseconds())
		spec.BurstSpacingMs = &v
	}
	if p.MaxHops > 0 {
		v := uint32(p.MaxHops)
		spec.MaxHops = &v
	}
	if p.MinMTU > 0 {
		v := uint32(p.MinMTU)
		spec.MinMtu = &v
	}
	if p.MaxMTU > 0 {
		v := uint32(p.MaxMTU)
		spec.MaxMtu = &v
	}
	if p.LogICMPAnomalyEvents != nil {
		v := bool(*p.LogICMPAnomalyEvents)
		spec.LogIcmpAnomalyEvents = &v
	}
	return spec
}

func toProtoAuth(a config.AuthMode) v1.AuthMode {
	switch a {
	case config.AuthHMAC:
		return v1.AuthMode_AUTH_MODE_HMAC
	case config.AuthNone:
		return v1.AuthMode_AUTH_MODE_NONE
	default:
		return v1.AuthMode_AUTH_MODE_UNSPECIFIED
	}
}

func toProtoProbeType(t config.ProbeType) v1.ProbeType {
	switch t {
	case config.ProbeICMP:
		return v1.ProbeType_PROBE_TYPE_ICMP
	case config.ProbeUDPTwoWay:
		return v1.ProbeType_PROBE_TYPE_UDP_TWOWAY
	case config.ProbeTCP:
		return v1.ProbeType_PROBE_TYPE_TCP
	case config.ProbePath:
		return v1.ProbeType_PROBE_TYPE_PATH
	case config.ProbePMTUD:
		return v1.ProbeType_PROBE_TYPE_PMTUD
	default:
		return v1.ProbeType_PROBE_TYPE_UNSPECIFIED
	}
}

func cmpU32(a, b uint32) int {
	if a < b {
		return -1
	}
	if a > b {
		return 1
	}
	return 0
}
