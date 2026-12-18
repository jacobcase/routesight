// Package bundle renders per-agent AgentBundles with scoped HKDF pair keys,
// relative PSK validity durations, deterministic key-free SHA-256 version tokens,
// multi-hop cross-protocol trigger resolution, and 32 MiB size bounds
// (docs/design.md §Config delivery, docs/security-spec.md §Pair keys).
package bundle

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"slices"
	"time"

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
	AgentID    string
	Validated  *config.ValidatedMesh
	HostPolicy *config.HostPolicy
	Meta       store.MetaSnapshot
	RegMap     map[string]store.AgentRegRecord
	KeyMgr     *keys.Manager
	RedactKeys bool
	Now        time.Time
}

// Render builds a self-contained, content-hashed AgentBundle for in.AgentID.
func Render(in RenderInput) (*v1.AgentBundle, error) {
	reg, ok := in.RegMap[in.AgentID]
	if !ok {
		return nil, fmt.Errorf("agent %q is not registered", in.AgentID)
	}
	now := in.Now
	if now.IsZero() {
		now = time.Now()
	}
	effNowNS := now.UnixNano()
	if in.Meta.MaxLeaderTimeNS > effNowNS {
		effNowNS = in.Meta.MaxLeaderTimeNS
	}

	b := &v1.AgentBundle{
		AgentId:                   in.AgentID,
		SenderAgentId:             reg.SenderAgentID,
		KeyEpoch:                  reg.KeyEpoch,
		ConfigGeneration:          in.Meta.MeshGen,
		InventoryGeneration:       in.Meta.InventoryGen,
		PskGeneration:             in.Meta.PSKGen,
		ReconcileIntervalMs:       uint64((60 * time.Second).Milliseconds()),
		InboundSkewGraceMs:        uint64((30 * time.Second).Milliseconds()),
		InboundDriftGraceMs:       uint64((60 * time.Second).Milliseconds()),
		TriggerMaxConcurrentFires: 32,
		TriggerFireBudget:         60,
		TriggerEvalDeadlineMs:     50,
		TriggerMaxWindowSamples:   10000,
		AllowedDscp:               []uint32{0},
	}

	var srcSite string
	if in.Validated != nil && in.Validated.Inventory != nil {
		if ag, ok := in.Validated.Inventory.Agents[in.AgentID]; ok {
			srcSite = ag.Labels["site"]
			if ag.ReconcileInterval.Duration > 0 {
				b.ReconcileIntervalMs = uint64(ag.ReconcileInterval.Milliseconds())
			}
		}
	}

	if in.HostPolicy != nil && in.HostPolicy.Ceilings != nil && len(in.HostPolicy.Ceilings.DSCP) > 0 {
		b.AllowedDscp = make([]uint32, 0, len(in.HostPolicy.Ceilings.DSCP))
		for _, d := range in.HostPolicy.Ceilings.DSCP {
			b.AllowedDscp = append(b.AllowedDscp, uint32(d))
		}
	}

	driftGrace := 60 * time.Second
	if in.Validated != nil {
		mesh := in.Validated.Mesh
		b.MaxTriggerChainDepth = uint32(in.Validated.Limits.MaxTriggerChainDepth)
		b.MaxTriggerWindowMs = uint64(in.Validated.Limits.MaxTriggerWindow.Milliseconds())
		b.ExpectedPpsPerAgent = uint32(in.Validated.Limits.MaxPPSPerAgent)
		if mesh != nil {
			if mesh.ReconcileInterval.Duration > 0 && b.ReconcileIntervalMs == uint64((60*time.Second).Milliseconds()) {
				b.ReconcileIntervalMs = uint64(mesh.ReconcileInterval.Milliseconds())
			}
			if mesh.InboundSkewGrace.Duration > 0 {
				b.InboundSkewGraceMs = uint64(mesh.InboundSkewGrace.Milliseconds())
			}
			if mesh.InboundDriftGrace.Duration > 0 {
				driftGrace = mesh.InboundDriftGrace.Duration
				b.InboundDriftGraceMs = uint64(driftGrace.Milliseconds())
			}
			if mesh.TriggersConfig != nil {
				tc := mesh.TriggersConfig
				if tc.MaxConcurrentFires > 0 {
					b.TriggerMaxConcurrentFires = uint32(tc.MaxConcurrentFires)
				}
				if tc.FireBudget > 0 {
					b.TriggerFireBudget = uint32(tc.FireBudget)
				}
				if tc.EvalDeadline.Duration > 0 {
					b.TriggerEvalDeadlineMs = uint64(tc.EvalDeadline.Milliseconds())
				}
				if tc.MaxWindowSamples > 0 {
					b.TriggerMaxWindowSamples = uint32(tc.MaxWindowSamples)
				}
			}
		}
		b.EgressPolicy = snapshotEgress(mesh, in.HostPolicy)

		if plan, hasPlan := in.Validated.AgentPlans[in.AgentID]; hasPlan {
			for _, l := range plan.Listeners {
				b.Listeners = append(b.Listeners, toListenerSpec(l, mesh))
			}
			for _, inst := range plan.Instances {
				b.Probes = append(b.Probes, toProbeSpec(inst, srcSite, in.Validated, in.RegMap))
			}
		}
	}

	// Derive scoped HKDF directional pair keys (request + reply, separated by protocol)
	// strictly for active scheduled and multi-hop trigger-reachable pairs.
	if in.KeyMgr != nil {
		activeKeys, _, err := in.KeyMgr.ActiveKeysAt(time.Unix(0, effNowNS), driftGrace)
		if err != nil {
			return nil, fmt.Errorf("load active PSKs: %w", err)
		}

		type pairNeed struct {
			proto              crypto.Protocol
			srcID, dstID       uint32
			srcEpoch, dstEpoch uint32
		}
		needed := make(map[pairNeed]struct{})

		addProbeSpecNeeds := func(p *v1.ProbeSpec, srcReg store.AgentRegRecord) {
			var visit func(ps *v1.ProbeSpec, depth int)
			visit = func(ps *v1.ProbeSpec, depth int) {
				if ps == nil || depth > 4 {
					return
				}
				if ps.Auth == v1.AuthMode_AUTH_MODE_HMAC && ps.TargetAgentId != 0 {
					if proto, ok := probeKeyProtocol(ps); ok {
						if peerReg, ok := in.RegMap[ps.TargetAgent]; ok {
							needed[pairNeed{
								proto:    proto,
								srcID:    srcReg.SenderAgentID,
								dstID:    peerReg.SenderAgentID,
								srcEpoch: srcReg.KeyEpoch,
								dstEpoch: peerReg.KeyEpoch,
							}] = struct{}{}
						}
					}
				}
				for _, tr := range ps.Triggers {
					visit(tr.GetTargetProbeSpec(), depth+1)
				}
			}
			visit(p, 0)
		}

		for _, p := range b.Probes {
			addProbeSpecNeeds(p, reg)
		}

		// Inbound pairs targeting this agent's HMAC listeners, walking full trigger chains (depth 1..4).
		hmacListenerProtos := make(map[crypto.Protocol]bool)
		for _, l := range b.Listeners {
			if l.Auth != v1.AuthMode_AUTH_MODE_HMAC {
				continue
			}
			switch l.Protocol {
			case "udp":
				hmacListenerProtos[crypto.ProtocolUDP] = true
			case "tcp":
				hmacListenerProtos[crypto.ProtocolTCPAppPing] = true
			}
		}
		if len(hmacListenerProtos) > 0 && in.Validated != nil && in.Validated.Mesh != nil {
			peerIDs := make([]string, 0, len(in.Validated.AgentPlans))
			for aid := range in.Validated.AgentPlans {
				if aid != in.AgentID {
					peerIDs = append(peerIDs, aid)
				}
			}
			slices.Sort(peerIDs)
			for _, peerID := range peerIDs {
				peerReg, ok := in.RegMap[peerID]
				if !ok || peerReg.SenderAgentID == reg.SenderAgentID {
					continue
				}
				peerPlan := in.Validated.AgentPlans[peerID]
				for _, inst := range peerPlan.Instances {
					var walkProbe func(probeName string, pdef config.ProbeDef, targetAgent string, depth int)
					walkProbe = func(probeName string, pdef config.ProbeDef, targetAgent string, depth int) {
						if depth > 4 {
							return
						}
						if targetAgent == in.AgentID && pdef.Auth == config.AuthHMAC {
							if proto, ok := probeDefKeyProtocol(pdef); ok && hmacListenerProtos[proto] {
								needed[pairNeed{
									proto:    proto,
									srcID:    peerReg.SenderAgentID,
									dstID:    reg.SenderAgentID,
									srcEpoch: peerReg.KeyEpoch,
									dstEpoch: reg.KeyEpoch,
								}] = struct{}{}
							}
						}
						for _, tr := range in.Validated.Mesh.Triggers {
							if tr.SourceProbe != probeName {
								continue
							}
							nextTarget := targetAgent
							if tr.TargetAgent != "" {
								nextTarget = tr.TargetAgent
							} else if tr.TargetHost != "" {
								nextTarget = ""
							}
							if nextDef, ok := in.Validated.Mesh.Probes[tr.TargetProbe]; ok {
								walkProbe(tr.TargetProbe, nextDef, nextTarget, depth+1)
							}
						}
					}
					walkProbe(inst.ProbeName, inst.Probe, inst.TargetAgent, 0)
				}
			}
		}

		needsList := make([]pairNeed, 0, len(needed))
		for n := range needed {
			needsList = append(needsList, n)
		}
		slices.SortFunc(needsList, func(a, b pairNeed) int {
			if a.proto != b.proto {
				if a.proto < b.proto {
					return -1
				}
				return 1
			}
			if a.srcID != b.srcID {
				return cmpU32(a.srcID, b.srcID)
			}
			return cmpU32(a.dstID, b.dstID)
		})

		for _, ak := range activeKeys {
			activatesIn := ak.ValidFromNS - effNowNS
			var expiresIn *int64
			if ak.ExpiresAtNS > 0 {
				v := ak.ExpiresAtNS - effNowNS
				expiresIn = &v
			}
			for _, pn := range needsList {
				reqKey, err := in.KeyMgr.DerivePairKey(ak.KeyID, pn.proto, crypto.DirectionRequest, pn.srcID, pn.dstID, uint64(pn.srcEpoch), uint64(pn.dstEpoch))
				if err != nil {
					return nil, err
				}
				repKey, err := in.KeyMgr.DerivePairKey(ak.KeyID, pn.proto, crypto.DirectionReply, pn.srcID, pn.dstID, uint64(pn.srcEpoch), uint64(pn.dstEpoch))
				if err != nil {
					return nil, err
				}
				reqBytes := append([]byte(nil), reqKey[:]...)
				repBytes := append([]byte(nil), repKey[:]...)
				b.Keys = append(b.Keys, &v1.KeyEntry{
					KeyId:         ak.KeyID,
					Generation:    ak.Generation,
					KeyEpoch:      pn.srcEpoch,
					SenderAgentId: pn.srcID,
					PeerAgentId:   pn.dstID,
					PairKey:       reqBytes,
					ReplyPairKey:  repBytes,
					Protocol:      protocolString(pn.proto),
					Primary:       ak.Primary,
					ActivatesInNs: activatesIn,
					ExpiresInNs:   expiresIn,
					Revoked:       ak.Revoked,
				})
			}
		}
	}

	// Enforce 32 MiB serialized bundle ceiling on the wire payload.
	b.VersionToken = ""
	wireRaw, err := proto.MarshalOptions{Deterministic: true}.Marshal(b)
	if err != nil {
		return nil, fmt.Errorf("marshal bundle: %w", err)
	}
	if len(wireRaw) > MaxBundleBytes {
		return nil, &config.CapacityError{
			AgentID: in.AgentID,
			Limit:   "bundle_max_bytes",
			Detail:  fmt.Sprintf("rendered bundle for %s is %d bytes (exceeds 32 MiB ceiling)", in.AgentID, len(wireRaw)),
		}
	}

	// Compute deterministic VersionToken WITHOUT raw PairKey/ReplyPairKey bytes or
	// time-varying relative durations (docs/design.md §301: "never key bytes").
	hashClone := proto.Clone(b).(*v1.AgentBundle)
	for _, k := range hashClone.Keys {
		k.PairKey = nil
		k.ReplyPairKey = nil
		k.ActivatesInNs = 0
		k.ExpiresInNs = nil
	}
	hashRaw, err := proto.MarshalOptions{Deterministic: true}.Marshal(hashClone)
	if err != nil {
		return nil, fmt.Errorf("marshal bundle for hash: %w", err)
	}
	sum := sha256.Sum256(hashRaw)
	b.VersionToken = hex.EncodeToString(sum[:])

	if in.RedactKeys {
		for _, k := range b.Keys {
			clear(k.PairKey)
			clear(k.ReplyPairKey)
			k.PairKey = nil
			k.ReplyPairKey = nil
		}
	}
	return b, nil
}

// PreflightSizeCheck verifies every active agent's rendered bundle stays under MaxBundleBytes
// (32 MiB) before committing a MeshConfig or Inventory update.
func PreflightSizeCheck(validated *config.ValidatedMesh, hp *config.HostPolicy, meta store.MetaSnapshot, regMap map[string]store.AgentRegRecord, keyMgr *keys.Manager) error {
	if validated == nil {
		return nil
	}
	for aid := range validated.AgentPlans {
		if _, ok := regMap[aid]; !ok {
			continue
		}
		if _, err := Render(RenderInput{
			AgentID:    aid,
			Validated:  validated,
			HostPolicy: hp,
			Meta:       meta,
			RegMap:     regMap,
			KeyMgr:     keyMgr,
			RedactKeys: true,
		}); err != nil {
			return err
		}
	}
	return nil
}

func protocolString(p crypto.Protocol) string {
	switch p {
	case crypto.ProtocolUDP:
		return "udp"
	case crypto.ProtocolTCPAppPing:
		return "tcp-app-ping"
	default:
		return ""
	}
}

func probeKeyProtocol(ps *v1.ProbeSpec) (crypto.Protocol, bool) {
	switch ps.GetType() {
	case v1.ProbeType_PROBE_TYPE_UDP_TWOWAY:
		return crypto.ProtocolUDP, true
	case v1.ProbeType_PROBE_TYPE_TCP:
		if ps.GetAppPing() {
			return crypto.ProtocolTCPAppPing, true
		}
		return 0, false
	default:
		return 0, false
	}
}

func probeDefKeyProtocol(pd config.ProbeDef) (crypto.Protocol, bool) {
	switch pd.Type {
	case config.ProbeUDPTwoWay:
		return crypto.ProtocolUDP, true
	case config.ProbeTCP:
		if pd.AppPing != nil && bool(*pd.AppPing) {
			return crypto.ProtocolTCPAppPing, true
		}
		return 0, false
	default:
		return 0, false
	}
}

func snapshotEgress(m *config.MeshConfig, hp *config.HostPolicy) *v1.EgressPolicySnapshot {
	if m == nil && hp == nil {
		return nil
	}
	snap := &v1.EgressPolicySnapshot{
		AddressSets: make(map[string]*v1.StringList),
	}
	if m != nil {
		snap.DenylistExclude = append([]string(nil), m.EgressPolicy.DenylistExclude...)
		snap.Deny = append([]string(nil), m.EgressPolicy.Deny...)
		snap.Allow = append([]string(nil), m.EgressPolicy.Allow...)
		for k, v := range m.AddressSets {
			snap.AddressSets[k] = &v1.StringList{Values: append([]string(nil), v...)}
		}
	}
	if hp != nil {
		snap.EgressRelaxable = append([]string(nil), hp.EgressRelaxable...)
		snap.EgressCeiling = append([]string(nil), hp.EgressCeiling...)
	}
	return snap
}

func toListenerSpec(l config.ResolvedListener, mesh *config.MeshConfig) *v1.ListenerSpec {
	spec := &v1.ListenerSpec{
		Name:      l.Name,
		Protocol:  l.Def.Protocol,
		Bind:      l.Def.Bind,
		Port:      uint32(l.Def.Port),
		Auth:      toProtoAuth(l.Def.Auth),
		TlsOption: l.Def.TLSOption,
	}
	if l.Def.ACL != nil && len(l.Def.ACL.SourceCIDRs) > 0 {
		spec.AclSourceCidrs = append([]string(nil), l.Def.ACL.SourceCIDRs...)
	}
	if l.Def.TLSOption != "" && mesh != nil {
		if opt, ok := mesh.TLSOptions[l.Def.TLSOption]; ok {
			if opt.CABundlePEM != "" {
				spec.TlsCaPem = []byte(opt.CABundlePEM)
			}
			spec.TlsCertPath = opt.CertPath
			spec.TlsKeyPath = opt.KeyPath
			spec.TlsServerName = opt.ServerName
		}
	}
	if l.Def.MaxConns > 0 {
		v := uint32(l.Def.MaxConns)
		spec.MaxConns = &v
	}
	if l.Def.MaxConnsPerSource > 0 {
		v := uint32(l.Def.MaxConnsPerSource)
		spec.MaxConnsPerSource = &v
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
	if l.Def.ReplayStateIdleGC.Duration > 0 {
		v := uint64(l.Def.ReplayStateIdleGC.Milliseconds())
		spec.ReplayStateIdleGcMs = &v
	}
	if l.Def.TCPPostAcceptRate > 0 {
		v := l.Def.TCPPostAcceptRate
		spec.TcpPostAcceptRate = &v
	}
	if l.Def.TCPPostAcceptBurst > 0 {
		v := uint32(l.Def.TCPPostAcceptBurst)
		spec.TcpPostAcceptBurst = &v
	}
	return spec
}

func resolveTriggerEndpoint(tr config.TriggerDef, targetProbe config.ProbeDef, fallbackAddr string, fallbackAgent string, fallbackName string, validated *config.ValidatedMesh) (addr string, port uint16, lref string, tgtAgent string, tgtName string) {
	tgtAgent = fallbackAgent
	tgtName = fallbackName
	addr = fallbackAddr
	if tr.TargetHost != "" {
		tgtAgent = ""
		tgtName = tr.TargetHost
		addr = tr.TargetHost
	} else if tr.TargetAgent != "" {
		tgtAgent = tr.TargetAgent
		tgtName = tr.TargetAgent
	}

	// Resolve listener_ref and port strictly from the TARGET probe (never inheriting
	// an incompatible source probe's port/listener_ref — fixes H2).
	lref = targetProbe.ListenerRef
	port = targetProbe.Port
	if lref != "" && validated != nil && validated.Mesh != nil {
		if ldef, ok := validated.Mesh.Listeners[lref]; ok && port == 0 {
			port = ldef.Port
		}
	}
	if tgtAgent != "" && validated != nil && validated.Inventory != nil {
		if ag, ok := validated.Inventory.Agents[tgtAgent]; ok {
			if lref != "" {
				if adv, ok := ag.AdvertisedEndpoints[lref]; ok {
					addr = adv.Address
					if adv.Port != 0 {
						port = adv.Port
					}
					return addr, port, lref, tgtAgent, tgtName
				}
			}
			if adv, ok := ag.AdvertisedEndpoints["default"]; ok {
				addr = adv.Address
				if adv.Port != 0 {
					port = adv.Port
				}
			}
		}
	}
	return addr, port, lref, tgtAgent, tgtName
}

func toProbeSpec(inst config.ResolvedInstance, srcSite string, validated *config.ValidatedMesh, regMap map[string]store.AgentRegRecord) *v1.ProbeSpec {
	var mesh *config.MeshConfig
	var inv *config.Inventory
	if validated != nil {
		mesh = validated.Mesh
		inv = validated.Inventory
	}

	var targetAgentID uint32
	var dstSite string
	if inst.TargetAgent != "" {
		if r, ok := regMap[inst.TargetAgent]; ok {
			targetAgentID = r.SenderAgentID
		}
		if inv != nil {
			if ag, ok := inv.Agents[inst.TargetAgent]; ok {
				dstSite = ag.Labels["site"]
			}
		}
	}
	spec := probeDefToProto(inst.Probe, mesh)
	spec.TestSetName = inst.TestSetName
	spec.ProbeName = inst.ProbeName
	spec.TargetName = inst.TargetName
	spec.TargetAddress = inst.TargetAddr
	spec.TargetAgent = inst.TargetAgent
	spec.TargetAgentId = targetAgentID
	spec.TargetPort = uint32(inst.TargetPort)
	spec.ListenerRef = inst.ListenerRef
	spec.SrcSite = srcSite
	spec.DstSite = dstSite
	if len(inst.Labels) > 0 {
		spec.Labels = make(map[string]string, len(inst.Labels))
		for k, v := range inst.Labels {
			spec.Labels[k] = v
		}
	}

	// Build triggers recursively up to depth 4 with cross-protocol target resolution.
	var attachTriggers func(parent *v1.ProbeSpec, parentProbeName string, depth int)
	attachTriggers = func(parent *v1.ProbeSpec, parentProbeName string, depth int) {
		if depth >= 4 || mesh == nil {
			return
		}
		var triggerNames []string
		if depth == 0 {
			for _, tr := range inst.Triggers {
				triggerNames = append(triggerNames, tr.Name)
			}
		} else {
			for tname, tdef := range mesh.Triggers {
				if tdef.SourceProbe == parentProbeName {
					triggerNames = append(triggerNames, tname)
				}
			}
			slices.Sort(triggerNames)
		}
		for _, tname := range triggerNames {
			trDef, ok := mesh.Triggers[tname]
			if !ok {
				continue
			}
			tgtProbeDef, ok := mesh.Probes[trDef.TargetProbe]
			if !ok {
				continue
			}
			tAddr, tPort, tLref, tAgent, tName := resolveTriggerEndpoint(
				trDef, tgtProbeDef, parent.TargetAddress, parent.TargetAgent, parent.TargetName, validated,
			)
			var tAgentID uint32
			var tDstSite string
			if tAgent != "" {
				if r, ok := regMap[tAgent]; ok {
					tAgentID = r.SenderAgentID
				}
				if inv != nil {
					if ag, ok := inv.Agents[tAgent]; ok {
						tDstSite = ag.Labels["site"]
					}
				}
			}
			targetSpec := probeDefToProto(tgtProbeDef, mesh)
			targetSpec.TestSetName = inst.TestSetName
			targetSpec.ProbeName = trDef.TargetProbe
			targetSpec.TargetName = tName
			targetSpec.TargetAddress = tAddr
			targetSpec.TargetAgent = tAgent
			targetSpec.TargetAgentId = tAgentID
			targetSpec.TargetPort = uint32(tPort)
			targetSpec.ListenerRef = tLref
			targetSpec.SrcSite = srcSite
			targetSpec.DstSite = tDstSite
			if len(inst.Labels) > 0 {
				targetSpec.Labels = make(map[string]string, len(inst.Labels))
				for k, v := range inst.Labels {
					targetSpec.Labels[k] = v
				}
			}
			attachTriggers(targetSpec, trDef.TargetProbe, depth+1)

			ts := &v1.TriggerSpec{
				Name:            tname,
				SourceProbe:     trDef.SourceProbe,
				TargetProbe:     trDef.TargetProbe,
				Condition:       trDef.Condition,
				CooldownMs:      uint64(trDef.Cooldown.Milliseconds()),
				TargetProbeSpec: targetSpec,
				TargetAgent:     trDef.TargetAgent,
				TargetHost:      trDef.TargetHost,
			}
			if trDef.MaxPerHour > 0 {
				v := uint32(trDef.MaxPerHour)
				ts.MaxPerHour = &v
			}
			if trDef.PinDstAddr != nil {
				v := bool(*trDef.PinDstAddr)
				ts.PinDstAddr = &v
			}
			if trDef.Count > 0 {
				v := uint32(trDef.Count)
				ts.Count = &v
			}
			if trDef.Interval.Duration > 0 {
				v := uint64(trDef.Interval.Milliseconds())
				ts.IntervalMs = &v
			}
			parent.Triggers = append(parent.Triggers, ts)
		}
	}
	attachTriggers(spec, inst.ProbeName, 0)
	return spec
}

func probeDefToProto(p config.ProbeDef, mesh *config.MeshConfig) *v1.ProbeSpec {
	spec := &v1.ProbeSpec{
		Type:          toProtoProbeType(p.Type),
		Family:        p.Family,
		IntervalMs:    uint64(p.Interval.Milliseconds()),
		TimeoutMs:     uint64(p.Timeout.Milliseconds()),
		Auth:          toProtoAuth(p.Auth),
		TlsOption:     p.TLSOption,
		TlsServerName: p.TLSServerName,
		PathProtocol:  p.PathProtocol,
		Histograms:    p.Histograms,
		AllowEgress:   append([]string(nil), p.AllowEgress...),
	}
	if p.TLSOption != "" && mesh != nil {
		if opt, ok := mesh.TLSOptions[p.TLSOption]; ok {
			if opt.CABundlePEM != "" {
				spec.TlsCaPem = []byte(opt.CABundlePEM)
			}
			spec.TlsCertPath = opt.CertPath
			spec.TlsKeyPath = opt.KeyPath
			if spec.TlsServerName == "" {
				spec.TlsServerName = opt.ServerName
			}
			t := true
			spec.Tls = &t
		}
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
	if p.AppPingInterval.Duration > 0 {
		v := uint64(p.AppPingInterval.Milliseconds())
		spec.AppPingIntervalMs = &v
	}
	if p.ConnectionMaxLifetime.Duration > 0 {
		v := uint64(p.ConnectionMaxLifetime.Milliseconds())
		spec.ConnectionMaxLifetimeMs = &v
	}
	if p.TCPUserTimeout.Duration > 0 {
		v := uint64(p.TCPUserTimeout.Milliseconds())
		spec.TcpUserTimeoutMs = &v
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
	for _, sz := range p.PMTUDSizes {
		spec.PmtudSizes = append(spec.PmtudSizes, uint32(sz))
	}
	if p.SweepInterval.Duration > 0 {
		v := uint64(p.SweepInterval.Milliseconds())
		spec.SweepIntervalMs = &v
	}
	if p.IntraSweepPace.Duration > 0 {
		v := uint64(p.IntraSweepPace.Milliseconds())
		spec.IntraSweepPaceMs = &v
	}
	if p.ScheduleJitterMax.Duration > 0 {
		v := uint64(p.ScheduleJitterMax.Milliseconds())
		spec.ScheduleJitterMaxMs = &v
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
