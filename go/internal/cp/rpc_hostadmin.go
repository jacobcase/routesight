package cp

import (
	"context"
	"fmt"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/jacobcase/routesight/go/internal/audit"
	"github.com/jacobcase/routesight/go/internal/auth"
	"github.com/jacobcase/routesight/go/internal/cp/cluster"
	"github.com/jacobcase/routesight/go/internal/cp/hostpolicy"
	"github.com/jacobcase/routesight/go/internal/cp/store"
	v1 "github.com/jacobcase/routesight/go/internal/proto/v1"
	"google.golang.org/grpc/codes"
)

// =============================================================================
// HostAdmin RPCs
// =============================================================================

func (s *Server) ApplyHostPolicy(ctx context.Context, req *v1.ApplyHostPolicyRequest) (*v1.ApplyHostPolicyResponse, error) {
	// If follower with a reachable leader and cluster mTLS, forward to leader.
	if !s.cluster.IsLeader() {
		if resp, ok, err := s.tryForwardHostAdminApplyHostPolicy(ctx, req); ok {
			return resp, err
		}
	}

	// Validate proposed policy and determine whether this is a tightening-only change.
	oldHP := s.hpMgr.HostPolicy()
	newHP, sumHex, changed, err := s.hpMgr.ValidateApply(req.GetYamlBytes(), req.GetUnrevoke())
	if err != nil {
		return nil, auth.NewStatusError(codes.InvalidArgument, "INVALID_HOST_POLICY", err.Error(), nil)
	}
	tightening := hostpolicy.IsTightening(oldHP, newHP)

	auditPending, err := s.checkAuditGate(tightening)
	if err != nil {
		return nil, err
	}
	if s.health.HasSafeModeReason("hwm_violation") {
		return nil, auth.NewStatusError(codes.FailedPrecondition, "SAFE_MODE",
			"node is in hwm_violation safe mode; run cp hwm-reset before applying host policy", s.health.SafeModeReasons())
	}

	if req.GetDryRun() {
		meta, _ := s.store.Meta()
		hash, aerr := s.recordMutationAuditWithOptions(ctx, "/routesight.v1.HostAdmin/ApplyHostPolicy", req, meta.MutationSeq, meta.HostPolicyGen, meta.HostPolicyGen, "DRY_RUN", map[string]any{
			"serial":  newHP.Serial,
			"dry_run": true,
			"reason":  req.GetReason(),
		}, tightening)
		if aerr != nil {
			return nil, aerr
		}
		return &v1.ApplyHostPolicyResponse{
			Receipt: &v1.MutationReceipt{
				MutationSeq:      meta.MutationSeq,
				AuditRequestHash: hash,
				Generation:       meta.HostPolicyGen,
				AuditPending:     auditPending,
			},
			Serial:     newHP.Serial,
			Sha256:     sumHex,
			Changed:    changed,
			Generation: meta.HostPolicyGen,
		}, nil
	}

	if !s.cluster.IsLeader() {
		lid, laddr := s.cluster.LeaderAddress()
		return nil, auth.NewStatusError(codes.Unavailable, "NOT_LEADER",
			fmt.Sprintf("this node is not leader (leader=%s addr=%s)", lid, laddr),
			map[string]string{"leader_id": lid, "leader_address": laddr})
	}

	meta, _ := s.store.Meta()
	diffSummary := map[string]any{
		"serial":     newHP.Serial,
		"tightening": tightening,
		"unrevoke":   req.GetUnrevoke(),
		"reason":     req.GetReason(),
	}
	intent := s.buildAuditIntent(ctx, "/routesight.v1.HostAdmin/ApplyHostPolicy", "cp:apply_host_policy", req, meta.HostPolicyGen, diffSummary)
	res, err := s.cluster.Apply(ctx, cluster.Command{
		Type:            cluster.CmdApplyHostPolicy,
		HostPolicyYAML:  req.GetYamlBytes(),
		ExpectedGen:     req.ExpectedGeneration,
		Unrevoke:        req.GetUnrevoke(),
		AuditIntent:     intent,
		PruneIntentSeqs: s.takePendingPruneSeqs(),
	})
	if err != nil {
		return nil, auth.NewStatusError(codes.Unavailable, "RAFT_APPLY_FAILED", err.Error(), nil)
	}
	if res.Err != nil {
		if strings.Contains(res.Err.Error(), "generation conflict") {
			return nil, auth.NewStatusError(codes.FailedPrecondition, "GENERATION_CONFLICT", res.Err.Error(), nil)
		}
		return nil, auth.NewStatusError(codes.InvalidArgument, "INVALID_HOST_POLICY", res.Err.Error(), nil)
	}

	s.health.ClearSafeMode("host_policy_required")
	s.health.ClearSafeMode("host_policy_invalid")
	s.hpFileRefused.Store("")
	s.evaluateTCPServing()
	s.broadcastStateChange()

	var hash string
	if res.Changed {
		diffSummary["generation"] = res.Generation
		var aerr error
		hash, aerr = s.recordMutationAuditWithOptions(ctx, "/routesight.v1.HostAdmin/ApplyHostPolicy", req, res.MutationSeq, res.GenerationBefore, res.Generation, "OK", diffSummary, tightening)
		if aerr != nil {
			return nil, aerr
		}
	}
	return &v1.ApplyHostPolicyResponse{
		Receipt: &v1.MutationReceipt{
			MutationSeq:      res.MutationSeq,
			AuditRequestHash: hash,
			Generation:       res.Generation,
			AuditPending:     auditPending,
		},
		Serial:     newHP.Serial,
		Sha256:     sumHex,
		Changed:    res.Changed,
		Generation: res.Generation,
	}, nil
}

func (s *Server) RevokeCert(ctx context.Context, req *v1.RevokeCertRequest) (*v1.RevokeCertResponse, error) {
	if !s.cluster.IsLeader() {
		if resp, ok, err := s.tryForwardHostAdminRevokeCert(ctx, req); ok {
			return resp, err
		}
	}

	// Revocation is always a tightening action (exempt from audit sink/retention block).
	auditPending, err := s.checkAuditGate(true)
	if err != nil {
		return nil, err
	}
	if s.health.HasSafeModeReason("hwm_violation") {
		return nil, auth.NewStatusError(codes.FailedPrecondition, "SAFE_MODE",
			"node is in hwm_violation safe mode", s.health.SafeModeReasons())
	}

	entry := strings.TrimSpace(req.GetEntry())
	serialHex := strings.TrimSpace(req.GetCertSerialHex())
	if entry == "" && serialHex == "" {
		return nil, auth.NewStatusError(codes.InvalidArgument, "INVALID_SERIAL", "entry or cert_serial_hex is required", nil)
	}
	if entry == "" {
		entry = serialHex
	}

	if !s.cluster.IsLeader() {
		lid, laddr := s.cluster.LeaderAddress()
		return nil, auth.NewStatusError(codes.Unavailable, "NOT_LEADER",
			fmt.Sprintf("this node is not leader (leader=%s addr=%s)", lid, laddr),
			map[string]string{"leader_id": lid, "leader_address": laddr})
	}

	meta, _ := s.store.Meta()
	diffSummary := map[string]any{
		"entry":       entry,
		"cert_serial": serialHex,
		"reason":      req.GetReason(),
	}
	intent := s.buildAuditIntent(ctx, "/routesight.v1.HostAdmin/RevokeCert", "cp:revoke", req, meta.HostPolicyGen, diffSummary)
	res, err := s.cluster.Apply(ctx, cluster.Command{
		Type:            cluster.CmdRevokeEntry,
		RevokeEntry:     entry,
		RevokeReason:    req.GetReason(),
		AuditIntent:     intent,
		PruneIntentSeqs: s.takePendingPruneSeqs(),
	})
	if err != nil {
		return nil, auth.NewStatusError(codes.Unavailable, "RAFT_APPLY_FAILED", err.Error(), nil)
	}
	if res.Err != nil {
		return nil, auth.NewStatusError(codes.InvalidArgument, "INVALID_SERIAL", res.Err.Error(), nil)
	}
	// Also immediately index locally in hpMgr so in-flight long polls see it without delay.
	if req.GetEntry() != "" {
		_ = s.hpMgr.RevokeEntry(entry, req.GetReason())
	} else {
		_ = s.hpMgr.RevokeCert(serialHex, req.GetReason())
	}
	s.broadcastStateChange()

	hash, aerr := s.recordMutationAuditWithOptions(ctx, "/routesight.v1.HostAdmin/RevokeCert", req, res.MutationSeq, res.GenerationBefore, res.Generation, "OK", diffSummary, true)
	if aerr != nil {
		return nil, aerr
	}
	return &v1.RevokeCertResponse{
		Receipt: &v1.MutationReceipt{
			MutationSeq:      res.MutationSeq,
			AuditRequestHash: hash,
			Generation:       res.Generation,
			AuditPending:     auditPending,
		},
		CertSerialHex: serialHex,
		Entry:         entry,
	}, nil
}

// ResetHWM implements crash-safe HWM reset ordering (security-spec.md §Anti-rollback):
// 1. Refuse unless confirm=true and single-voter (or empty store + empty cluster_join).
// 2. Start embedded Raft -> elect leader.
// 3. Commit replicated recovery_hold=true and host_policy_required=true.
// 4. Fsync audit record.
// 5. Rewrite local HWM file & clear hwm_violation safe mode while keeping recovery_hold.
func (s *Server) ResetHWM(ctx context.Context, req *v1.ResetHWMRequest) (*v1.ResetHWMResponse, error) {
	if !req.GetConfirm() {
		return nil, auth.NewStatusError(codes.FailedPrecondition, "CONFIRM_REQUIRED", "confirm=true required to reset HWM", nil)
	}
	if len(s.cfg.ClusterJoin) > 0 {
		return nil, auth.NewStatusError(codes.FailedPrecondition, "MULTI_NODE_FORBIDDEN",
			"hwm-reset is only permitted on a single-voter node with empty cluster_join", nil)
	}

	if err := s.cluster.StartRaftAfterHWMReset(); err != nil {
		return nil, auth.NewStatusError(codes.Internal, "HWM_RESET_FAILED", fmt.Sprintf("start raft: %v", err), nil)
	}

	// If cluster already has Raft state, wait for single-voter leadership before committing recovery flags.
	sv := s.cluster.Status()
	if len(sv.Members) > 1 {
		return nil, auth.NewStatusError(codes.FailedPrecondition, "MULTI_NODE_FORBIDDEN",
			"hwm-reset cannot run on a multi-voter cluster; use offline cp cluster recover", nil)
	}

	var mutationSeq uint64
	if len(sv.Members) == 1 {
		if err := s.cluster.WaitForLeader(ctx, 10*time.Second); err != nil {
			return nil, auth.NewStatusError(codes.Unavailable, "NOT_LEADER", fmt.Sprintf("wait for leader after starting raft: %v", err), nil)
		}
		t := true
		res, err := s.cluster.Apply(ctx, cluster.Command{
			Type:               cluster.CmdSetRecoveryFlags,
			HostPolicyRequired: &t,
			RecoveryHold:       &t,
		})
		if err != nil {
			return nil, auth.NewStatusError(codes.Unavailable, "RAFT_APPLY_FAILED", err.Error(), nil)
		}
		if res.Err != nil {
			return nil, auth.NewStatusError(codes.Internal, "HWM_RESET_FAILED", res.Err.Error(), nil)
		}
		mutationSeq = res.MutationSeq
	} else {
		meta, _ := s.store.Meta()
		mutationSeq = meta.MutationSeq
	}

	// Persist local recovery flags and audit BEFORE rewriting HWM file.
	_ = s.store.SetLocalFlag(store.LocalKeyRecoveryPending, true)
	hash, aerr := s.recordMutationAudit(ctx, "/routesight.v1.HostAdmin/ResetHWM", req, mutationSeq, "OK", map[string]any{
		"reason": req.GetReason(),
	})
	if aerr != nil {
		return nil, aerr
	}

	cur, err := s.store.ResetHWM()
	if err != nil {
		return nil, err
	}
	s.health.ClearSafeMode("hwm_violation")
	s.health.SetSafeMode("host_policy_required", "HWM reset; re-apply host policy before completing recovery")
	s.health.SetSafeMode("recovery_hold", "HWM reset; verify state and run cp recovery-complete")
	s.evaluateTCPServing()
	s.syncStatusMetrics()
	s.broadcastStateChange()

	return &v1.ResetHWMResponse{
		Receipt:           &v1.MutationReceipt{MutationSeq: mutationSeq, AuditRequestHash: hash, Generation: cur},
		ResetToGeneration: cur,
		Held:              true,
	}, nil
}

func (s *Server) CompleteRecovery(ctx context.Context, req *v1.CompleteRecoveryRequest) (*v1.CompleteRecoveryResponse, error) {
	if s.health.HasSafeModeReason("hwm_violation") {
		return nil, auth.NewStatusError(codes.FailedPrecondition, "SAFE_MODE",
			"cannot complete recovery while hwm_violation is active", s.health.SafeModeReasons())
	}
	if s.health.HasSafeModeReason("host_policy_required") || s.hpMgr.HostPolicy() == nil {
		return nil, auth.NewStatusError(codes.FailedPrecondition, "HOST_POLICY_REQUIRED",
			"cannot complete recovery before host policy is applied", s.health.SafeModeReasons())
	}
	if _, err := s.checkAuditGate(false); err != nil {
		return nil, err
	}
	if !s.cluster.IsLeader() {
		lid, laddr := s.cluster.LeaderAddress()
		return nil, auth.NewStatusError(codes.Unavailable, "NOT_LEADER",
			fmt.Sprintf("this node is not leader (leader=%s addr=%s)", lid, laddr),
			map[string]string{"leader_id": lid, "leader_address": laddr})
	}

	meta, _ := s.store.Meta()
	diffSummary := map[string]any{"reason": req.GetReason()}
	intent := s.buildAuditIntent(ctx, "/routesight.v1.HostAdmin/CompleteRecovery", "cp:complete_recovery", req, meta.HostPolicyGen, diffSummary)
	res, err := s.cluster.Apply(ctx, cluster.Command{
		Type:            cluster.CmdCompleteRecovery,
		AuditIntent:     intent,
		PruneIntentSeqs: s.takePendingPruneSeqs(),
	})
	if err != nil {
		return nil, auth.NewStatusError(codes.Unavailable, "RAFT_APPLY_FAILED", err.Error(), nil)
	}
	if res.Err != nil {
		return nil, auth.NewStatusError(codes.FailedPrecondition, "RECOVERY_FAILED", res.Err.Error(), nil)
	}

	_ = s.store.SetLocalFlag(store.LocalKeyRecoveryPending, false)
	s.health.ClearSafeMode("recovery_hold")
	s.health.ClearSafeMode("recovery_pending")
	s.evaluateTCPServing()
	s.syncStatusMetrics()
	s.broadcastStateChange()

	hash, aerr := s.recordMutationAuditWithOptions(ctx, "/routesight.v1.HostAdmin/CompleteRecovery", req, res.MutationSeq, 0, 0, "OK", diffSummary, false)
	if aerr != nil {
		return nil, aerr
	}
	return &v1.CompleteRecoveryResponse{
		Receipt:         &v1.MutationReceipt{MutationSeq: res.MutationSeq, AuditRequestHash: hash},
		SafeModeCleared: !s.health.InSafeMode(),
	}, nil
}

func (s *Server) InspectAudit(_ context.Context, req *v1.InspectAuditRequest) (*v1.InspectAuditResponse, error) {
	auditDir := s.cfg.AuditLog.Dir
	if auditDir == "" {
		auditDir = filepath.Join(s.cfg.StateDir, "audit")
	}
	recs, err := audit.Inspect(auditDir, audit.InspectFilter{
		SinceSeq:  req.GetSinceSeq(),
		RPC:       req.GetRpcFilter(),
		Principal: req.GetPrincipalFilter(),
		Limit:     int(req.GetLimit()),
	})
	if err != nil {
		return nil, err
	}
	out := make([]*v1.AuditRecordView, 0, len(recs))
	for _, r := range recs {
		out = append(out, &v1.AuditRecordView{
			Seq:              r.Seq,
			Time:             r.Time,
			Rpc:              r.RPC,
			Principal:        r.Principal,
			Role:             r.Role,
			Allowed:          r.Allowed,
			Outcome:          r.Outcome,
			MutationSeq:      r.MutationSeq,
			AuditRequestHash: r.AuditRequestHash,
			Msg:              r.Msg,
		})
	}
	return &v1.InspectAuditResponse{Records: out}, nil
}

func (s *Server) InspectStore(_ context.Context, _ *v1.InspectStoreRequest) (*v1.InspectStoreResponse, error) {
	insp, err := s.store.InspectAll()
	if err != nil {
		return nil, auth.NewStatusError(codes.Internal, "STORE_INSPECT_FAILED", err.Error(), nil)
	}
	buckets := make([]*v1.StoreBucketView, 0, len(insp.Buckets))
	for _, b := range insp.Buckets {
		entries := make([]*v1.StoreBucketEntry, 0, len(b.Entries))
		for _, e := range b.Entries {
			entries = append(entries, &v1.StoreBucketEntry{
				Key:       e.Key,
				ValueKind: e.ValueKind,
				ValueText: e.ValueText,
				SizeBytes: e.SizeBytes,
				Redacted:  e.Redacted,
			})
		}
		buckets = append(buckets, &v1.StoreBucketView{
			Name:       b.Name,
			Replicated: b.Replicated,
			KeyCount:   b.KeyCount,
			TotalBytes: b.TotalBytes,
			Entries:    entries,
		})
	}
	agentReg := make([]*v1.StoreAgentRegView, 0, len(insp.AgentRegistry))
	for _, r := range insp.AgentRegistry {
		agentReg = append(agentReg, &v1.StoreAgentRegView{
			AgentId:       r.AgentID,
			SenderAgentId: r.SenderAgentID,
			KeyEpoch:      r.KeyEpoch,
		})
	}
	agentRun := make([]*v1.StoreAgentRuntimeView, 0, len(insp.AgentRuntime))
	for _, r := range insp.AgentRuntime {
		agentRun = append(agentRun, &v1.StoreAgentRuntimeView{
			AgentId:              r.AgentID,
			LastSeenVersionToken: r.LastSeenVersionToken,
			LastSeenUnix:         r.LastSeenUnix,
		})
	}
	revKeys := make([]string, 0, len(insp.LocalRevocations))
	for k := range insp.LocalRevocations {
		revKeys = append(revKeys, k)
	}
	slices.Sort(revKeys)
	revs := make([]*v1.StoreRevocationView, 0, len(revKeys))
	for _, k := range revKeys {
		revs = append(revs, &v1.StoreRevocationView{
			CertSerialHex: k,
			Reason:        insp.LocalRevocations[k],
		})
	}
	psks := make([]*v1.PSKMetadata, 0, len(insp.PSKs))
	for _, p := range insp.PSKs {
		psks = append(psks, &v1.PSKMetadata{
			KeyId:             p.KeyID,
			Fingerprint:       p.Fingerprint,
			State:             p.State,
			CreatedGeneration: p.CreatedGeneration,
		})
	}
	return &v1.InspectStoreResponse{
		Meta: &v1.StoreMetaView{
			AppliedIndex:        insp.Meta.AppliedIndex,
			MeshGeneration:      insp.Meta.MeshGen,
			InventoryGeneration: insp.Meta.InventoryGen,
			PskGeneration:       insp.Meta.PSKGen,
			MutationSeq:         insp.Meta.MutationSeq,
			FeatureLevel:        insp.Meta.FeatureLevel,
			ClusterEpoch:        insp.Meta.ClusterEpoch,
			NextAgentNumId:      insp.Meta.NextAgentNumID,
			NextPskId:           insp.Meta.NextPSKID,
		},
		LocalMeta: &v1.StoreLocalMetaView{
			HwmGeneration:           insp.LocalMeta.HWMGeneration,
			ExternalHwmGeneration:   insp.LocalMeta.ExternalHWMGeneration,
			ExternalHwmAppliedIndex: insp.LocalMeta.ExternalHWMAppliedIndex,
			Joining:                 insp.LocalMeta.Joining,
			RecoveryPending:         insp.LocalMeta.RecoveryPending,
			StateDbPath:             insp.LocalMeta.StateDBPath,
			StateDbSizeBytes:        insp.LocalMeta.StateDBSizeBytes,
		},
		Buckets:          buckets,
		AgentRegistry:    agentReg,
		AgentRuntime:     agentRun,
		LocalRevocations: revs,
		Psks:             psks,
	}, nil
}

func (s *Server) BootstrapCluster(ctx context.Context, req *v1.BootstrapClusterRequest) (*v1.BootstrapClusterResponse, error) {
	epoch, err := s.cluster.Bootstrap(ctx)
	if err != nil {
		return nil, auth.NewStatusError(codes.FailedPrecondition, "BOOTSTRAP_FAILED", err.Error(), nil)
	}

	// Persist master-key check record (Decision 6; fails closed even with 0 PSKs).
	if kc, kerr := s.keyMgr.GenerateKeyCheckRecord(epoch); kerr == nil {
		_, _ = s.cluster.Apply(ctx, cluster.Command{
			Type:         cluster.CmdSetClusterEpoch,
			ClusterEpoch: epoch,
			KeyCheck:     kc,
		})
	}

	// Register seed node in replicated ClusterMembers when ClusterIdentity is configured.
	if s.cfg.ClusterIdentity != "" {
		addr := s.cfg.ClusterAdvertise
		if addr == "" {
			addr = s.cfg.ClusterBind
		}
		_, _ = s.cluster.Apply(ctx, cluster.Command{
			Type: cluster.CmdPromoteMember,
			MemberPin: &store.ClusterMemberPin{
				NodeID:     s.cfg.NodeID,
				ServerID:   s.cfg.NodeID,
				Identity:   s.cfg.ClusterIdentity,
				Address:    addr,
				Suffrage:   "voter",
				JoinedUnix: time.Now().Unix(),
			},
		})
	}

	// Replicate initial local HostPolicy file if loaded and store has none yet.
	if rawHP, _, err := s.store.GetHostPolicy(); err == nil && len(rawHP) == 0 {
		if localRaw, _, _ := s.hpMgr.Snapshot(); len(localRaw) > 0 {
			res, aerr := s.cluster.Apply(ctx, cluster.Command{
				Type:           cluster.CmdApplyHostPolicy,
				HostPolicyYAML: localRaw,
			})
			if aerr == nil && res.Err == nil {
				s.health.ClearSafeMode("host_policy_required")
			}
		}
	}

	if err := s.ensureInitialPSK(ctx); err != nil {
		return nil, err
	}

	s.evaluateTCPServing()
	s.syncStatusMetrics()
	s.broadcastStateChange()

	meta, _ := s.store.Meta()
	hash, aerr := s.recordMutationAudit(ctx, "/routesight.v1.HostAdmin/BootstrapCluster", req, meta.MutationSeq, "OK", map[string]any{
		"node_id":       s.cfg.NodeID,
		"cluster_epoch": epoch,
		"reason":        req.GetReason(),
	})
	if aerr != nil {
		return nil, aerr
	}
	return &v1.BootstrapClusterResponse{
		Receipt:      &v1.MutationReceipt{MutationSeq: meta.MutationSeq, AuditRequestHash: hash},
		ClusterEpoch: epoch,
		NodeId:       s.cfg.NodeID,
	}, nil
}

func (s *Server) GetClusterStatus(_ context.Context, _ *v1.GetClusterStatusRequest) (*v1.GetClusterStatusResponse, error) {
	sv := s.cluster.Status()
	pinByNode := make(map[string]store.ClusterMemberPin)
	if pins, err := s.store.ListClusterMembers(); err == nil {
		for _, p := range pins {
			pinByNode[p.NodeID] = p
		}
	}
	members := make([]*v1.ClusterMember, 0, len(sv.Members))
	for _, m := range sv.Members {
		cm := &v1.ClusterMember{
			NodeId:       m.NodeID,
			Address:      m.Address,
			Suffrage:     m.Suffrage,
			IsLeader:     m.IsLeader,
			FeatureLevel: sv.FeatureLevel,
		}
		if pin, ok := pinByNode[m.NodeID]; ok {
			cm.Identity = pin.Identity
		}
		members = append(members, cm)
	}

	auditBlocked := false
	var auditBlockReason string
	if s.auditLog != nil {
		if s.auditLog.SinkFailed() || s.hwmWriteFailed.Load() {
			auditBlocked = true
			auditBlockReason = "sink_failure"
		} else if s.auditLog.RetentionBlocked() {
			auditBlocked = true
			auditBlockReason = "retention"
		}
	}

	var lastContactMs int64
	if !s.cluster.IsLeader() {
		if lc := s.cluster.LastContact(); !lc.IsZero() {
			lastContactMs = time.Since(lc).Milliseconds()
		}
	}
	hpRefused, _ := s.hpFileRefused.Load().(string)

	return &v1.GetClusterStatusResponse{
		NodeId:                      sv.NodeID,
		RaftState:                   sv.RaftState,
		LeaderId:                    sv.LeaderID,
		LeaderAddress:               sv.LeaderAddress,
		Term:                        sv.Term,
		LastIndex:                   sv.LastIndex,
		AppliedIndex:                sv.AppliedIndex,
		ClusterEpoch:                sv.ClusterEpoch,
		FeatureLevel:                sv.FeatureLevel,
		Members:                     members,
		Serving:                     s.health.Serving(),
		SafeMode:                    s.health.InSafeMode(),
		SafeModeReasons:             s.health.SafeModeReasons(),
		AuditMutationsBlocked:       auditBlocked,
		AuditBlockReason:            auditBlockReason,
		ServerCertExpired:           s.serverCertExpired(),
		ClockSkewSeconds:            float64(s.lastSkewSec.Load()) / 1000.0,
		HostPolicyFileRefusedReason: hpRefused,
		LeaderLastContactMs:         lastContactMs,
	}, nil
}

func (s *Server) JoinVoter(ctx context.Context, req *v1.JoinVoterRequest) (*v1.JoinVoterResponse, error) {
	if err := s.checkMutable(ctx); err != nil {
		return nil, err
	}
	if req.GetNodeId() == "" {
		return nil, auth.NewStatusError(codes.InvalidArgument, "INVALID_ARGUMENT", "node_id is required", nil)
	}
	// Register pending join identity pin when provided (Decision 6: 2-stage join).
	if req.GetIdentity() != "" {
		res, err := s.cluster.Apply(ctx, cluster.Command{
			Type: cluster.CmdRegisterPendingJoin,
			PendingJoin: &store.PendingJoinRecord{
				NodeID:         req.GetNodeId(),
				Identity:       req.GetIdentity(),
				RegisteredUnix: time.Now().Unix(),
			},
		})
		if err != nil {
			return nil, auth.NewStatusError(codes.Unavailable, "RAFT_APPLY_FAILED", err.Error(), nil)
		}
		if res.Err != nil {
			return nil, auth.NewStatusError(codes.FailedPrecondition, "JOIN_FAILED", res.Err.Error(), nil)
		}
	}
	// Direct voter join when address is specified.
	if req.GetAddress() != "" {
		if err := s.cluster.JoinVoter(req.GetNodeId(), req.GetAddress()); err != nil {
			return nil, auth.NewStatusError(codes.FailedPrecondition, "JOIN_FAILED", err.Error(), nil)
		}
		if req.GetIdentity() != "" {
			_, _ = s.cluster.Apply(ctx, cluster.Command{
				Type: cluster.CmdPromoteMember,
				MemberPin: &store.ClusterMemberPin{
					NodeID:     req.GetNodeId(),
					ServerID:   req.GetNodeId(),
					Identity:   req.GetIdentity(),
					Address:    req.GetAddress(),
					Suffrage:   "voter",
					JoinedUnix: time.Now().Unix(),
				},
			})
		}
	}
	meta, _ := s.store.Meta()
	hash, aerr := s.recordMutationAudit(ctx, "/routesight.v1.HostAdmin/JoinVoter", req, meta.MutationSeq, "OK", map[string]any{
		"node_id":  req.GetNodeId(),
		"identity": req.GetIdentity(),
		"address":  req.GetAddress(),
		"reason":   req.GetReason(),
	})
	if aerr != nil {
		return nil, aerr
	}
	return &v1.JoinVoterResponse{Receipt: &v1.MutationReceipt{MutationSeq: meta.MutationSeq, AuditRequestHash: hash}}, nil
}

func (s *Server) RemoveServer(ctx context.Context, req *v1.RemoveServerRequest) (*v1.RemoveServerResponse, error) {
	if err := s.checkMutable(ctx); err != nil {
		return nil, err
	}
	if err := s.cluster.RemoveServer(req.GetNodeId()); err != nil {
		return nil, auth.NewStatusError(codes.FailedPrecondition, "REMOVE_FAILED", err.Error(), nil)
	}
	_, _ = s.cluster.Apply(ctx, cluster.Command{
		Type:         cluster.CmdRemoveMember,
		RemoveNodeID: req.GetNodeId(),
	})
	meta, _ := s.store.Meta()
	hash, aerr := s.recordMutationAudit(ctx, "/routesight.v1.HostAdmin/RemoveServer", req, meta.MutationSeq, "OK", map[string]any{
		"node_id": req.GetNodeId(),
		"reason":  req.GetReason(),
	})
	if aerr != nil {
		return nil, aerr
	}
	return &v1.RemoveServerResponse{Receipt: &v1.MutationReceipt{MutationSeq: meta.MutationSeq, AuditRequestHash: hash}}, nil
}

func (s *Server) TransferLeadership(ctx context.Context, req *v1.TransferLeadershipRequest) (*v1.TransferLeadershipResponse, error) {
	if err := s.cluster.TransferLeadership(req.GetTargetNodeId()); err != nil {
		return nil, auth.NewStatusError(codes.FailedPrecondition, "TRANSFER_FAILED", err.Error(), nil)
	}
	s.cpLeadershipTransfersTotal.WithLabelValues("operator").Inc()
	s.broadcastStateChange()
	lid, _ := s.cluster.LeaderAddress()
	meta, _ := s.store.Meta()
	hash, aerr := s.recordMutationAudit(ctx, "/routesight.v1.HostAdmin/TransferLeadership", req, meta.MutationSeq, "OK", map[string]any{
		"node_id": req.GetTargetNodeId(),
		"reason":  req.GetReason(),
	})
	if aerr != nil {
		return nil, aerr
	}
	return &v1.TransferLeadershipResponse{
		Receipt:     &v1.MutationReceipt{MutationSeq: meta.MutationSeq, AuditRequestHash: hash},
		NewLeaderId: lid,
	}, nil
}

func (s *Server) UpgradeFeatureLevel(ctx context.Context, req *v1.UpgradeFeatureLevelRequest) (*v1.UpgradeFeatureLevelResponse, error) {
	if err := s.checkMutable(ctx); err != nil {
		return nil, err
	}
	if req.GetTargetFeatureLevel() > MaxFeatureLevel {
		return nil, auth.NewStatusError(codes.InvalidArgument, "UNSUPPORTED_FEATURE_LEVEL",
			fmt.Sprintf("target_feature_level %d exceeds binary maximum %d", req.GetTargetFeatureLevel(), MaxFeatureLevel), nil)
	}
	meta, _ := s.store.Meta()
	diffSummary := map[string]any{"feature_level": req.GetTargetFeatureLevel(), "reason": req.GetReason()}
	intent := s.buildAuditIntent(ctx, "/routesight.v1.HostAdmin/UpgradeFeatureLevel", "cp:upgrade_feature_level", req, uint64(meta.FeatureLevel), diffSummary)
	res, err := s.cluster.Apply(ctx, cluster.Command{
		Type:            cluster.CmdUpgradeFeature,
		FeatureLevel:    req.GetTargetFeatureLevel(),
		AuditIntent:     intent,
		PruneIntentSeqs: s.takePendingPruneSeqs(),
	})
	if err != nil {
		return nil, auth.NewStatusError(codes.Unavailable, "RAFT_APPLY_FAILED", err.Error(), nil)
	}
	if res.Err != nil {
		return nil, auth.NewStatusError(codes.FailedPrecondition, "UPGRADE_FAILED", res.Err.Error(), nil)
	}
	hash, aerr := s.recordMutationAuditWithOptions(ctx, "/routesight.v1.HostAdmin/UpgradeFeatureLevel", req, res.MutationSeq, uint64(meta.FeatureLevel), uint64(req.GetTargetFeatureLevel()), "OK", diffSummary, false)
	if aerr != nil {
		return nil, aerr
	}
	return &v1.UpgradeFeatureLevelResponse{
		Receipt:      &v1.MutationReceipt{MutationSeq: res.MutationSeq, AuditRequestHash: hash},
		FeatureLevel: req.GetTargetFeatureLevel(),
	}, nil
}

func (s *Server) TakeSnapshot(ctx context.Context, req *v1.TakeSnapshotRequest) (*v1.TakeSnapshotResponse, error) {
	idx, err := s.cluster.TakeSnapshot()
	if err != nil {
		return nil, auth.NewStatusError(codes.Internal, "SNAPSHOT_FAILED", err.Error(), nil)
	}
	archiveBytes, err := s.store.ExportSnapshot()
	if err != nil {
		return nil, auth.NewStatusError(codes.Internal, "SNAPSHOT_EXPORT_FAILED", err.Error(), nil)
	}
	meta, _ := s.store.Meta()
	hash, aerr := s.recordMutationAudit(ctx, "/routesight.v1.HostAdmin/TakeSnapshot", req, meta.MutationSeq, "OK", map[string]any{
		"snapshot_index": idx,
		"reason":         req.GetReason(),
	})
	if aerr != nil {
		return nil, aerr
	}
	return &v1.TakeSnapshotResponse{
		Receipt:       &v1.MutationReceipt{MutationSeq: meta.MutationSeq, AuditRequestHash: hash},
		SnapshotIndex: idx,
		ArchiveBytes:  archiveBytes,
	}, nil
}
