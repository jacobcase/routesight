package cp

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/jacobcase/routesight/go/internal/audit"
	"github.com/jacobcase/routesight/go/internal/auth"
	"github.com/jacobcase/routesight/go/internal/config"
	"github.com/jacobcase/routesight/go/internal/cp/bundle"
	"github.com/jacobcase/routesight/go/internal/cp/cluster"
	v1 "github.com/jacobcase/routesight/go/internal/proto/v1"
	"github.com/jacobcase/routesight/go/internal/tlsutil"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"gopkg.in/yaml.v3"
)

// =============================================================================
// ControlPlane RPCs
// =============================================================================

func (s *Server) FetchConfig(ctx context.Context, req *v1.FetchConfigRequest) (*v1.FetchConfigResponse, error) {
	if s.health.InSafeMode() {
		return nil, auth.NewStatusError(codes.FailedPrecondition, "SAFE_MODE",
			"control plane is in safe mode; config distribution paused until recovery completes", s.health.SafeModeReasons())
	}
	if !s.cluster.IsLeader() {
		lid, laddr := s.cluster.LeaderAddress()
		return nil, auth.NewStatusError(codes.Unavailable, "NOT_LEADER",
			fmt.Sprintf("this node is not leader (leader=%s addr=%s)", lid, laddr),
			map[string]string{"leader_id": lid, "leader_address": laddr})
	}

	agentID := req.GetAgentId()
	if p, ok := auth.PrincipalFromContext(ctx); ok && p.Role == auth.RoleAgent {
		if agentID == "" {
			agentID = p.Identity
		} else if agentID != p.Identity {
			s.cpAgentFetchFailuresTotal.WithLabelValues(p.Identity, "authz").Inc()
			return nil, auth.NewStatusError(codes.PermissionDenied, "AGENT_IDENTITY_MISMATCH",
				fmt.Sprintf("requested agent_id %q does not match certificate identity %q", agentID, p.Identity), nil)
		}
	}
	if agentID == "" {
		return nil, auth.NewStatusError(codes.InvalidArgument, "INVALID_ARGUMENT", "agent_id is required", nil)
	}

	// Track active connected FetchConfig session for routesight_cp_agent_config_connected.
	s.rtMu.Lock()
	s.agentConnected[agentID]++
	s.rtMu.Unlock()
	defer func() {
		s.rtMu.Lock()
		if s.agentConnected[agentID] > 0 {
			s.agentConnected[agentID]--
		}
		s.rtMu.Unlock()
	}()

	renderOnce := func() (*v1.AgentBundle, error) {
		if s.health.InSafeMode() {
			return nil, auth.NewStatusError(codes.FailedPrecondition, "SAFE_MODE",
				"control plane entered safe mode", s.health.SafeModeReasons())
		}
		if !s.cluster.IsLeader() {
			lid, laddr := s.cluster.LeaderAddress()
			return nil, auth.NewStatusError(codes.Unavailable, "NOT_LEADER",
				fmt.Sprintf("this node is no longer leader (leader=%s addr=%s)", lid, laddr),
				map[string]string{"leader_id": lid, "leader_address": laddr})
		}
		vm, meta, err := s.loadValidatedMesh()
		if err != nil {
			s.cpAgentFetchFailuresTotal.WithLabelValues(agentID, "internal").Inc()
			return nil, err
		}
		regMap, err := s.store.ListAgentRegistrations()
		if err != nil {
			s.cpAgentFetchFailuresTotal.WithLabelValues(agentID, "internal").Inc()
			return nil, err
		}
		if _, ok := regMap[agentID]; !ok {
			return nil, auth.NewStatusError(codes.NotFound, "AGENT_NOT_REGISTERED",
				fmt.Sprintf("agent %q not yet registered in inventory", agentID), nil)
		}
		_, _, iYAML, _, err := s.store.GetConfigs()
		if err != nil {
			return nil, err
		}
		if len(iYAML) > 0 {
			if inv, ierr := config.ParseInventory(iYAML); ierr == nil {
				if _, active := inv.Agents[agentID]; !active {
					return nil, auth.NewStatusError(codes.NotFound, "AGENT_NOT_REGISTERED",
						fmt.Sprintf("agent %q is no longer active in inventory", agentID), nil)
				}
			}
		}
		var hp *config.HostPolicy
		if s.hpMgr != nil {
			hp = s.hpMgr.HostPolicy()
		}
		return bundle.Render(bundle.RenderInput{
			AgentID:    agentID,
			Validated:  vm,
			HostPolicy: hp,
			Meta:       meta,
			RegMap:     regMap,
			KeyMgr:     s.keyMgr,
		})
	}

	// Capture wait channel BEFORE rendering so no concurrent state change is missed.
	ch := s.waitChannel()
	b, err := renderOnce()
	if err != nil {
		return nil, err
	}

	reportedApplied := req.GetAppliedVersionToken()
	if reportedApplied == "" {
		reportedApplied = req.GetKnownVersionToken()
	}
	isCurrent := reportedApplied != "" && reportedApplied == b.GetVersionToken() && req.GetRejectedVersionToken() == ""
	s.recordAgentPoll(agentID, reportedApplied, isCurrent, len(req.GetLoadErrors()), req.GetRejectedVersionToken())

	if req.GetKnownVersionToken() != "" && req.GetKnownVersionToken() == b.GetVersionToken() && req.GetWaitSeconds() > 0 {
		waitDur := time.Duration(req.GetWaitSeconds()) * time.Second
		if waitDur > 60*time.Second {
			waitDur = 60 * time.Second
		}
		timer := time.NewTimer(waitDur)
		defer timer.Stop()

		for {
			select {
			case <-ctx.Done():
				return nil, ctx.Err()
			case <-s.stopCh:
				return nil, auth.NewStatusError(codes.Unavailable, "SERVER_STOPPING", "control plane shutting down", nil)
			case <-timer.C:
				// Re-verify auth & revocation even on quiet timer expiry (security-spec.md §294).
				if err := s.reverifyLongPollAuth(ctx, agentID); err != nil {
					return nil, err
				}
				// Re-render fresh relative key durations on Unchanged response (security-spec.md §283).
				nb, rerr := renderOnce()
				if rerr != nil {
					return nil, rerr
				}
				if nb.GetVersionToken() != req.GetKnownVersionToken() {
					return &v1.FetchConfigResponse{
						Unchanged:    false,
						VersionToken: nb.GetVersionToken(),
						Bundle:       nb,
						Keys:         nb.GetKeys(),
					}, nil
				}
				return &v1.FetchConfigResponse{
					Unchanged:    true,
					VersionToken: nb.GetVersionToken(),
					Keys:         nb.GetKeys(),
				}, nil
			case <-ch:
				ch = s.waitChannel()
				if s.health.InSafeMode() {
					return nil, auth.NewStatusError(codes.FailedPrecondition, "SAFE_MODE",
						"control plane is in safe mode; config distribution paused until recovery completes", s.health.SafeModeReasons())
				}
				if !s.cluster.IsLeader() {
					lid, laddr := s.cluster.LeaderAddress()
					return nil, auth.NewStatusError(codes.Unavailable, "NOT_LEADER",
						fmt.Sprintf("this node is not leader (leader=%s addr=%s)", lid, laddr),
						map[string]string{"leader_id": lid, "leader_address": laddr})
				}
				if err := s.reverifyLongPollAuth(ctx, agentID); err != nil {
					return nil, err
				}
				select {
				case s.releaseSem <- struct{}{}:
					nb, rerr := renderOnce()
					<-s.releaseSem
					if rerr != nil {
						return nil, rerr
					}
					if nb.GetVersionToken() != req.GetKnownVersionToken() {
						s.recordAgentPoll(agentID, nb.GetVersionToken(), false, len(req.GetLoadErrors()), req.GetRejectedVersionToken())
						return &v1.FetchConfigResponse{
							Unchanged:    false,
							VersionToken: nb.GetVersionToken(),
							Bundle:       nb,
							Keys:         nb.GetKeys(),
						}, nil
					}
				case <-timer.C:
					if err := s.reverifyLongPollAuth(ctx, agentID); err != nil {
						return nil, err
					}
					return &v1.FetchConfigResponse{
						Unchanged:    true,
						VersionToken: b.GetVersionToken(),
						Keys:         b.GetKeys(),
					}, nil
				case <-s.stopCh:
					return nil, auth.NewStatusError(codes.Unavailable, "SERVER_STOPPING", "control plane shutting down", nil)
				case <-ctx.Done():
					return nil, ctx.Err()
				}
			}
		}
	}

	if req.GetKnownVersionToken() != "" && req.GetKnownVersionToken() == b.GetVersionToken() {
		return &v1.FetchConfigResponse{
			Unchanged:    true,
			VersionToken: b.GetVersionToken(),
			Keys:         b.GetKeys(),
		}, nil
	}
	s.recordAgentPoll(agentID, b.GetVersionToken(), false, len(req.GetLoadErrors()), req.GetRejectedVersionToken())
	return &v1.FetchConfigResponse{
		Unchanged:    false,
		VersionToken: b.GetVersionToken(),
		Bundle:       b,
		Keys:         b.GetKeys(),
	}, nil
}

func (s *Server) GetMeshConfig(_ context.Context, req *v1.GetMeshConfigRequest) (*v1.GetMeshConfigResponse, error) {
	mYAML, mGen, _, _, err := s.store.GetConfigs()
	if err != nil {
		return nil, err
	}
	if req.GetIfKnownGeneration() != 0 && req.GetIfKnownGeneration() == mGen {
		return &v1.GetMeshConfigResponse{Unchanged: true, Generation: mGen}, nil
	}
	return &v1.GetMeshConfigResponse{Generation: mGen, YamlBytes: mYAML}, nil
}

func (s *Server) ValidateMeshConfig(_ context.Context, req *v1.ValidateMeshConfigRequest) (*v1.ValidateMeshConfigResponse, error) {
	if len(req.GetYamlBytes()) > config.DefaultLimits().MaxConfigBytes {
		return &v1.ValidateMeshConfigResponse{
			Valid:  false,
			Errors: []string{fmt.Sprintf("config size %d exceeds max_config_bytes (%d)", len(req.GetYamlBytes()), config.DefaultLimits().MaxConfigBytes)},
		}, nil
	}
	mesh, err := config.ParseMeshConfig(req.GetYamlBytes())
	if err != nil {
		return &v1.ValidateMeshConfigResponse{Valid: false, Errors: []string{err.Error()}}, nil
	}
	_, _, iYAML, _, err := s.store.GetConfigs()
	if err != nil {
		return nil, err
	}
	var inv *config.Inventory
	if len(iYAML) > 0 {
		inv, _ = config.ParseInventory(iYAML)
	}
	var hp *config.HostPolicy
	if s.hpMgr != nil {
		hp = s.hpMgr.HostPolicy()
	}
	vm, err := config.ValidateMeshWithHostPolicy(mesh, inv, hp, false)
	if err != nil {
		return &v1.ValidateMeshConfigResponse{Valid: false, Errors: []string{err.Error()}}, nil
	}
	totalInst := uint32(0)
	for _, p := range vm.AgentPlans {
		totalInst += uint32(len(p.Instances))
	}
	return &v1.ValidateMeshConfigResponse{
		Valid:          true,
		AgentCount:     uint32(len(vm.AgentPlans)),
		TotalInstances: totalInst,
	}, nil
}

func (s *Server) acquireDiffSlot(ctx context.Context) (context.Context, context.CancelFunc, func(), error) {
	p, _ := auth.PrincipalFromContext(ctx)
	relRate, ok, _ := s.diffRateLim.Acquire(p.Identity)
	if !ok {
		return nil, nil, nil, auth.NewStatusError(codes.ResourceExhausted, "RATE_LIMITED",
			"diff rate limit exceeded for principal", nil)
	}
	dctx, cancel := context.WithTimeout(ctx, diffDeadline)
	select {
	case s.diffSem <- struct{}{}:
		return dctx, cancel, func() {
			<-s.diffSem
			relRate()
		}, nil
	case <-dctx.Done():
		cancel()
		relRate()
		return nil, nil, nil, auth.NewStatusError(codes.Unavailable, "DIFF_CONCURRENCY_EXCEEDED",
			"diff concurrency semaphore timed out", nil)
	}
}

func mergeTLSCABundles(mesh *config.MeshConfig, rawYAML []byte, bundles map[string][]byte) ([]byte, error) {
	if len(bundles) == 0 {
		return rawYAML, nil
	}
	if mesh.TLSOptions == nil {
		return nil, errors.New("tls_ca_bundles provided but mesh has no tls_options")
	}
	for name, pemData := range bundles {
		opt, ok := mesh.TLSOptions[name]
		if !ok {
			return nil, fmt.Errorf("tls_ca_bundles references unknown tls_option %q", name)
		}
		if _, err := tlsutil.ParseStrictCertBundlePEM(pemData); err != nil {
			return nil, fmt.Errorf("tls_options.%s CA bundle invalid: %w", name, err)
		}
		opt.CABundlePEM = string(pemData)
		opt.CABundlePath = ""
		mesh.TLSOptions[name] = opt
	}
	out, err := yaml.Marshal(mesh)
	if err != nil {
		return nil, err
	}
	return out, nil
}

func (s *Server) DiffMeshConfig(ctx context.Context, req *v1.DiffMeshConfigRequest) (*v1.DiffMeshConfigResponse, error) {
	_, cancel, release, err := s.acquireDiffSlot(ctx)
	if err != nil {
		return nil, err
	}
	defer cancel()
	defer release()

	if len(req.GetYamlBytes()) > config.DefaultLimits().MaxConfigBytes {
		return nil, auth.NewStatusError(codes.InvalidArgument, "INVALID_CONFIG",
			fmt.Sprintf("config size %d exceeds max_config_bytes", len(req.GetYamlBytes())), nil)
	}
	mesh, err := config.ParseMeshConfig(req.GetYamlBytes())
	if err != nil {
		return nil, auth.NewStatusError(codes.InvalidArgument, "INVALID_CONFIG", err.Error(), nil)
	}
	effectiveYAML, err := mergeTLSCABundles(mesh, req.GetYamlBytes(), req.GetTlsCaBundles())
	if err != nil {
		return nil, auth.NewStatusError(codes.InvalidArgument, "INVALID_CONFIG", err.Error(), nil)
	}
	if len(effectiveYAML) > config.DefaultLimits().MaxConfigBytes {
		return nil, auth.NewStatusError(codes.InvalidArgument, "INVALID_CONFIG", "merged config exceeds max_config_bytes", nil)
	}

	curYAML, curGen, iYAML, _, err := s.store.GetConfigs()
	if err != nil {
		return nil, err
	}
	var inv *config.Inventory
	if len(iYAML) > 0 {
		inv, _ = config.ParseInventory(iYAML)
	}
	var hp *config.HostPolicy
	if s.hpMgr != nil {
		hp = s.hpMgr.HostPolicy()
	}
	vm, err := config.ValidateMeshWithHostPolicy(mesh, inv, hp, false)
	if err != nil {
		return nil, mapValidationError(err, "INVALID_CONFIG")
	}
	hasChanges := string(curYAML) != string(effectiveYAML)
	return &v1.DiffMeshConfigResponse{
		HasChanges:        hasChanges,
		CurrentGeneration: curGen,
		UnifiedDiff:       unifiedDiff("current.yaml", "proposed.yaml", string(curYAML), string(effectiveYAML)),
		AffectedAgents:    uint32(len(vm.AgentPlans)),
		Warnings:          vm.DanglingReferences,
	}, nil
}

func (s *Server) ApplyMeshConfig(ctx context.Context, req *v1.ApplyMeshConfigRequest) (resp *v1.ApplyMeshConfigResponse, retErr error) {
	start := time.Now()
	defer func() {
		s.cpApplyDurationHist.Observe(time.Since(start).Seconds())
		if retErr != nil {
			s.recordApplyFailureMetric(retErr)
		}
	}()

	if err := s.checkMutable(ctx); err != nil {
		return nil, err
	}
	relQ, qerr := s.applyQ.Acquire(ctx, true)
	if qerr != nil {
		return nil, auth.NewStatusError(codes.Unavailable, "APPLY_QUEUE_TIMEOUT",
			"timed out waiting in leader apply queue", nil)
	}
	defer relQ()

	if len(req.GetYamlBytes()) > config.DefaultLimits().MaxConfigBytes {
		return nil, auth.NewStatusError(codes.InvalidArgument, "INVALID_CONFIG",
			fmt.Sprintf("config size %d exceeds max_config_bytes (%d)", len(req.GetYamlBytes()), config.DefaultLimits().MaxConfigBytes), nil)
	}
	mesh, err := config.ParseMeshConfig(req.GetYamlBytes())
	if err != nil {
		return nil, auth.NewStatusError(codes.InvalidArgument, "INVALID_CONFIG", err.Error(), nil)
	}
	effectiveYAML, err := mergeTLSCABundles(mesh, req.GetYamlBytes(), req.GetTlsCaBundles())
	if err != nil {
		return nil, auth.NewStatusError(codes.InvalidArgument, "INVALID_CONFIG", err.Error(), nil)
	}
	if len(effectiveYAML) > config.DefaultLimits().MaxConfigBytes {
		return nil, auth.NewStatusError(codes.InvalidArgument, "INVALID_CONFIG", "merged config exceeds max_config_bytes", nil)
	}

	_, _, iYAML, _, err := s.store.GetConfigs()
	if err != nil {
		return nil, err
	}
	var inv *config.Inventory
	if len(iYAML) > 0 {
		inv, _ = config.ParseInventory(iYAML)
	}
	var hp *config.HostPolicy
	if s.hpMgr != nil {
		hp = s.hpMgr.HostPolicy()
	}
	vm, err := config.ValidateMeshWithHostPolicy(mesh, inv, hp, false)
	if err != nil {
		return nil, mapValidationError(err, "INVALID_CONFIG")
	}

	// Enforce 32 MiB 2-generation serialized AgentBundle preflight ceiling.
	meta, _ := s.store.Meta()
	regMap, _ := s.store.ListAgentRegistrations()
	if err := bundle.PreflightSizeCheck(vm, hp, meta, regMap, s.keyMgr); err != nil {
		return nil, mapValidationError(err, "INVALID_CONFIG")
	}

	sum := sha256.Sum256(effectiveYAML)
	contentHash := hex.EncodeToString(sum[:])

	if req.GetDryRun() {
		hash, aerr := s.recordMutationAudit(ctx, "/routesight.v1.ControlPlane/ApplyMeshConfig", req, meta.MutationSeq, "DRY_RUN", map[string]any{
			"dry_run":     true,
			"agent_count": len(vm.AgentPlans),
		})
		if aerr != nil {
			return nil, aerr
		}
		return &v1.ApplyMeshConfigResponse{
			Receipt: &v1.MutationReceipt{
				MutationSeq:      meta.MutationSeq,
				AuditRequestHash: hash,
				Generation:       meta.MeshGen,
			},
			Changed:        true,
			AffectedAgents: uint32(len(vm.AgentPlans)),
			ContentHash:    contentHash,
			Warnings:       vm.DanglingReferences,
		}, nil
	}

	diffSummary := map[string]any{
		"probe_count":    len(mesh.Probes),
		"listener_count": len(mesh.Listeners),
		"test_set_count": len(mesh.TestSets),
		"reason":         req.GetReason(),
	}
	intent := s.buildAuditIntent(ctx, "/routesight.v1.ControlPlane/ApplyMeshConfig", "cp:apply_mesh", req, meta.MeshGen+meta.InventoryGen, diffSummary)
	cmd := cluster.Command{
		Type:            cluster.CmdApplyMesh,
		MeshYAML:        effectiveYAML,
		ExpectedGen:     req.ExpectedGeneration,
		AuditIntent:     intent,
		PruneIntentSeqs: s.takePendingPruneSeqs(),
	}
	res, err := s.cluster.Apply(ctx, cmd)
	if err != nil {
		return nil, auth.NewStatusError(codes.Unavailable, "RAFT_APPLY_FAILED", err.Error(), nil)
	}
	if res.Err != nil {
		if strings.Contains(res.Err.Error(), "generation conflict") {
			return nil, auth.NewStatusError(codes.FailedPrecondition, "GENERATION_CONFLICT", res.Err.Error(), nil)
		}
		return nil, mapValidationError(res.Err, "INVALID_CONFIG")
	}

	// Skip mutation audit emission when apply was a no-op (!res.Changed) (M5).
	var hash string
	if res.Changed {
		diffSummary["generation"] = res.Generation
		var aerr error
		hash, aerr = s.recordMutationAuditWithOptions(ctx, "/routesight.v1.ControlPlane/ApplyMeshConfig", req, res.MutationSeq, res.GenerationBefore, res.Generation, "OK", diffSummary, false)
		if aerr != nil {
			return nil, aerr
		}
	}
	return &v1.ApplyMeshConfigResponse{
		Receipt: &v1.MutationReceipt{
			MutationSeq:      res.MutationSeq,
			AuditRequestHash: hash,
			Generation:       res.Generation,
		},
		Changed:        res.Changed,
		AffectedAgents: uint32(len(vm.AgentPlans)),
		ContentHash:    contentHash,
		Warnings:       vm.DanglingReferences,
	}, nil
}

func (s *Server) GetInventory(_ context.Context, req *v1.GetInventoryRequest) (*v1.GetInventoryResponse, error) {
	if req.GetSource() != "" {
		raw, gen, err := s.store.GetInventorySource(req.GetSource())
		if err != nil {
			return nil, err
		}
		if req.GetIfKnownGeneration() != 0 && req.GetIfKnownGeneration() == gen {
			return &v1.GetInventoryResponse{Unchanged: true, Generation: gen}, nil
		}
		if raw == nil {
			return nil, auth.NewStatusError(codes.NotFound, "SOURCE_NOT_FOUND", fmt.Sprintf("inventory source %q not found", req.GetSource()), nil)
		}
		return &v1.GetInventoryResponse{Generation: gen, YamlBytes: raw}, nil
	}
	_, _, iYAML, iGen, err := s.store.GetConfigs()
	if err != nil {
		return nil, err
	}
	if req.GetIfKnownGeneration() != 0 && req.GetIfKnownGeneration() == iGen {
		return &v1.GetInventoryResponse{Unchanged: true, Generation: iGen}, nil
	}
	return &v1.GetInventoryResponse{Generation: iGen, YamlBytes: iYAML}, nil
}

func (s *Server) ListInventorySources(_ context.Context, _ *v1.ListInventorySourcesRequest) (*v1.ListInventorySourcesResponse, error) {
	srcs, gen, err := s.store.ListInventorySources()
	if err != nil {
		return nil, err
	}
	names := make([]string, 0, len(srcs))
	for k := range srcs {
		names = append(names, k)
	}
	slices.Sort(names)
	out := make([]*v1.InventorySourceSummary, 0, len(names))
	for _, n := range names {
		var cnt uint32
		if inv, err := config.ParseInventory(srcs[n]); err == nil {
			cnt = uint32(len(inv.Agents))
		}
		out = append(out, &v1.InventorySourceSummary{Name: n, AgentCount: cnt})
	}
	return &v1.ListInventorySourcesResponse{Generation: gen, Sources: out}, nil
}

func (s *Server) DiffInventory(ctx context.Context, req *v1.DiffInventoryRequest) (*v1.DiffInventoryResponse, error) {
	_, cancel, release, err := s.acquireDiffSlot(ctx)
	if err != nil {
		return nil, err
	}
	defer cancel()
	defer release()

	if len(req.GetYamlBytes()) > config.DefaultLimits().MaxConfigBytes {
		return nil, auth.NewStatusError(codes.InvalidArgument, "INVALID_INVENTORY", "inventory exceeds max_config_bytes", nil)
	}
	proposed, err := config.ParseInventory(req.GetYamlBytes())
	if err != nil {
		return nil, auth.NewStatusError(codes.InvalidArgument, "INVALID_INVENTORY", err.Error(), nil)
	}
	var curYAML []byte
	var curGen uint64
	if req.GetSource() != "" {
		curYAML, curGen, err = s.store.GetInventorySource(req.GetSource())
	} else {
		_, _, curYAML, curGen, err = s.store.GetConfigs()
	}
	if err != nil {
		return nil, err
	}
	cur := &config.Inventory{Agents: map[string]config.AgentEntry{}}
	if len(curYAML) > 0 {
		if parsed, perr := config.ParseInventory(curYAML); perr == nil {
			cur = parsed
		}
	}
	var added, removed []string
	for k := range proposed.Agents {
		if _, ok := cur.Agents[k]; !ok {
			added = append(added, k)
		}
	}
	for k := range cur.Agents {
		if _, ok := proposed.Agents[k]; !ok {
			removed = append(removed, k)
		}
	}
	slices.Sort(added)
	slices.Sort(removed)
	return &v1.DiffInventoryResponse{
		HasChanges:        string(curYAML) != string(req.GetYamlBytes()),
		CurrentGeneration: curGen,
		UnifiedDiff:       unifiedDiff("current-inventory.yaml", "proposed-inventory.yaml", string(curYAML), string(req.GetYamlBytes())),
		AddedAgents:       added,
		RemovedAgents:     removed,
	}, nil
}

func (s *Server) mergeInventoryWithOverride(source string, override *config.Inventory, deleteSource bool) (*config.Inventory, []byte, error) {
	srcs, _, err := s.store.ListInventorySources()
	if err != nil {
		return nil, nil, err
	}
	merged := &config.Inventory{
		Kind:          config.KindInventory,
		SchemaVersion: 1,
		Agents:        make(map[string]config.AgentEntry),
	}
	owners := make(map[string]string)

	names := make([]string, 0, len(srcs)+1)
	for k := range srcs {
		if k == source {
			continue
		}
		names = append(names, k)
	}
	if !deleteSource && override != nil {
		names = append(names, source)
	}
	slices.Sort(names)

	for _, n := range names {
		var inv *config.Inventory
		if n == source && override != nil {
			inv = override
		} else {
			parsed, err := config.ParseInventory(srcs[n])
			if err != nil {
				return nil, nil, err
			}
			inv = parsed
		}
		for aid, entry := range inv.Agents {
			if prev, dup := owners[aid]; dup {
				return nil, nil, fmt.Errorf("agent %q defined in multiple inventory sources (%q and %q)", aid, prev, n)
			}
			owners[aid] = n
			merged.Agents[aid] = entry
		}
	}
	mergedYAML, err := yaml.Marshal(merged)
	if err != nil {
		return nil, nil, err
	}
	return merged, mergedYAML, nil
}

func (s *Server) ApplyInventory(ctx context.Context, req *v1.ApplyInventoryRequest) (resp *v1.ApplyInventoryResponse, retErr error) {
	start := time.Now()
	defer func() {
		s.cpApplyDurationHist.Observe(time.Since(start).Seconds())
		if retErr != nil {
			s.recordApplyFailureMetric(retErr)
		}
	}()

	if err := s.checkMutable(ctx); err != nil {
		return nil, err
	}
	p, hasP := auth.PrincipalFromContext(ctx)
	isAdmin := !hasP || p.Role == auth.RoleAdmin || p.Role == auth.RoleHostAdmin
	if hasP && p.Role == auth.RoleInventory {
		relRate, ok, _ := s.invRateLim.Acquire(p.Identity)
		if !ok {
			return nil, auth.NewStatusError(codes.ResourceExhausted, "RATE_LIMITED",
				"inventory:apply rate limit or max 1 in-flight limit exceeded for principal", nil)
		}
		defer relRate()
	}

	relQ, qerr := s.applyQ.Acquire(ctx, isAdmin)
	if qerr != nil {
		return nil, auth.NewStatusError(codes.Unavailable, "APPLY_QUEUE_TIMEOUT",
			"timed out waiting in leader apply queue", nil)
	}
	defer relQ()

	if len(req.GetYamlBytes()) > config.DefaultLimits().MaxConfigBytes {
		return nil, auth.NewStatusError(codes.InvalidArgument, "INVALID_INVENTORY", "inventory exceeds max_config_bytes", nil)
	}
	source := req.GetSource()
	if source == "" {
		source = "default"
	}
	if err := config.ValidateIdentifier("inventory.source", source); err != nil {
		return nil, auth.NewStatusError(codes.InvalidArgument, "INVALID_INVENTORY", err.Error(), nil)
	}
	if hasP {
		if err := auth.CheckInventorySourceOwner(p, source); err != nil {
			_ = s.auditLog.LogAccess(ctx, audit.Record{
				RPC:       "/routesight.v1.ControlPlane/ApplyInventory",
				Principal: p.Identity,
				Role:      string(p.Role),
				AuthType:  p.AuthType,
				Listener:  p.Listener,
				Allowed:   false,
				Outcome:   "SOURCE_NOT_OWNED",
			})
			return nil, err
		}
	}

	srcInv, err := config.ParseInventory(req.GetYamlBytes())
	if err != nil {
		return nil, auth.NewStatusError(codes.InvalidArgument, "INVALID_INVENTORY", err.Error(), nil)
	}
	mergedInv, mergedYAML, err := s.mergeInventoryWithOverride(source, srcInv, false)
	if err != nil {
		return nil, auth.NewStatusError(codes.InvalidArgument, "INVALID_INVENTORY", err.Error(), nil)
	}

	var warnings []string
	mYAML, _, _, _, err := s.store.GetConfigs()
	if err != nil {
		return nil, err
	}
	var hp *config.HostPolicy
	if s.hpMgr != nil {
		hp = s.hpMgr.HostPolicy()
	}
	if len(mYAML) > 0 {
		if mesh, err := config.ParseMeshConfig(mYAML); err == nil {
			vm, verr := config.ValidateMeshWithHostPolicy(mesh, mergedInv, hp, true)
			if verr != nil {
				return nil, mapValidationError(verr, "MESH_VALIDATION_FAILED")
			}
			meta, _ := s.store.Meta()
			regMap, _ := s.store.ListAgentRegistrations()
			if perr := bundle.PreflightSizeCheck(vm, hp, meta, regMap, s.keyMgr); perr != nil {
				return nil, mapValidationError(perr, "MESH_VALIDATION_FAILED")
			}
			warnings = vm.DanglingReferences
		}
	}

	sum := sha256.Sum256(req.GetYamlBytes())
	contentHash := hex.EncodeToString(sum[:])

	meta, _ := s.store.Meta()
	if req.GetDryRun() {
		hash, aerr := s.recordMutationAudit(ctx, "/routesight.v1.ControlPlane/ApplyInventory", req, meta.MutationSeq, "DRY_RUN", map[string]any{
			"dry_run":     true,
			"agent_count": len(mergedInv.Agents),
		})
		if aerr != nil {
			return nil, aerr
		}
		return &v1.ApplyInventoryResponse{
			Receipt:     &v1.MutationReceipt{MutationSeq: meta.MutationSeq, AuditRequestHash: hash, Generation: meta.InventoryGen},
			Changed:     true,
			AgentCount:  uint32(len(mergedInv.Agents)),
			Warnings:    warnings,
			ContentHash: contentHash,
		}, nil
	}

	diffSummary := map[string]any{
		"source":      source,
		"agent_count": len(mergedInv.Agents),
		"reason":      req.GetReason(),
	}
	intent := s.buildAuditIntent(ctx, "/routesight.v1.ControlPlane/ApplyInventory", "cp:apply_inventory", req, meta.MeshGen+meta.InventoryGen, diffSummary)
	res, err := s.cluster.Apply(ctx, cluster.Command{
		Type:            cluster.CmdApplyInventory,
		Source:          source,
		SourceYAML:      req.GetYamlBytes(),
		InventoryYAML:   mergedYAML,
		ExpectedGen:     req.ExpectedGeneration,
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
		return nil, mapValidationError(res.Err, "INVALID_INVENTORY")
	}

	var hash string
	if res.Changed {
		diffSummary["generation"] = res.Generation
		var aerr error
		hash, aerr = s.recordMutationAuditWithOptions(ctx, "/routesight.v1.ControlPlane/ApplyInventory", req, res.MutationSeq, res.GenerationBefore, res.Generation, "OK", diffSummary, false)
		if aerr != nil {
			return nil, aerr
		}
	}
	return &v1.ApplyInventoryResponse{
		Receipt:     &v1.MutationReceipt{MutationSeq: res.MutationSeq, AuditRequestHash: hash, Generation: res.Generation},
		Changed:     res.Changed,
		AgentCount:  uint32(len(mergedInv.Agents)),
		Warnings:    warnings,
		ContentHash: contentHash,
	}, nil
}

func (s *Server) DeleteInventorySource(ctx context.Context, req *v1.DeleteInventorySourceRequest) (resp *v1.DeleteInventorySourceResponse, retErr error) {
	start := time.Now()
	defer func() {
		s.cpApplyDurationHist.Observe(time.Since(start).Seconds())
		if retErr != nil {
			s.recordApplyFailureMetric(retErr)
		}
	}()

	if err := s.checkMutable(ctx); err != nil {
		return nil, err
	}
	p, hasP := auth.PrincipalFromContext(ctx)
	isAdmin := !hasP || p.Role == auth.RoleAdmin || p.Role == auth.RoleHostAdmin
	relQ, qerr := s.applyQ.Acquire(ctx, isAdmin)
	if qerr != nil {
		return nil, auth.NewStatusError(codes.Unavailable, "APPLY_QUEUE_TIMEOUT", "timed out waiting in leader apply queue", nil)
	}
	defer relQ()

	source := req.GetSource()
	if source == "" {
		return nil, auth.NewStatusError(codes.InvalidArgument, "INVALID_ARGUMENT", "source is required", nil)
	}
	if hasP {
		if err := auth.CheckInventorySourceOwner(p, source); err != nil {
			_ = s.auditLog.LogAccess(ctx, audit.Record{
				RPC:       "/routesight.v1.ControlPlane/DeleteInventorySource",
				Principal: p.Identity,
				Role:      string(p.Role),
				AuthType:  p.AuthType,
				Listener:  p.Listener,
				Allowed:   false,
				Outcome:   "SOURCE_NOT_OWNED",
			})
			return nil, err
		}
	}
	mergedInv, mergedYAML, err := s.mergeInventoryWithOverride(source, nil, true)
	if err != nil {
		return nil, err
	}
	var warnings []string
	var hp *config.HostPolicy
	if s.hpMgr != nil {
		hp = s.hpMgr.HostPolicy()
	}
	if mYAML, _, _, _, err := s.store.GetConfigs(); err == nil && len(mYAML) > 0 {
		if mesh, err := config.ParseMeshConfig(mYAML); err == nil {
			if vm, verr := config.ValidateMeshWithHostPolicy(mesh, mergedInv, hp, true); verr == nil {
				warnings = vm.DanglingReferences
			}
		}
	}
	meta, _ := s.store.Meta()
	diffSummary := map[string]any{"source": source, "reason": req.GetReason()}
	intent := s.buildAuditIntent(ctx, "/routesight.v1.ControlPlane/DeleteInventorySource", "cp:delete_inventory_source", req, meta.MeshGen+meta.InventoryGen, diffSummary)
	res, err := s.cluster.Apply(ctx, cluster.Command{
		Type:            cluster.CmdDeleteInvSource,
		Source:          source,
		InventoryYAML:   mergedYAML,
		ExpectedGen:     req.ExpectedGeneration,
		AuditIntent:     intent,
		PruneIntentSeqs: s.takePendingPruneSeqs(),
	})
	if err != nil {
		return nil, auth.NewStatusError(codes.Unavailable, "RAFT_APPLY_FAILED", err.Error(), nil)
	}
	if res.Err != nil {
		return nil, auth.NewStatusError(codes.FailedPrecondition, "GENERATION_CONFLICT", res.Err.Error(), nil)
	}
	var hash string
	if res.Changed {
		diffSummary["generation"] = res.Generation
		var aerr error
		hash, aerr = s.recordMutationAuditWithOptions(ctx, "/routesight.v1.ControlPlane/DeleteInventorySource", req, res.MutationSeq, res.GenerationBefore, res.Generation, "OK", diffSummary, false)
		if aerr != nil {
			return nil, aerr
		}
	}
	return &v1.DeleteInventorySourceResponse{
		Receipt:  &v1.MutationReceipt{MutationSeq: res.MutationSeq, AuditRequestHash: hash, Generation: res.Generation},
		Deleted:  res.Changed,
		Warnings: warnings,
	}, nil
}

func (s *Server) DeleteInventoryAgent(ctx context.Context, req *v1.DeleteInventoryAgentRequest) (resp *v1.DeleteInventoryAgentResponse, retErr error) {
	start := time.Now()
	defer func() {
		s.cpApplyDurationHist.Observe(time.Since(start).Seconds())
		if retErr != nil {
			s.recordApplyFailureMetric(retErr)
		}
	}()

	if err := s.checkMutable(ctx); err != nil {
		return nil, err
	}
	p, hasP := auth.PrincipalFromContext(ctx)
	isAdmin := !hasP || p.Role == auth.RoleAdmin || p.Role == auth.RoleHostAdmin
	relQ, qerr := s.applyQ.Acquire(ctx, isAdmin)
	if qerr != nil {
		return nil, auth.NewStatusError(codes.Unavailable, "APPLY_QUEUE_TIMEOUT", "timed out waiting in leader apply queue", nil)
	}
	defer relQ()

	source := req.GetSource()
	if source == "" {
		source = "default"
	}
	if hasP {
		if err := auth.CheckInventorySourceOwner(p, source); err != nil {
			_ = s.auditLog.LogAccess(ctx, audit.Record{
				RPC:       "/routesight.v1.ControlPlane/DeleteInventoryAgent",
				Principal: p.Identity,
				Role:      string(p.Role),
				AuthType:  p.AuthType,
				Listener:  p.Listener,
				Allowed:   false,
				Outcome:   "SOURCE_NOT_OWNED",
			})
			return nil, err
		}
	}
	srcYAML, _, err := s.store.GetInventorySource(source)
	if err != nil {
		return nil, err
	}
	if len(srcYAML) == 0 {
		return nil, auth.NewStatusError(codes.NotFound, "AGENT_NOT_FOUND", fmt.Sprintf("inventory source %q not found", source), nil)
	}
	srcInv, err := config.ParseInventory(srcYAML)
	if err != nil {
		return nil, err
	}
	if _, ok := srcInv.Agents[req.GetAgentId()]; !ok {
		return nil, auth.NewStatusError(codes.NotFound, "AGENT_NOT_FOUND", fmt.Sprintf("agent %q not in inventory source %q", req.GetAgentId(), source), nil)
	}
	delete(srcInv.Agents, req.GetAgentId())
	newSrcYAML, err := yaml.Marshal(srcInv)
	if err != nil {
		return nil, err
	}
	mergedInv, mergedYAML, err := s.mergeInventoryWithOverride(source, srcInv, false)
	if err != nil {
		return nil, err
	}

	var warnings []string
	var hp *config.HostPolicy
	if s.hpMgr != nil {
		hp = s.hpMgr.HostPolicy()
	}
	mYAML, _, _, _, err := s.store.GetConfigs()
	if err == nil && len(mYAML) > 0 {
		if mesh, err := config.ParseMeshConfig(mYAML); err == nil {
			vm, verr := config.ValidateMeshWithHostPolicy(mesh, mergedInv, hp, true)
			if verr != nil {
				return nil, mapValidationError(verr, "REFERENCED_BY_MESH")
			}
			warnings = vm.DanglingReferences
		}
	}

	meta, _ := s.store.Meta()
	diffSummary := map[string]any{"agent_id": req.GetAgentId(), "source": source, "reason": req.GetReason()}
	intent := s.buildAuditIntent(ctx, "/routesight.v1.ControlPlane/DeleteInventoryAgent", "cp:delete_agent", req, meta.MeshGen+meta.InventoryGen, diffSummary)
	res, err := s.cluster.Apply(ctx, cluster.Command{
		Type:            cluster.CmdDeleteAgent,
		Source:          source,
		SourceYAML:      newSrcYAML,
		AgentID:         req.GetAgentId(),
		InventoryYAML:   mergedYAML,
		ExpectedGen:     req.ExpectedGeneration,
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
		var capErr *config.CapacityError
		if errors.As(res.Err, &capErr) {
			return nil, newCapacityStatusError(res.Err)
		}
		return nil, auth.NewStatusError(codes.NotFound, "AGENT_NOT_FOUND", res.Err.Error(), nil)
	}
	diffSummary["generation"] = res.Generation
	hash, aerr := s.recordMutationAuditWithOptions(ctx, "/routesight.v1.ControlPlane/DeleteInventoryAgent", req, res.MutationSeq, res.GenerationBefore, res.Generation, "OK", diffSummary, false)
	if aerr != nil {
		return nil, aerr
	}
	return &v1.DeleteInventoryAgentResponse{
		Receipt:  &v1.MutationReceipt{MutationSeq: res.MutationSeq, AuditRequestHash: hash, Generation: res.Generation},
		Deleted:  true,
		Warnings: warnings,
	}, nil
}

func (s *Server) ListAgents(_ context.Context, req *v1.ListAgentsRequest) (*v1.ListAgentsResponse, error) {
	vm, meta, err := s.loadValidatedMesh()
	if err != nil {
		return nil, err
	}
	if req.GetIfKnownGeneration() != 0 && req.GetIfKnownGeneration() == meta.InventoryGen {
		return &v1.ListAgentsResponse{Unchanged: true, Generation: meta.InventoryGen}, nil
	}
	regMap, err := s.store.ListAgentRegistrations()
	if err != nil {
		return nil, err
	}
	rtMap := s.snapshotAgentRuntime()
	_, _, iYAML, _, _ := s.store.GetConfigs()
	var inv *config.Inventory
	if len(iYAML) > 0 {
		inv, _ = config.ParseInventory(iYAML)
	}

	ids := make([]string, 0, len(regMap))
	for aid := range regMap {
		if req.GetPageToken() != "" && aid <= req.GetPageToken() {
			continue
		}
		ids = append(ids, aid)
	}
	slices.Sort(ids)

	pageSize := int(req.GetPageSize())
	if pageSize <= 0 || pageSize > 500 {
		pageSize = 100
	}
	var nextToken string
	if len(ids) > pageSize {
		nextToken = ids[pageSize-1]
		ids = ids[:pageSize]
	}

	summaries := make([]*v1.AgentSummary, 0, len(ids))
	for _, aid := range ids {
		reg := regMap[aid]
		sum := &v1.AgentSummary{
			AgentId:              aid,
			SenderAgentId:        reg.SenderAgentID,
			KeyEpoch:             reg.KeyEpoch,
			LastSeenVersionToken: rtMap[aid].LastSeenVersionToken,
		}
		if inv != nil {
			if ent, ok := inv.Agents[aid]; ok {
				sum.Labels = ent.Labels
				sum.Disabled = ent.Disabled != nil && bool(*ent.Disabled)
			}
		}
		if vm != nil {
			if plan, ok := vm.AgentPlans[aid]; ok {
				sum.ProbeCount = uint32(len(plan.Instances))
				sum.ListenerCount = uint32(len(plan.Listeners))
			}
		}
		summaries = append(summaries, sum)
	}
	return &v1.ListAgentsResponse{
		Generation:    meta.InventoryGen,
		Agents:        summaries,
		NextPageToken: nextToken,
	}, nil
}

func (s *Server) GetAgentBundle(_ context.Context, req *v1.GetAgentBundleRequest) (*v1.GetAgentBundleResponse, error) {
	vm, meta, err := s.loadValidatedMesh()
	if err != nil {
		return nil, err
	}
	regMap, err := s.store.ListAgentRegistrations()
	if err != nil {
		return nil, err
	}
	var hp *config.HostPolicy
	if s.hpMgr != nil {
		hp = s.hpMgr.HostPolicy()
	}
	b, err := bundle.Render(bundle.RenderInput{
		AgentID:    req.GetAgentId(),
		Validated:  vm,
		HostPolicy: hp,
		Meta:       meta,
		RegMap:     regMap,
		KeyMgr:     s.keyMgr,
		RedactKeys: true,
	})
	if err != nil {
		return nil, auth.NewStatusError(codes.NotFound, "BUNDLE_ERROR", err.Error(), nil)
	}
	return &v1.GetAgentBundleResponse{Bundle: b}, nil
}

func (s *Server) GetStatus(_ context.Context, _ *v1.GetStatusRequest) (*v1.GetStatusResponse, error) {
	sv := s.cluster.Status()
	meta, _ := s.store.Meta()
	regs, _ := s.store.ListAgentRegistrations()
	_, hpSerial, _ := s.hpMgr.Snapshot()
	var dangling []string
	if vm, _, err := s.loadValidatedMesh(); err == nil && vm != nil {
		dangling = vm.DanglingReferences
	}
	return &v1.GetStatusResponse{
		NodeId:              sv.NodeID,
		RaftState:           sv.RaftState,
		LeaderId:            sv.LeaderID,
		LeaderAddress:       sv.LeaderAddress,
		Serving:             s.health.Serving(),
		SafeMode:            s.health.InSafeMode(),
		SafeModeReasons:     s.health.SafeModeReasons(),
		MeshGeneration:      meta.MeshGen,
		InventoryGeneration: meta.InventoryGen,
		PskGeneration:       meta.PSKGen,
		HostPolicySerial:    hpSerial,
		AppliedIndex:        sv.AppliedIndex,
		FeatureLevel:        meta.FeatureLevel,
		RegisteredAgents:    uint32(len(regs)),
		DanglingReferences:  dangling,
	}, nil
}

func (s *Server) ExplainEgress(_ context.Context, req *v1.ExplainEgressRequest) (*v1.ExplainEgressResponse, error) {
	addr, err := config.ParseStrictIP(req.GetAddress())
	if err != nil {
		return &v1.ExplainEgressResponse{
			Decision: &v1.EgressRuleDecision{
				Allowed: false,
				Layer:   0,
				Rule:    "invalid_or_zoned",
				Reason:  err.Error(),
			},
		}, nil
	}
	vm, _, err := s.loadValidatedMesh()
	if err != nil {
		return nil, err
	}
	var hp *config.HostPolicy
	if s.hpMgr != nil {
		hp = s.hpMgr.HostPolicy()
	}
	var ev *config.EgressEvaluator
	if vm != nil && vm.Egress != nil {
		ev = vm.Egress
	} else {
		ev, _ = config.NewEgressEvaluatorWithBounds(config.EgressPolicy{}, egressBoundsFromHostPolicy(hp), nil)
	}
	var allowEgress []string
	if req.GetProbeName() != "" && vm != nil && vm.Mesh != nil {
		if pdef, ok := vm.Mesh.Probes[req.GetProbeName()]; ok {
			allowEgress = pdef.AllowEgress
		}
	}
	dec := ev.ExplainForProbe(addr, allowEgress)
	return &v1.ExplainEgressResponse{
		Decision: &v1.EgressRuleDecision{
			Allowed:       dec.Allowed,
			Layer:         uint32(dec.Layer),
			Rule:          dec.Rule,
			MatchedPrefix: dec.MatchedPrefix,
			EmbeddedIpv4:  dec.EmbeddedIPv4,
			Reason:        dec.Reason,
		},
	}, nil
}

// GetHostPolicy returns the current HostPolicy (moved to ControlPlane so
// operators can inspect policy without HostAdmin privileges; C2).
func (s *Server) GetHostPolicy(_ context.Context, _ *v1.GetHostPolicyRequest) (*v1.GetHostPolicyResponse, error) {
	raw, serial, sum := s.hpMgr.Snapshot()
	return &v1.GetHostPolicyResponse{
		Serial:     serial,
		Sha256:     sum,
		YamlBytes:  raw,
		Generation: s.hpMgr.Generation(),
	}, nil
}

// DiffHostPolicy previews a proposed HostPolicy against current state,
// classifying serial_status and listing applied mesh objects exceeding new ceilings.
func (s *Server) DiffHostPolicy(ctx context.Context, req *v1.DiffHostPolicyRequest) (*v1.DiffHostPolicyResponse, error) {
	_, cancel, release, err := s.acquireDiffSlot(ctx)
	if err != nil {
		return nil, err
	}
	defer cancel()
	defer release()

	curRaw, curSerial, _ := s.hpMgr.Snapshot()
	curGen := s.hpMgr.Generation()

	proposed, err := config.ParseHostPolicy(req.GetYamlBytes())
	if err != nil {
		return nil, auth.NewStatusError(codes.InvalidArgument, "INVALID_HOST_POLICY", err.Error(), nil)
	}
	if err := config.ValidateHostPolicy(proposed); err != nil {
		return nil, auth.NewStatusError(codes.InvalidArgument, "INVALID_HOST_POLICY", err.Error(), nil)
	}

	hasChanges := string(curRaw) != string(req.GetYamlBytes())
	var serialStatus string
	switch {
	case curSerial == 0 || proposed.Serial > curSerial:
		serialStatus = "higher"
	case proposed.Serial == curSerial && !hasChanges:
		serialStatus = "current"
	case proposed.Serial == curSerial && hasChanges:
		serialStatus = "conflict"
	default:
		serialStatus = "stale"
	}

	var exceeded []string
	mYAML, _, iYAML, _, _ := s.store.GetConfigs()
	if len(mYAML) > 0 {
		if mesh, merr := config.ParseMeshConfig(mYAML); merr == nil {
			var inv *config.Inventory
			if len(iYAML) > 0 {
				inv, _ = config.ParseInventory(iYAML)
			}
			if _, verr := config.ValidateMeshWithHostPolicy(mesh, inv, proposed, true); verr != nil {
				exceeded = append(exceeded, verr.Error())
			}
		}
	}

	return &v1.DiffHostPolicyResponse{
		HasChanges:             hasChanges,
		CurrentGeneration:      curGen,
		StoredSerial:           curSerial,
		SerialStatus:           serialStatus,
		UnifiedDiff:            unifiedDiff("current-host-policy.yaml", "proposed-host-policy.yaml", string(curRaw), string(req.GetYamlBytes())),
		ExceededAppliedObjects: exceeded,
	}, nil
}

// RegisterAdhocProbe resolves and authorizes a CP-attached ad-hoc probe run
// (Decision 12; design.md §Ad-hoc probing). Refuses auth: hmac targets (exit 66).
func (s *Server) RegisterAdhocProbe(ctx context.Context, req *v1.RegisterAdhocProbeRequest) (*v1.RegisterAdhocProbeResponse, error) {
	if s.health.InSafeMode() {
		return nil, auth.NewStatusError(codes.FailedPrecondition, "SAFE_MODE",
			"control plane is in safe mode", s.health.SafeModeReasons())
	}
	vm, meta, err := s.loadValidatedMesh()
	if err != nil {
		return nil, err
	}
	var hp *config.HostPolicy
	if s.hpMgr != nil {
		hp = s.hpMgr.HostPolicy()
	}

	var resolvedAddr string
	resolvedPort := req.GetTargetPort()
	var listenerName string
	listenerAuth := v1.AuthMode_AUTH_MODE_NONE
	var tlsCAPEM []byte
	var tlsServerName string

	if req.GetTargetAgent() != "" {
		if vm == nil || vm.Inventory == nil {
			return nil, auth.NewStatusError(codes.NotFound, "AGENT_NOT_FOUND", "no inventory loaded", nil)
		}
		ag, ok := vm.Inventory.Agents[req.GetTargetAgent()]
		if !ok {
			return nil, auth.NewStatusError(codes.NotFound, "AGENT_NOT_FOUND",
				fmt.Sprintf("agent %q not found in inventory", req.GetTargetAgent()), nil)
		}
		plan := vm.AgentPlans[req.GetTargetAgent()]
		wantProto := adhocProtocolForProbe(req.GetProbeType())
		for _, l := range plan.Listeners {
			if wantProto != "" && l.Def.Protocol != wantProto {
				continue
			}
			listenerName = l.Name
			if l.Def.Auth == "hmac" {
				return nil, auth.NewStatusError(codes.FailedPrecondition, "HMAC_ADHOC_FORBIDDEN",
					fmt.Sprintf("listener %q on agent %q requires auth: hmac; ad-hoc CLI probes cannot use HMAC", l.Name, req.GetTargetAgent()), nil)
			}
			listenerAuth = v1.AuthMode_AUTH_MODE_NONE
			if ep, ok := ag.AdvertisedEndpoints[l.Name]; ok {
				resolvedAddr = ep.Address
				if resolvedPort == 0 && ep.Port > 0 {
					resolvedPort = uint32(ep.Port)
				}
			}
			if resolvedPort == 0 {
				resolvedPort = uint32(l.Def.Port)
			}
			break
		}
		if resolvedAddr == "" {
			for _, ep := range ag.AdvertisedEndpoints {
				resolvedAddr = ep.Address
				if resolvedPort == 0 && ep.Port > 0 {
					resolvedPort = uint32(ep.Port)
				}
				break
			}
		}
		if resolvedAddr == "" {
			return nil, auth.NewStatusError(codes.FailedPrecondition, "NO_ENDPOINT",
				fmt.Sprintf("agent %q has no advertised endpoint for probe type %q", req.GetTargetAgent(), req.GetProbeType()), nil)
		}
	} else if req.GetTargetHost() != "" {
		resolvedAddr = req.GetTargetHost()
	} else {
		return nil, auth.NewStatusError(codes.InvalidArgument, "INVALID_ARGUMENT", "target_agent or target_host is required", nil)
	}

	// Enforce egress policy when target is an IP literal.
	if ip, perr := config.ParseStrictIP(resolvedAddr); perr == nil {
		var ev *config.EgressEvaluator
		if vm != nil && vm.Egress != nil {
			ev = vm.Egress
		} else {
			ev, _ = config.NewEgressEvaluatorWithBounds(config.EgressPolicy{}, egressBoundsFromHostPolicy(hp), nil)
		}
		if dec := ev.Explain(ip); !dec.Allowed {
			return nil, auth.NewStatusError(codes.FailedPrecondition, "EGRESS_DENIED",
				fmt.Sprintf("target %s denied by egress policy (%s): %s", resolvedAddr, dec.Rule, dec.Reason), nil)
		}
	}

	if req.GetTlsOption() != "" {
		if vm == nil || vm.Mesh == nil {
			return nil, auth.NewStatusError(codes.NotFound, "TLS_OPTION_NOT_FOUND", "no mesh config loaded", nil)
		}
		opt, ok := vm.Mesh.TLSOptions[req.GetTlsOption()]
		if !ok {
			return nil, auth.NewStatusError(codes.NotFound, "TLS_OPTION_NOT_FOUND",
				fmt.Sprintf("tls_option %q not found in mesh config", req.GetTlsOption()), nil)
		}
		if opt.CABundlePEM != "" {
			tlsCAPEM = []byte(opt.CABundlePEM)
		}
		tlsServerName = opt.ServerName
	}

	hash, aerr := s.recordMutationAudit(ctx, "/routesight.v1.ControlPlane/RegisterAdhocProbe", req, meta.MutationSeq, "OK", map[string]any{
		"probe_type":   req.GetProbeType(),
		"target_agent": req.GetTargetAgent(),
		"target_host":  resolvedAddr,
		"reason":       req.GetReason(),
	})
	if aerr != nil {
		return nil, aerr
	}
	return &v1.RegisterAdhocProbeResponse{
		Receipt:         &v1.MutationReceipt{MutationSeq: meta.MutationSeq, AuditRequestHash: hash},
		ResolvedAddress: resolvedAddr,
		ResolvedPort:    resolvedPort,
		ListenerName:    listenerName,
		ListenerAuth:    listenerAuth,
		TlsCaPem:        tlsCAPEM,
		TlsServerName:   tlsServerName,
	}, nil
}

func adhocProtocolForProbe(probeType string) string {
	switch probeType {
	case "udp_twoway", "udp":
		return "udp"
	case "tcp":
		return "tcp"
	default:
		return ""
	}
}

// InspectAddressSets returns each agent's configured agent_allowlist entries
// alongside currently resolved IPs and any unresolved hostnames from the warm cache.
func (s *Server) InspectAddressSets(ctx context.Context, req *v1.InspectAddressSetsRequest) (*v1.InspectAddressSetsResponse, error) {
	_, _, iYAML, _, err := s.store.GetConfigs()
	if err != nil {
		return nil, err
	}
	if len(iYAML) == 0 {
		return &v1.InspectAddressSetsResponse{}, nil
	}
	inv, err := config.ParseInventory(iYAML)
	if err != nil {
		return nil, err
	}
	ids := make([]string, 0, len(inv.Agents))
	for aid := range inv.Agents {
		if req.GetAgentFilter() != "" && aid != req.GetAgentFilter() {
			continue
		}
		ids = append(ids, aid)
	}
	slices.Sort(ids)

	out := make([]*v1.AgentAllowlistEntryView, 0, len(ids))
	for _, aid := range ids {
		entry := inv.Agents[aid]
		view := &v1.AgentAllowlistEntryView{
			AgentId:           aid,
			ConfiguredEntries: append([]string(nil), entry.AgentAllowlist...),
		}
		for _, item := range entry.AgentAllowlist {
			if ip, perr := netip.ParseAddr(item); perr == nil {
				view.ResolvedIps = append(view.ResolvedIps, ip.Unmap().String())
				continue
			}
			if pfx, perr := netip.ParsePrefix(item); perr == nil {
				view.ResolvedIps = append(view.ResolvedIps, pfx.String())
				continue
			}
			rctx, cancel := context.WithTimeout(ctx, 2*time.Second)
			addrs := s.lookupAllowlistHost(rctx, item)
			cancel()
			if len(addrs) == 0 {
				view.UnresolvedEntries = append(view.UnresolvedEntries, item)
				continue
			}
			for _, a := range addrs {
				view.ResolvedIps = append(view.ResolvedIps, a.Unmap().String())
			}
		}
		out = append(out, view)
	}
	return &v1.InspectAddressSetsResponse{Agents: out}, nil
}

func (s *Server) recordApplyFailureMetric(err error) {
	st, ok := status.FromError(err)
	if !ok {
		s.cpApplyFailuresTotal.WithLabelValues("internal").Inc()
		return
	}
	switch st.Code() {
	case codes.InvalidArgument:
		s.cpApplyFailuresTotal.WithLabelValues("validation").Inc()
	case codes.FailedPrecondition:
		s.cpApplyFailuresTotal.WithLabelValues("precondition").Inc()
	case codes.Unauthenticated:
		s.cpApplyFailuresTotal.WithLabelValues("authn").Inc()
	case codes.PermissionDenied:
		s.cpApplyFailuresTotal.WithLabelValues("authz_denied").Inc()
	case codes.ResourceExhausted:
		s.cpApplyFailuresTotal.WithLabelValues("rate_limited").Inc()
	case codes.Unavailable:
		if strings.Contains(st.Message(), "apply queue") {
			s.cpApplyFailuresTotal.WithLabelValues("queue_timeout").Inc()
		} else {
			s.cpApplyFailuresTotal.WithLabelValues("unavailable").Inc()
		}
	default:
		s.cpApplyFailuresTotal.WithLabelValues("internal").Inc()
	}
}
