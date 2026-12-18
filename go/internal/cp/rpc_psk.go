package cp

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/jacobcase/routesight/go/internal/auth"
	"github.com/jacobcase/routesight/go/internal/cp/cluster"
	"github.com/jacobcase/routesight/go/internal/cp/store"
	v1 "github.com/jacobcase/routesight/go/internal/proto/v1"
	"google.golang.org/grpc/codes"
)

// =============================================================================
// PSKService RPCs (time-windowed PSK lifecycle, serialized under s.pskMu; C11)
// =============================================================================

func pskToProto(r store.EncryptedPSK, now time.Time) *v1.PSKMetadata {
	meta := &v1.PSKMetadata{
		KeyId:             r.KeyID,
		Fingerprint:       r.Fingerprint,
		State:             r.EffectiveStatus(now),
		CreatedGeneration: r.CreatedGeneration,
		PskName:           r.PSKName,
		Generation:        r.Generation,
		Revoked:           r.Revoked,
		Emergency:         r.Emergency,
		Reason:            r.Reason,
		IdempotencyToken:  r.IdempotencyToken,
	}
	if meta.PskName == "" {
		meta.PskName = "default"
	}
	if meta.Generation == 0 {
		meta.Generation = r.CreatedGeneration
	}
	if r.ValidFromNS > 0 {
		meta.ValidFrom = time.Unix(0, r.ValidFromNS).UTC().Format(time.RFC3339Nano)
	}
	if r.ExpiresAtNS > 0 {
		meta.ExpiresAt = time.Unix(0, r.ExpiresAtNS).UTC().Format(time.RFC3339Nano)
	}
	return meta
}

func (s *Server) ListPSKs(_ context.Context, req *v1.ListPSKsRequest) (*v1.ListPSKsResponse, error) {
	recs, gen, err := s.store.ListPSKs()
	if err != nil {
		return nil, err
	}
	if req.GetIfKnownGeneration() != 0 && req.GetIfKnownGeneration() == gen {
		return &v1.ListPSKsResponse{Unchanged: true, PskGeneration: gen}, nil
	}
	now := time.Now()
	out := make([]*v1.PSKMetadata, 0, len(recs))
	for _, r := range recs {
		out = append(out, pskToProto(r, now))
	}
	return &v1.ListPSKsResponse{PskGeneration: gen, Keys: out}, nil
}

func (s *Server) overlapAndDriftDurations() (overlap, driftGrace time.Duration) {
	overlap = 15 * time.Minute
	driftGrace = 60 * time.Second
	if vm, _, err := s.loadValidatedMesh(); err == nil && vm != nil && vm.Mesh != nil {
		if vm.Mesh.OverlapWindow.Duration > 0 {
			overlap = vm.Mesh.OverlapWindow.Duration
		}
		if vm.Mesh.InboundDriftGrace.Duration > 0 {
			driftGrace = vm.Mesh.InboundDriftGrace.Duration
		}
	}
	return overlap, driftGrace
}

func (s *Server) RotatePSK(ctx context.Context, req *v1.RotatePSKRequest) (*v1.RotatePSKResponse, error) {
	if err := s.checkMutable(ctx); err != nil {
		return nil, err
	}
	// Serialize PSK rotations to prevent concurrent meta.NextPSKID TOCTOU (C11).
	s.pskMu.Lock()
	defer s.pskMu.Unlock()

	meta, err := s.store.Meta()
	if err != nil {
		return nil, err
	}
	pskName := req.GetPskName()
	if pskName == "" {
		pskName = "default"
	}
	enc, err := s.keyMgr.GenerateEncryptedPSK(meta.NextPSKID, meta.ClusterEpoch, meta.PSKGen+1)
	if err != nil {
		return nil, auth.NewStatusError(codes.Internal, "PSK_GEN_FAILED", err.Error(), nil)
	}
	enc.PSKName = pskName
	enc.Emergency = req.GetEmergency()
	enc.Reason = req.GetReason()
	enc.IdempotencyToken = req.GetIdempotencyToken()

	overlap, driftGrace := s.overlapAndDriftDurations()
	diffSummary := map[string]any{
		"psk_name":        pskName,
		"key_id":          enc.KeyID,
		"psk_fingerprint": enc.Fingerprint,
		"emergency":       enc.Emergency,
		"reason":          req.GetReason(),
	}
	intent := s.buildAuditIntent(ctx, "/routesight.v1.PSKService/RotatePSK", "cp:rotate_psk", req, meta.PSKGen, diffSummary)

	res, err := s.cluster.Apply(ctx, cluster.Command{
		Type:            cluster.CmdRotatePSK,
		NewPSK:          &enc,
		ExpectedGen:     req.ExpectedGeneration,
		OverlapWindowNS: int64(overlap),
		MaxDriftGraceNS: int64(driftGrace),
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
		return nil, auth.NewStatusError(codes.FailedPrecondition, "ROTATE_FAILED", res.Err.Error(), nil)
	}
	committedPSK := res.PSK
	if committedPSK.KeyID == 0 {
		committedPSK = enc
	}

	var hash string
	if res.Changed {
		diffSummary["generation"] = res.Generation
		diffSummary["key_id"] = committedPSK.KeyID
		diffSummary["psk_fingerprint"] = committedPSK.Fingerprint
		var aerr error
		hash, aerr = s.recordMutationAuditWithOptions(ctx, "/routesight.v1.PSKService/RotatePSK", req, res.MutationSeq, res.GenerationBefore, res.Generation, "OK", diffSummary, false)
		if aerr != nil {
			return nil, aerr
		}
	}
	return &v1.RotatePSKResponse{
		Receipt:    &v1.MutationReceipt{MutationSeq: res.MutationSeq, AuditRequestHash: hash, Generation: res.Generation},
		NewPrimary: pskToProto(committedPSK, time.Now()),
	}, nil
}

func (s *Server) EmergencyRevokePSK(ctx context.Context, req *v1.EmergencyRevokePSKRequest) (*v1.EmergencyRevokePSKResponse, error) {
	if err := s.checkMutable(ctx); err != nil {
		return nil, err
	}
	s.pskMu.Lock()
	defer s.pskMu.Unlock()

	meta, err := s.store.Meta()
	if err != nil {
		return nil, err
	}
	pskName := req.GetPskName()
	if pskName == "" {
		pskName = "default"
	}
	enc, err := s.keyMgr.GenerateEncryptedPSK(meta.NextPSKID, meta.ClusterEpoch, meta.PSKGen+1)
	if err != nil {
		return nil, auth.NewStatusError(codes.Internal, "PSK_GEN_FAILED", fmt.Sprintf("generate replacement PSK: %v", err), nil)
	}
	enc.PSKName = pskName
	enc.Emergency = true
	enc.Reason = req.GetReason()
	enc.IdempotencyToken = req.GetIdempotencyToken()

	diffSummary := map[string]any{
		"psk_name":        pskName,
		"revoked_key_id":  req.GetKeyId(),
		"key_id":          enc.KeyID,
		"psk_fingerprint": enc.Fingerprint,
		"reason":          req.GetReason(),
	}
	intent := s.buildAuditIntent(ctx, "/routesight.v1.PSKService/EmergencyRevokePSK", "cp:emergency_revoke_psk", req, meta.PSKGen, diffSummary)

	res, err := s.cluster.Apply(ctx, cluster.Command{
		Type:            cluster.CmdEmergencyRevokePSK,
		RevokedKeyID:    req.GetKeyId(),
		NewPSK:          &enc,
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
		return nil, auth.NewStatusError(codes.FailedPrecondition, "REVOKE_FAILED", res.Err.Error(), nil)
	}
	committedPSK := res.PSK
	if committedPSK.KeyID == 0 {
		committedPSK = enc
	}
	diffSummary["generation"] = res.Generation
	hash, aerr := s.recordMutationAuditWithOptions(ctx, "/routesight.v1.PSKService/EmergencyRevokePSK", req, res.MutationSeq, res.GenerationBefore, res.Generation, "OK", diffSummary, false)
	if aerr != nil {
		return nil, aerr
	}
	return &v1.EmergencyRevokePSKResponse{
		Receipt:            &v1.MutationReceipt{MutationSeq: res.MutationSeq, AuditRequestHash: hash, Generation: res.Generation},
		ReplacementPrimary: pskToProto(committedPSK, time.Now()),
	}, nil
}
