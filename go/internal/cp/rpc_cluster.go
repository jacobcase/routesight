package cp

import (
	"context"
	"crypto/subtle"
	"crypto/x509"
	"fmt"
	"runtime"
	"time"

	"github.com/jacobcase/routesight/go/internal/auth"
	"github.com/jacobcase/routesight/go/internal/cp/cluster"
	"github.com/jacobcase/routesight/go/internal/cp/store"
	v1 "github.com/jacobcase/routesight/go/internal/proto/v1"
	"github.com/jacobcase/routesight/go/internal/tlsutil"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/peer"
	"google.golang.org/protobuf/proto"
)

// =============================================================================
// ClusterService RPCs (Decision 6: 2-stage non-voter join, clone guard, Forward)
// =============================================================================

// Announce handles peer join/rejoin verification and 2-stage non-voter -> voter promotion.
func (s *Server) Announce(ctx context.Context, req *v1.AnnounceRequest) (*v1.AnnounceResponse, error) {
	sv := s.cluster.Status()
	if !s.cluster.IsLeader() {
		return &v1.AnnounceResponse{
			LeaderId:      sv.LeaderID,
			LeaderAddress: sv.LeaderAddress,
			ClusterEpoch:  sv.ClusterEpoch,
			FeatureLevel:  sv.FeatureLevel,
			Role:          "referral",
			Message:       "not leader; retry against leader_address",
		}, nil
	}

	// Verify master-key check fingerprint when provided or when cluster has a KeyCheckRecord.
	if kc, err := s.store.GetKeyCheckRecord(); err == nil && kc != nil {
		if req.GetMasterKeyCheckFingerprint() != "" {
			if subtle.ConstantTimeCompare([]byte(req.GetMasterKeyCheckFingerprint()), []byte(kc.Fingerprint)) != 1 {
				return nil, auth.NewStatusError(codes.FailedPrecondition, "MASTER_KEY_MISMATCH",
					"joining node master key does not match cluster key_check fingerprint", nil)
			}
		}
	}

	nodeID := req.GetNodeId()
	if nodeID == "" {
		nodeID = req.GetServerId()
	}
	identity := req.GetIdentity()

	// Check existing membership for rejoin vs clone guard (1-min out-of-contact guard).
	members, _ := s.store.ListClusterMembers()
	for _, m := range members {
		if m.NodeID == nodeID || (identity != "" && m.Identity == identity) {
			if req.GetCheckRejoinOnly() {
				// Rejoin permitted if this node is a registered member.
				return &v1.AnnounceResponse{
					LeaderId:       sv.LeaderID,
					LeaderAddress:  sv.LeaderAddress,
					ClusterEpoch:   sv.ClusterEpoch,
					FeatureLevel:   sv.FeatureLevel,
					Role:           m.Suffrage,
					RejoinEligible: true,
					Message:        "member recognized for rejoin",
				}, nil
			}
			// 1-minute out-of-contact clone guard: refuse replacing an identity that joined recently
			// with a different server_id / address.
			if req.GetClusterAddress() != "" && m.Address != "" && m.Address != req.GetClusterAddress() {
				if time.Since(time.Unix(m.JoinedUnix, 0)) < time.Minute {
					return nil, auth.NewStatusError(codes.FailedPrecondition, "CLONE_GUARD_ACTIVE",
						"member identity recently active at another address; wait >= 1m out-of-contact before rejoin", nil)
				}
			}
			return &v1.AnnounceResponse{
				LeaderId:       sv.LeaderID,
				LeaderAddress:  sv.LeaderAddress,
				ClusterEpoch:   sv.ClusterEpoch,
				FeatureLevel:   sv.FeatureLevel,
				Role:           m.Suffrage,
				Promoted:       m.Suffrage == "voter",
				RejoinEligible: true,
			}, nil
		}
	}

	if req.GetCheckRejoinOnly() {
		return &v1.AnnounceResponse{
			LeaderId:       sv.LeaderID,
			LeaderAddress:  sv.LeaderAddress,
			ClusterEpoch:   sv.ClusterEpoch,
			FeatureLevel:   sv.FeatureLevel,
			RejoinEligible: false,
			Message:        "node is not a current cluster member",
		}, nil
	}

	// Verify node is authorized in BucketPendingJoins before adding as non-voter.
	pending, _ := s.store.ListPendingJoins()
	var matchedPending *store.PendingJoinRecord
	for i := range pending {
		if pending[i].NodeID == nodeID || (identity != "" && pending[i].Identity == identity) {
			matchedPending = &pending[i]
			break
		}
	}
	if matchedPending == nil {
		return nil, auth.NewStatusError(codes.PermissionDenied, "NOT_PENDING_JOIN",
			fmt.Sprintf("node %q (identity %q) is not registered as a pending join", nodeID, identity), nil)
	}
	if req.GetClusterAddress() == "" {
		return nil, auth.NewStatusError(codes.InvalidArgument, "INVALID_ARGUMENT", "cluster_address is required to join", nil)
	}

	// Stage 1: add as non-voter so snapshot replication completes without disrupting quorum.
	if err := s.cluster.AddNonvoter(nodeID, req.GetClusterAddress()); err != nil {
		return nil, auth.NewStatusError(codes.FailedPrecondition, "JOIN_FAILED", err.Error(), nil)
	}
	// Stage 2: promote to voter & record pinned membership atomically.
	if err := s.cluster.JoinVoter(nodeID, req.GetClusterAddress()); err != nil {
		return nil, auth.NewStatusError(codes.FailedPrecondition, "PROMOTE_FAILED", err.Error(), nil)
	}
	res, err := s.cluster.Apply(ctx, cluster.Command{
		Type: cluster.CmdPromoteMember,
		MemberPin: &store.ClusterMemberPin{
			NodeID:     nodeID,
			ServerID:   nodeID,
			Identity:   matchedPending.Identity,
			Address:    req.GetClusterAddress(),
			Suffrage:   "voter",
			JoinedUnix: time.Now().Unix(),
		},
	})
	if err != nil {
		return nil, auth.NewStatusError(codes.Unavailable, "RAFT_APPLY_FAILED", err.Error(), nil)
	}
	if res.Err != nil {
		return nil, auth.NewStatusError(codes.FailedPrecondition, "PROMOTE_FAILED", res.Err.Error(), nil)
	}
	return &v1.AnnounceResponse{
		LeaderId:      sv.LeaderID,
		LeaderAddress: sv.LeaderAddress,
		ClusterEpoch:  sv.ClusterEpoch,
		FeatureLevel:  sv.FeatureLevel,
		Role:          "voter",
		Promoted:      true,
		Message:       "promoted to voting cluster member",
	}, nil
}

// Forward executes a HostAdmin/ControlPlane/PSKService request forwarded by a
// verified promoted voter follower over cluster mTLS, preserving caller attestation
// and setting ViaNode in the audit trail (Decision 6; security-spec.md §Cluster forwarding).
func (s *Server) Forward(ctx context.Context, req *v1.ForwardRequest) (*v1.ForwardResponse, error) {
	if !s.cluster.IsLeader() {
		lid, laddr := s.cluster.LeaderAddress()
		return nil, auth.NewStatusError(codes.Unavailable, "NOT_LEADER",
			fmt.Sprintf("this node is not leader (leader=%s addr=%s)", lid, laddr),
			map[string]string{"leader_id": lid, "leader_address": laddr})
	}

	// Authenticate the forwarding peer as a promoted voter when TLS peer info is present.
	viaNode := "unknown-follower"
	if pr, ok := peer.FromContext(ctx); ok && pr != nil {
		var leaf *x509.Certificate
		switch info := pr.AuthInfo.(type) {
		case auth.ClosableTLSAuthInfo:
			if len(info.State.PeerCertificates) > 0 {
				leaf = info.State.PeerCertificates[0]
			}
		case credentials.TLSInfo:
			if len(info.State.PeerCertificates) > 0 {
				leaf = info.State.PeerCertificates[0]
			}
		}
		if leaf != nil {
			members, _ := s.store.ListClusterMembers()
			var matched bool
			for _, m := range members {
				if m.Suffrage == "voter" && m.Identity != "" && tlsutil.CertHasSAN(leaf, m.Identity) {
					viaNode = m.NodeID
					matched = true
					break
				}
			}
			if !matched && len(members) > 0 {
				return nil, auth.NewStatusError(codes.PermissionDenied, "FORWARDER_NOT_VOTER",
					"forwarding peer is not a promoted voting cluster member", nil)
			}
		}
	}

	// Construct attested caller principal preserving ViaNode.
	p := auth.Principal{
		Role:            auth.Role(req.GetRole()),
		Identity:        req.GetPrincipal(),
		AuthType:        req.GetPrincipalType(),
		SAN:             req.GetCertSan(),
		CertFingerprint: req.GetCertFingerprint(),
		SourceIP:        req.GetSourceIp(),
		ViaNode:         viaNode,
		Listener:        "cluster-forward",
	}
	if req.LocalUid != nil {
		p.PeerUID = *req.LocalUid
	}
	if req.LocalPid != nil {
		p.PeerPID = *req.LocalPid
	}
	fwdCtx := auth.WithPrincipal(ctx, p)

	var respMsg proto.Message
	var err error
	switch req.GetFullMethod() {
	case "/routesight.v1.HostAdmin/ApplyHostPolicy":
		var in v1.ApplyHostPolicyRequest
		if uerr := proto.Unmarshal(req.GetPayload(), &in); uerr != nil {
			return nil, auth.NewStatusError(codes.InvalidArgument, "INVALID_FORWARD_PAYLOAD", uerr.Error(), nil)
		}
		respMsg, err = s.ApplyHostPolicy(fwdCtx, &in)
	case "/routesight.v1.HostAdmin/RevokeCert":
		var in v1.RevokeCertRequest
		if uerr := proto.Unmarshal(req.GetPayload(), &in); uerr != nil {
			return nil, auth.NewStatusError(codes.InvalidArgument, "INVALID_FORWARD_PAYLOAD", uerr.Error(), nil)
		}
		respMsg, err = s.RevokeCert(fwdCtx, &in)
	case "/routesight.v1.HostAdmin/CompleteRecovery":
		var in v1.CompleteRecoveryRequest
		if uerr := proto.Unmarshal(req.GetPayload(), &in); uerr != nil {
			return nil, auth.NewStatusError(codes.InvalidArgument, "INVALID_FORWARD_PAYLOAD", uerr.Error(), nil)
		}
		respMsg, err = s.CompleteRecovery(fwdCtx, &in)
	case "/routesight.v1.ControlPlane/ApplyMeshConfig":
		var in v1.ApplyMeshConfigRequest
		if uerr := proto.Unmarshal(req.GetPayload(), &in); uerr != nil {
			return nil, auth.NewStatusError(codes.InvalidArgument, "INVALID_FORWARD_PAYLOAD", uerr.Error(), nil)
		}
		respMsg, err = s.ApplyMeshConfig(fwdCtx, &in)
	case "/routesight.v1.ControlPlane/ApplyInventory":
		var in v1.ApplyInventoryRequest
		if uerr := proto.Unmarshal(req.GetPayload(), &in); uerr != nil {
			return nil, auth.NewStatusError(codes.InvalidArgument, "INVALID_FORWARD_PAYLOAD", uerr.Error(), nil)
		}
		respMsg, err = s.ApplyInventory(fwdCtx, &in)
	case "/routesight.v1.PSKService/RotatePSK":
		var in v1.RotatePSKRequest
		if uerr := proto.Unmarshal(req.GetPayload(), &in); uerr != nil {
			return nil, auth.NewStatusError(codes.InvalidArgument, "INVALID_FORWARD_PAYLOAD", uerr.Error(), nil)
		}
		respMsg, err = s.RotatePSK(fwdCtx, &in)
	default:
		return nil, auth.NewStatusError(codes.Unimplemented, "UNSUPPORTED_FORWARD_METHOD",
			fmt.Sprintf("Cluster.Forward does not support %q", req.GetFullMethod()), nil)
	}
	if err != nil {
		return nil, err
	}
	outBytes, err := proto.Marshal(respMsg)
	if err != nil {
		return nil, auth.NewStatusError(codes.Internal, "FORWARD_MARSHAL_FAILED", err.Error(), nil)
	}
	return &v1.ForwardResponse{Payload: outBytes}, nil
}

// clusterServiceAdapter implements v1.ClusterServiceServer without colliding
// with ControlPlane.GetVersion on *Server.
type clusterServiceAdapter struct {
	v1.UnimplementedClusterServiceServer
	s *Server
}

func (a clusterServiceAdapter) Announce(ctx context.Context, req *v1.AnnounceRequest) (*v1.AnnounceResponse, error) {
	return a.s.Announce(ctx, req)
}

func (a clusterServiceAdapter) Forward(ctx context.Context, req *v1.ForwardRequest) (*v1.ForwardResponse, error) {
	return a.s.Forward(ctx, req)
}

func (a clusterServiceAdapter) GetVersion(ctx context.Context, req *v1.ClusterServiceGetVersionRequest) (*v1.ClusterServiceGetVersionResponse, error) {
	return a.s.ClusterServiceGetVersion(ctx, req)
}

// GetVersion implements ClusterService.GetVersion for peer version/feature-level checks.
func (s *Server) ClusterServiceGetVersion(_ context.Context, _ *v1.ClusterServiceGetVersionRequest) (*v1.ClusterServiceGetVersionResponse, error) {
	meta, _ := s.store.Meta()
	return &v1.ClusterServiceGetVersionResponse{
		Version: &v1.BuildVersion{
			Version:          VersionString,
			GitCommit:        GitCommit,
			GoVersion:        runtime.Version(),
			ApiSchemaVersion: APISchemaVersion,
			FeatureLevel:     meta.FeatureLevel,
		},
	}, nil
}

func (s *Server) forwardToLeader(ctx context.Context, fullMethod string, reqMsg proto.Message, respMsg proto.Message) (bool, error) {
	if s.clusterCertReload == nil || s.clusterTrustReload == nil {
		return false, nil
	}
	_, leaderAddr := s.cluster.LeaderAddress()
	if leaderAddr == "" {
		return false, nil
	}
	payload, err := proto.Marshal(reqMsg)
	if err != nil {
		return true, err
	}
	tlsCfg, err := tlsutil.OutboundReloading(s.clusterTrustReload, s.clusterCertReload, "")
	if err != nil {
		return false, nil
	}
	conn, err := grpc.NewClient(leaderAddr, grpc.WithTransportCredentials(credentials.NewTLS(tlsCfg)))
	if err != nil {
		return false, nil
	}
	defer func() { _ = conn.Close() }()

	p, _ := auth.PrincipalFromContext(ctx)
	fwdReq := &v1.ForwardRequest{
		FullMethod:      fullMethod,
		Payload:         payload,
		Principal:       p.Identity,
		Role:            string(p.Role),
		PrincipalType:   p.AuthType,
		CertSan:         p.SAN,
		CertFingerprint: p.CertFingerprint,
		SourceIp:        p.SourceIP,
	}
	if p.AuthType == "local_uid" {
		u := p.PeerUID
		pid := p.PeerPID
		fwdReq.LocalUid = &u
		fwdReq.LocalPid = &pid
	}

	fctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	client := v1.NewClusterServiceClient(conn)
	fwdResp, err := client.Forward(fctx, fwdReq)
	if err != nil {
		return true, err
	}
	if err := proto.Unmarshal(fwdResp.GetPayload(), respMsg); err != nil {
		return true, err
	}
	return true, nil
}

func (s *Server) tryForwardHostAdminApplyHostPolicy(ctx context.Context, req *v1.ApplyHostPolicyRequest) (*v1.ApplyHostPolicyResponse, bool, error) {
	var resp v1.ApplyHostPolicyResponse
	ok, err := s.forwardToLeader(ctx, "/routesight.v1.HostAdmin/ApplyHostPolicy", req, &resp)
	if !ok {
		return nil, false, nil
	}
	return &resp, true, err
}

func (s *Server) tryForwardHostAdminRevokeCert(ctx context.Context, req *v1.RevokeCertRequest) (*v1.RevokeCertResponse, bool, error) {
	var resp v1.RevokeCertResponse
	ok, err := s.forwardToLeader(ctx, "/routesight.v1.HostAdmin/RevokeCert", req, &resp)
	if !ok {
		return nil, false, nil
	}
	return &resp, true, err
}
