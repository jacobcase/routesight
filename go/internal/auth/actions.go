// Package auth implements RBAC actions, principal SAN matching, local Unix UID
// credentials, and unified gRPC unary/stream authorization interceptors
// (docs/security-spec.md §Authentication and authorization).
package auth

import (
	"fmt"
	"strings"

	"google.golang.org/genproto/googleapis/rpc/errdetails"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

// Role enumerates the closed v1 principal roles.
type Role string

const (
	RoleOperator  Role = "operator"
	RoleInventory Role = "inventory"
	RoleAdmin     Role = "admin"
	RoleHostAdmin Role = "host_admin"
	RoleAgent     Role = "agent"
)

// Action enumerates every closed v1 RPC authorization action.
type Action string

const (
	ActionAgentFetchConfig     Action = "agent.fetch_config"
	ActionMeshRead             Action = "mesh.read"
	ActionMeshWrite            Action = "mesh.write"
	ActionInventoryRead        Action = "inventory.read"
	ActionInventoryWrite       Action = "inventory.write"
	ActionPSKRead              Action = "psk.read"
	ActionPSKRotate            Action = "psk.rotate"
	ActionClusterRead          Action = "cluster.read"
	ActionClusterAdmin         Action = "cluster.admin"
	ActionHostPolicyRead       Action = "host_policy.read"
	ActionHostPolicyWrite      Action = "host_policy.write"
	ActionHostRevoke           Action = "host.revoke"
	ActionHostHWMReset         Action = "host.hwm_reset"
	ActionHostRecoveryComplete Action = "host.recovery_complete"
	ActionAuditRead            Action = "audit.read"
	ActionStoreRead            Action = "store.read"
	ActionAgentAdminRead       Action = "agent_admin.read"
	ActionVersionRead          Action = "version.read"
	ActionProbeAdhoc           Action = "probe.adhoc"
	ActionAddressSetsRead      Action = "address_sets.read"
)

// IsReadOnly reports whether the action does not mutate durable state.
func (a Action) IsReadOnly() bool {
	switch a {
	case ActionAgentFetchConfig, ActionMeshRead, ActionInventoryRead,
		ActionPSKRead, ActionClusterRead, ActionHostPolicyRead,
		ActionAuditRead, ActionStoreRead, ActionAgentAdminRead,
		ActionVersionRead, ActionAddressSetsRead:
		return true
	default:
		return false
	}
}

// IsHostAdminOnly reports whether the action requires the local_uid or opt-in
// dedicated host_admin role (docs/security-spec.md §Actions and RPC mapping).
func (a Action) IsHostAdminOnly() bool {
	switch a {
	case ActionHostPolicyWrite, ActionHostRevoke,
		ActionHostHWMReset, ActionHostRecoveryComplete,
		ActionAuditRead, ActionStoreRead, ActionClusterAdmin:
		return true
	default:
		return false
	}
}

// RoleAllows checks the closed RBAC matrix for role -> action.
func RoleAllows(r Role, a Action) bool {
	switch r {
	case RoleHostAdmin:
		return true
	case RoleAdmin:
		switch a {
		case ActionMeshRead, ActionMeshWrite, ActionInventoryRead, ActionInventoryWrite,
			ActionPSKRead, ActionPSKRotate, ActionClusterRead, ActionHostPolicyRead,
			ActionVersionRead, ActionProbeAdhoc, ActionAddressSetsRead:
			return true
		default:
			return false
		}
	case RoleInventory:
		switch a {
		case ActionMeshRead, ActionInventoryRead, ActionInventoryWrite, ActionVersionRead:
			return true
		default:
			return false
		}
	case RoleOperator:
		switch a {
		case ActionMeshRead, ActionInventoryRead, ActionPSKRead, ActionClusterRead,
			ActionHostPolicyRead, ActionVersionRead, ActionProbeAdhoc, ActionAddressSetsRead:
			return true
		default:
			return false
		}
	case RoleAgent:
		return a == ActionAgentFetchConfig || a == ActionVersionRead
	default:
		return false
	}
}

// RPCActionMap maps every canonical gRPC FullMethod to its closed Action.
// Unlisted methods are denied with PermissionDenied.
var RPCActionMap = map[string]Action{
	// ControlPlane service
	"/routesight.v1.ControlPlane/FetchConfig":           ActionAgentFetchConfig,
	"/routesight.v1.ControlPlane/GetMeshConfig":         ActionMeshRead,
	"/routesight.v1.ControlPlane/ValidateMeshConfig":    ActionMeshRead,
	"/routesight.v1.ControlPlane/DiffMeshConfig":        ActionMeshRead,
	"/routesight.v1.ControlPlane/ApplyMeshConfig":       ActionMeshWrite,
	"/routesight.v1.ControlPlane/GetInventory":          ActionInventoryRead,
	"/routesight.v1.ControlPlane/ListInventorySources":  ActionInventoryRead,
	"/routesight.v1.ControlPlane/DiffInventory":         ActionInventoryRead,
	"/routesight.v1.ControlPlane/ApplyInventory":        ActionInventoryWrite,
	"/routesight.v1.ControlPlane/DeleteInventorySource": ActionInventoryWrite,
	"/routesight.v1.ControlPlane/DeleteInventoryAgent":  ActionInventoryWrite,
	"/routesight.v1.ControlPlane/ListAgents":            ActionInventoryRead,
	"/routesight.v1.ControlPlane/GetAgentBundle":        ActionMeshRead,
	"/routesight.v1.ControlPlane/GetStatus":             ActionClusterRead,
	"/routesight.v1.ControlPlane/GetVersion":            ActionVersionRead,
	"/routesight.v1.ControlPlane/ExplainEgress":         ActionMeshRead,
	"/routesight.v1.ControlPlane/GetHostPolicy":         ActionHostPolicyRead,
	"/routesight.v1.ControlPlane/DiffHostPolicy":        ActionHostPolicyRead,
	"/routesight.v1.ControlPlane/RegisterAdhocProbe":    ActionProbeAdhoc,
	"/routesight.v1.ControlPlane/InspectAddressSets":    ActionAddressSetsRead,

	// PSKService
	"/routesight.v1.PSKService/ListPSKs":           ActionPSKRead,
	"/routesight.v1.PSKService/RotatePSK":          ActionPSKRotate,
	"/routesight.v1.PSKService/EmergencyRevokePSK": ActionPSKRotate,

	// HostAdmin service
	"/routesight.v1.HostAdmin/ApplyHostPolicy":     ActionHostPolicyWrite,
	"/routesight.v1.HostAdmin/RevokeCert":          ActionHostRevoke,
	"/routesight.v1.HostAdmin/ResetHWM":            ActionHostHWMReset,
	"/routesight.v1.HostAdmin/CompleteRecovery":    ActionHostRecoveryComplete,
	"/routesight.v1.HostAdmin/InspectAudit":        ActionAuditRead,
	"/routesight.v1.HostAdmin/InspectStore":        ActionStoreRead,
	"/routesight.v1.HostAdmin/BootstrapCluster":    ActionClusterAdmin,
	"/routesight.v1.HostAdmin/GetClusterStatus":    ActionClusterRead,
	"/routesight.v1.HostAdmin/JoinVoter":           ActionClusterAdmin,
	"/routesight.v1.HostAdmin/RemoveServer":        ActionClusterAdmin,
	"/routesight.v1.HostAdmin/TransferLeadership":  ActionClusterAdmin,
	"/routesight.v1.HostAdmin/UpgradeFeatureLevel": ActionClusterAdmin,
	"/routesight.v1.HostAdmin/TakeSnapshot":        ActionClusterAdmin,

	// ClusterService (peer-to-peer mTLS; authenticated separately by cluster SAN check)
	"/routesight.v1.ClusterService/Announce":   ActionClusterAdmin,
	"/routesight.v1.ClusterService/Forward":    ActionClusterAdmin,
	"/routesight.v1.ClusterService/GetVersion": ActionClusterAdmin,

	// AgentAdmin service (local agent read-only socket)
	"/routesight.v1.AgentAdmin/GetStatus":  ActionAgentAdminRead,
	"/routesight.v1.AgentAdmin/GetVersion": ActionAgentAdminRead,
}

// ServiceNameFromMethod extracts "routesight.v1.ControlPlane" from
// "/routesight.v1.ControlPlane/ApplyMeshConfig".
func ServiceNameFromMethod(fullMethod string) string {
	if len(fullMethod) < 2 || fullMethod[0] != '/' {
		return ""
	}
	for i := 1; i < len(fullMethod); i++ {
		if fullMethod[i] == '/' {
			return fullMethod[1:i]
		}
	}
	return ""
}

// ErrorInfoDomain is the canonical domain attached to google.rpc.ErrorInfo details.
const ErrorInfoDomain = "routesight.v1"

// NewStatusError constructs a gRPC status error carrying structured google.rpc.ErrorInfo.
func NewStatusError(code codes.Code, reason, msg string, metadata map[string]string) error {
	st := status.New(code, msg)
	ei := &errdetails.ErrorInfo{
		Reason:   reason,
		Domain:   ErrorInfoDomain,
		Metadata: metadata,
	}
	detailed, err := st.WithDetails(ei)
	if err != nil {
		return status.Error(code, fmt.Sprintf("%s: %s", reason, msg))
	}
	return detailed.Err()
}

// CheckInventorySourceOwner enforces per-source ownership for RoleInventory principals.
// Admins and host_admins may mutate any inventory source; an inventory principal
// with identity "<src>", "inventory/<src>", or exact SAN ending in ":<src>" or "/<src>"
// may only mutate source "<src>".
func CheckInventorySourceOwner(p Principal, source string) error {
	if p.Role != RoleInventory {
		return nil
	}
	if source == "" {
		source = "default"
	}
	if p.Identity == source || p.Identity == "inventory/"+source || p.Identity == "inventory:"+source {
		return nil
	}
	// Handle exact-match inventory SAN templates like "uri:inventory:k8s-sync" or "dns:k8s-sync.inv.corp".
	if strings.HasSuffix(p.Identity, ":"+source) || strings.HasSuffix(p.Identity, "/"+source) {
		return nil
	}
	return NewStatusError(codes.PermissionDenied, "SOURCE_NOT_OWNED",
		fmt.Sprintf("inventory principal %q does not own inventory source %q", p.Identity, source),
		map[string]string{"principal": p.Identity, "source": source})
}
