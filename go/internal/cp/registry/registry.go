// Package registry manages agent runtime observation and registration lookup
// backed by internal/cp/store (docs/security-spec.md §Agent identity).
// MUST NOT import internal/cp/bundle or go.etcd.io/bbolt.
package registry

import (
	"time"

	"github.com/jacobcase/routesight/go/internal/cp/store"
)

// RecordPoll updates the host-local agent_runtime bucket on FetchConfig.
func RecordPoll(st *store.Store, agentID, versionToken string) error {
	if st == nil {
		return nil
	}
	return st.UpdateAgentRuntime(store.AgentRuntimeRecord{
		AgentID:              agentID,
		LastSeenVersionToken: versionToken,
		LastSeenUnix:         time.Now().UTC().Unix(),
	})
}

// Lookup returns the registration record for agentID if registered.
func Lookup(st *store.Store, agentID string) (store.AgentRegRecord, bool, error) {
	return st.LookupAgentReg(agentID)
}
