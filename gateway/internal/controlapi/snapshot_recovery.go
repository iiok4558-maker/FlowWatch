package controlapi

import (
	"fmt"
	"path/filepath"

	"open-mihomo-gateway/internal/runtime"
)

func (p *ProductionOwner) executeSnapshotOrRecovery(operation OwnerOperation, response OwnerBoundaryResponse) OwnerBoundaryResponse {
	statePath := filepath.Join(p.root, "runtime", "state.json")
	state, exists, err := runtime.LoadState(statePath)
	if err != nil {
		return ownerFailure(response, OwnerErrorInternal, fmt.Sprintf("read owner runtime snapshot failed: %v", err), nil)
	}
	if !exists {
		response.OK = true
		response.Result = "CLEAN"
		response.Snapshot = &OwnerSnapshotStatus{
			StatePresent:     false,
			RecoveryStage:    runtime.RecoveryStageClean,
			RecoveryRequired: false,
			SameBootSession:  true,
		}
		return response
	}

	bootFn := p.bootSessionID
	if bootFn == nil {
		bootFn = runtime.BootSessionID
	}
	currentBoot, bootErr := bootFn()
	if bootErr != nil {
		return ownerFailure(response, OwnerErrorInternal, "read boot session identity failed", nil)
	}
	sameBoot := state.BootSessionID != "" && state.BootSessionID == currentBoot
	recoveryRequired := state.PFAnchorLoaded ||
		state.PFOwnershipState == runtime.PFOwnershipAcquiring ||
		state.PFOwnershipState == runtime.PFOwnershipOwned ||
		state.PFOwnershipState == runtime.PFOwnershipReleasing ||
		state.L2TakeoverActive ||
		(state.SysctlBefore != nil && state.SysctlBefore.ModifiedCount() > 0) ||
		!sameBoot

	snapshot := OwnerSnapshotStatus{
		StatePresent:       true,
		GatewayMode:        state.GatewayMode,
		RecoveryStage:      state.RecoveryStage,
		RecoveryRequired:   recoveryRequired,
		SameBootSession:    sameBoot,
		PFAnchorLoaded:     state.PFAnchorLoaded,
		PFOwnershipState:   state.PFOwnershipState,
		L2TakeoverActive:   state.L2TakeoverActive,
		SysctlModifiedKeys: state.SysctlBefore.ModifiedCount(),
	}
	if operation == OwnerOperationRecoveryCheck && recoveryRequired {
		response.OK = true
		response.Result = "RECOVERY_REQUIRED"
		response.Snapshot = &snapshot
		return response
	}
	response.OK = true
	response.Result = string(operation)
	response.Snapshot = &snapshot
	return response
}
