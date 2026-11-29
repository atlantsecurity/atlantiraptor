package hunts

import (
	"context"
	"errors"
	"fmt"

	"www.velocidex.com/golang/velociraptor/acls"
	config_proto "www.velocidex.com/golang/velociraptor/config/proto"
	"www.velocidex.com/golang/velociraptor/services"
	"www.velocidex.com/golang/velociraptor/services/hunt_dispatcher"
	"www.velocidex.com/golang/velociraptor/services/launcher"
	vql_subsystem "www.velocidex.com/golang/velociraptor/vql"
	vql_utils "www.velocidex.com/golang/velociraptor/vql/utils"
	"www.velocidex.com/golang/vfilter"
)

// checkHuntAddAllowed decides whether the caller may run a hunt's
// collection on one more client (hunt_add without a flow id).
//
// The hunt's request was checked against the permissions of whoever
// created the hunt. hunt_add only needs START_HUNT, so without this
// check anyone allowed to start hunts could run another user's hunt,
// including response artifacts that need EXECVE or FILESYSTEM_WRITE
// they don't hold, and could run a hunt that is still waiting for a
// second person's approval (or was rejected) on any client. The caller
// must be allowed to collect every artifact of the hunt themselves,
// exactly as when launching a new collection.
func checkHuntAddAllowed(ctx context.Context, scope vfilter.Scope,
	config_obj *config_proto.Config, hunt_id, client_id string) error {

	dispatcher, err := services.GetHuntDispatcher(config_obj)
	if err != nil {
		return err
	}
	hunt_obj, pres := dispatcher.GetHunt(ctx,
		services.GetHuntOptions{Request: true}, hunt_id)
	if !pres || hunt_obj == nil {
		return fmt.Errorf("Hunt id not found %v", hunt_id)
	}

	err = hunt_dispatcher.CheckApprovalAllowsLaunch(hunt_obj)
	if err != nil {
		return err
	}

	if hunt_obj.StartRequest == nil {
		return fmt.Errorf("Hunt %v has no collection request", hunt_id)
	}

	manager_any, _ := scope.Resolve(vql_subsystem.ACL_MANAGER_VAR)
	acl_manager, ok := manager_any.(vql_subsystem.ACLManager)
	if !ok {
		return fmt.Errorf("%w: no ACL manager", acls.PermissionDenied)
	}

	repository, err := vql_utils.GetRepository(scope)
	if err != nil {
		return err
	}

	for _, name := range hunt_obj.StartRequest.Artifacts {
		artifact, pres := repository.Get(ctx, config_obj, name)
		if !pres || artifact == nil {
			return errors.New("Unknown artifact " + name)
		}
		err := launcher.CheckAccess(artifact, client_id, acl_manager)
		if err != nil {
			return err
		}
	}
	return nil
}
