package hunts

import (
	"time"

	"github.com/Velocidex/ordereddict"
	"www.velocidex.com/golang/velociraptor/logging"
	"www.velocidex.com/golang/velociraptor/services"
	"www.velocidex.com/golang/velociraptor/utils"
	vql_subsystem "www.velocidex.com/golang/velociraptor/vql"
	"www.velocidex.com/golang/velociraptor/vql/acl_managers"
	"www.velocidex.com/golang/velociraptor/vtesting/assert"
	"www.velocidex.com/golang/vfilter"
)

var guardArtifacts = []string{`
name: Test.Artifact
`, `
name: Test.Response
required_permissions:
  - EXECVE
`, `
name: Server.Audit.Logs
type: SERVER_EVENT
`}

func (self *TestSuite) scopeFor(acl_manager vql_subsystem.ACLManager) vfilter.Scope {
	repository := self.LoadArtifacts(guardArtifacts...)
	manager, err := services.GetRepositoryManager(self.ConfigObj)
	assert.NoError(self.T(), err)
	return manager.BuildScope(services.ScopeBuilder{
		Config:     self.ConfigObj,
		ACLManager: acl_manager,
		Repository: repository,
		Logger: logging.NewPlainLogger(
			self.ConfigObj, &logging.FrontendComponent),
		Env: ordereddict.NewDict(),
	})
}

func (self *TestSuite) createHunt(scope vfilter.Scope, artifact string) string {
	res, ok := (&ScheduleHuntFunction{}).Call(self.Ctx, scope,
		ordereddict.NewDict().
			Set("artifacts", artifact).
			Set("pause", true)).(*ordereddict.Dict)
	assert.True(self.T(), ok)
	hunt_id, _ := res.GetString("HuntId")
	assert.NotEqual(self.T(), "", hunt_id)
	return hunt_id
}

func (self *TestSuite) huntAdd(scope vfilter.Scope, hunt_id string) vfilter.Any {
	return (&AddToHuntFunction{}).Call(self.Ctx, scope,
		ordereddict.NewDict().
			Set("hunt_id", hunt_id).
			Set("client_id", self.client_id))
}

// hunt_add runs a hunt's request on a client. The caller must be
// allowed to collect the hunt's artifacts. (Hunts waiting for approval
// are covered by TestCheckApprovalAllowsLaunch.)
func (self *TestSuite) TestHuntAddGuard() {
	closer := utils.MockTime(utils.NewMockClock(time.Unix(100, 10)))
	defer closer()

	err := services.GrantRoles(self.ConfigObj, "hunter", []string{"hunter"})
	assert.NoError(self.T(), err)

	admin := self.scopeFor(self.acl_manager)
	defer admin.Close()
	hunter := self.scopeFor(acl_managers.NewServerACLManager(self.ConfigObj, "hunter"))
	defer hunter.Close()

	// A hunter may add clients to a hunt of artifacts they can collect.
	plain := self.createHunt(admin, "Test.Artifact")
	assert.Equal(self.T(), self.client_id, self.huntAdd(hunter, plain))

	// But not run a response hunt that needs EXECVE, which they lack.
	response := self.createHunt(admin, "Test.Response")
	_, refused := self.huntAdd(hunter, response).(vfilter.Null)
	assert.True(self.T(), refused, "hunter ran a hunt needing EXECVE")

	// The administrator can.
	assert.Equal(self.T(), self.client_id, self.huntAdd(admin, response))
}
