package hunt_dispatcher

import (
	"errors"
	"testing"

	api_proto "www.velocidex.com/golang/velociraptor/api/proto"
)

func TestCheckApprovalAllowsLaunch(t *testing.T) {
	for _, c := range []struct {
		tags []string
		ok   bool
	}{
		{nil, true},
		{[]string{"response"}, true},
		{[]string{"response", "approval:approved-by:bob"}, true},
		{[]string{"response", "approval:pending"}, false},
		{[]string{"response", "approval:rejected-by:bob"}, false},
	} {
		err := CheckApprovalAllowsLaunch(&api_proto.Hunt{Tags: c.tags})
		if c.ok && err != nil {
			t.Errorf("tags %v: refused: %v", c.tags, err)
		}
		if !c.ok && !errors.Is(err, ErrApproval) {
			t.Errorf("tags %v: allowed", c.tags)
		}
	}
}
