package credential

import (
	"strings"

	"github.com/giantswarm/credential-api/client"
)

// asVerb returns the request for verb: an update names the Secret the create's generateName
// starts, a create generates from the update's name.
func asVerb(request Create, verb string) Create {
	request.Verb = verb
	if verb == verbUpdate {
		if request.Name == "" {
			request.Name = strings.TrimSuffix(request.GenerateName, "-")
		}
		request.GenerateName = ""
		return request
	}
	if request.GenerateName == "" {
		request.GenerateName = request.Name + "-"
	}
	request.Name = ""
	return request
}

// phase names the operation's state from its conditions.
func phase(conditions []Condition) string {
	found := map[string]string{}
	for _, condition := range conditions {
		found[condition.Type] = condition.Status
	}
	switch {
	case found[conditionDenied] == conditionTrue:
		return cancelled
	case found[conditionComplete] == conditionTrue:
		return complete
	case found[conditionComplete] == conditionUnknown:
		return uncertain
	case found[conditionApproved] == conditionTrue:
		return saving
	}
	return pending
}

// clientPhase names the state of an operation the client read.
func clientPhase(status client.Status) string {
	conditions := make([]Condition, 0, len(status.Conditions))
	for _, condition := range status.Conditions {
		conditions = append(conditions, Condition{Type: condition.Type, Status: condition.Status})
	}
	return phase(conditions)
}
