package credential

import (
	"github.com/prometheus/client_golang/prometheus"
)

var (
	auditEvents = prometheus.NewCounterVec(prometheus.CounterOpts{
		Name: "credential_api_audit_events_total",
		Help: "Credential operation events by outcome.",
	}, []string{"outcome"})
	operationsOpened = prometheus.NewCounter(prometheus.CounterOpts{
		Name: "credential_api_operations_opened_total",
		Help: "Operations opened by managers.",
	})
	signIns = prometheus.NewCounterVec(prometheus.CounterOpts{
		Name: "credential_api_signins_total",
		Help: "Browser sign-in callbacks by result.",
	}, []string{"result"})
	requestErrors = prometheus.NewCounterVec(prometheus.CounterOpts{
		Name: "credential_api_request_errors_total",
		Help: "Requests answered with an error, by error class.",
	}, []string{"class"})
)

// Collectors returns the service's metrics for registration by the caller.
func Collectors() []prometheus.Collector {
	return []prometheus.Collector{auditEvents, operationsOpened, signIns, requestErrors}
}
