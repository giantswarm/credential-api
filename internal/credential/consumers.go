package credential

import (
	"context"
	"encoding/json"
	"strings"

	sharedk8s "github.com/giantswarm/mcp-toolkit/k8s"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/apimachinery/pkg/util/validation"
)

const consumersAnnotation = "credential.giantswarm.io/consumers"

func validateConsumerIdentities(consumers []Consumer) error {
	bound := 0
	seen := make(map[string]bool)
	for _, consumer := range consumers {
		if consumer.APIVersion == "" && consumer.UID == "" {
			continue
		}
		version, err := schema.ParseGroupVersion(consumer.APIVersion)
		if err != nil || version.Version == "" || consumer.UID == "" || len(consumer.UID) > 128 || len(validation.IsDNS1123Subdomain(consumer.Name)) != 0 {
			return errMalformedRequest
		}
		if version.Group == "" && consumer.Kind == "Secret" {
			return errMalformedRequest
		}
		key := consumer.APIVersion + "/" + consumer.Kind + "/" + consumer.Name
		if seen[key] {
			return errMalformedRequest
		}
		seen[key] = true
		bound++
	}
	if bound != 0 && bound != len(consumers) {
		return errMalformedRequest
	}
	return nil
}

// checkConsumers requests metadata only; verifying an identity never needs
// the consumer's data or spec.
func checkConsumers(ctx context.Context, caller *sharedk8s.Clients, operation *Operation) error {
	resourcesByVersion := make(map[string]*metav1.APIResourceList)
	for _, consumer := range operation.Consumers {
		if consumer.UID == "" {
			continue
		}
		version, err := schema.ParseGroupVersion(consumer.APIVersion)
		if err != nil {
			return errMalformedRequest
		}
		resources := resourcesByVersion[consumer.APIVersion]
		if resources == nil {
			resources, err = caller.Discovery.ServerResourcesForGroupVersion(consumer.APIVersion)
			if err != nil {
				return refused(errConsumerUnverified, "consumer API discovery: "+statusReason(err))
			}
			resourcesByVersion[consumer.APIVersion] = resources
		}
		resourceName := ""
		for _, resource := range resources.APIResources {
			if resource.Kind == consumer.Kind && resource.Namespaced && !strings.Contains(resource.Name, "/") {
				resourceName = resource.Name
				break
			}
		}
		if resourceName == "" {
			return refused(errConsumerUnverified, "consumer API is unavailable or not namespaced")
		}
		path := []string{"api", version.Version}
		if version.Group != "" {
			path = []string{"apis", version.Group, version.Version}
		}
		path = append(path, "namespaces", operation.Namespace, resourceName, consumer.Name)
		var current metav1.PartialObjectMetadata
		err = caller.Discovery.RESTClient().Get().AbsPath(path...).SetHeader("Accept", "application/json;as=PartialObjectMetadata;g=meta.k8s.io;v=v1").Do(ctx).Into(&current)
		if err != nil {
			return refused(errConsumerUnverified, "consumer metadata: "+statusReason(err))
		}
		if string(current.UID) != consumer.UID || current.DeletionTimestamp != nil {
			return refused(errOperationChanged, "consumer identity changed")
		}
	}
	return nil
}

func bindConsumers(secret *metav1.ObjectMeta, consumers []Consumer) {
	if len(consumers) == 0 || consumers[0].UID == "" {
		return
	}
	encoded, _ := json.Marshal(consumers)
	secret.Annotations[consumersAnnotation] = string(encoded)
	for _, consumer := range consumers {
		secret.OwnerReferences = append(secret.OwnerReferences, metav1.OwnerReference{
			APIVersion: consumer.APIVersion, Kind: consumer.Kind, Name: consumer.Name, UID: types.UID(consumer.UID),
		})
	}
}
