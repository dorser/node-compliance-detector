package crd

import (
	"context"
	"fmt"
	"log/slog"

	"github.com/dorser/node-compliance-detector/internal/policy"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/client-go/dynamic"
	"k8s.io/client-go/dynamic/dynamicinformer"
	"k8s.io/client-go/rest"
	"k8s.io/client-go/tools/cache"
)

// GVR is the GroupVersionResource of CompliancePolicy.
var GVR = schema.GroupVersionResource{Group: Group, Version: Version, Resource: Resource}

// PolicySink receives a validated policy parsed from a CompliancePolicy event. It is
// satisfied by the detector coordinator's RequestReload.
type PolicySink interface {
	RequestReload(pol *policy.Policy)
}

// Informer watches a single named CompliancePolicy in a namespace via a dynamic
// informer (no generated client needed) and forwards each validated version to the
// sink for a hot reload.
type Informer struct {
	client    dynamic.Interface
	namespace string
	name      string
	sink      PolicySink
	log       *slog.Logger
}

// NewInformer builds a CompliancePolicy informer from the in-cluster config.
func NewInformer(namespace, name string, sink PolicySink, log *slog.Logger) (*Informer, error) {
	if namespace == "" {
		return nil, fmt.Errorf("policy namespace is required for the CompliancePolicy informer")
	}
	cfg, err := rest.InClusterConfig()
	if err != nil {
		return nil, fmt.Errorf("in-cluster config: %w", err)
	}
	client, err := dynamic.NewForConfig(cfg)
	if err != nil {
		return nil, fmt.Errorf("dynamic client: %w", err)
	}
	if log == nil {
		log = slog.Default()
	}
	return &Informer{client: client, namespace: namespace, name: name, sink: sink, log: log}, nil
}

// Run starts the informer and blocks until ctx is cancelled. The initial list fires an
// add for an already-present CompliancePolicy, so the active policy is applied on
// startup; subsequent edits are applied live. A malformed policy is logged and ignored
// so the last good policy stays active.
func (in *Informer) Run(ctx context.Context) error {
	factory := dynamicinformer.NewFilteredDynamicSharedInformerFactory(
		in.client, 0, in.namespace,
		func(o *metav1.ListOptions) { o.FieldSelector = "metadata.name=" + in.name },
	)
	informer := factory.ForResource(GVR).Informer()
	if _, err := informer.AddEventHandler(cache.ResourceEventHandlerFuncs{
		AddFunc:    func(obj interface{}) { in.handle(obj) },
		UpdateFunc: func(_, obj interface{}) { in.handle(obj) },
		DeleteFunc: func(interface{}) {
			in.log.Warn("CompliancePolicy deleted; keeping the last applied policy", slog.String("name", in.name))
		},
	}); err != nil {
		return fmt.Errorf("add informer handler: %w", err)
	}
	in.log.Info("watching CompliancePolicy",
		slog.String("namespace", in.namespace), slog.String("name", in.name))
	informer.Run(ctx.Done())
	return nil
}

// handle decodes and validates a CompliancePolicy event and forwards the policy.
func (in *Informer) handle(obj interface{}) {
	u, ok := obj.(*unstructured.Unstructured)
	if !ok {
		return
	}
	spec, found, err := unstructured.NestedMap(u.Object, "spec")
	if err != nil || !found {
		in.log.Warn("CompliancePolicy has no usable spec", slog.String("name", in.name), slog.Any("err", err))
		return
	}
	pol, err := PolicyFromSpecMap(spec)
	if err != nil {
		in.log.Warn("ignoring invalid CompliancePolicy", slog.String("name", in.name), slog.Any("err", err))
		return
	}
	in.sink.RequestReload(pol)
}
