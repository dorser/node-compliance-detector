package crd

import (
	"io"
	"log/slog"
	"testing"

	"github.com/dorser/node-compliance-detector/internal/policy"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
)

type fakeSink struct{ got *policy.Policy }

func (f *fakeSink) RequestReload(p *policy.Policy) { f.got = p }

func discardInformer(sink PolicySink) *Informer {
	return &Informer{name: "active", sink: sink, log: slog.New(slog.NewTextHandler(io.Discard, nil))}
}

func TestInformerHandleDecodesAndForwards(t *testing.T) {
	sink := &fakeSink{}
	in := discardInformer(sink)
	u := &unstructured.Unstructured{Object: map[string]interface{}{
		"apiVersion": Group + "/" + Version,
		"kind":       Kind,
		"metadata":   map[string]interface{}{"name": "active"},
		"spec": map[string]interface{}{
			"rules": []interface{}{
				map[string]interface{}{
					"id":     "r1",
					"target": "/etc/kubernetes/kubelet.conf",
					"checks": map[string]interface{}{"exists": true, "mode_max": "0600"},
				},
			},
		},
	}}
	in.handle(u)
	if sink.got == nil {
		t.Fatal("expected a policy to be forwarded to the sink")
	}
	if len(sink.got.Rules) != 1 || sink.got.Rules[0].ID != "r1" {
		t.Fatalf("forwarded policy = %+v", sink.got.Rules)
	}
}

func TestInformerHandleIgnoresInvalid(t *testing.T) {
	sink := &fakeSink{}
	in := discardInformer(sink)
	u := &unstructured.Unstructured{Object: map[string]interface{}{
		"spec": map[string]interface{}{
			"rules": []interface{}{map[string]interface{}{"id": "bad", "target": "relative/path"}},
		},
	}}
	in.handle(u)
	if sink.got != nil {
		t.Fatal("an invalid CompliancePolicy must be ignored, not forwarded")
	}
}
