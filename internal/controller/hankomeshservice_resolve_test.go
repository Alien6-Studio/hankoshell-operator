package controller

import (
	"strings"
	"testing"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	hankoshv1alpha1 "github.com/Alien6-Studio/hankoshell-operator/api/v1alpha1"
)

func TestResolveMeshEnforcementMode(t *testing.T) {
	egress := []hankoshv1alpha1.MeshServiceEgress{{Namespace: "n", ServiceRef: "s"}}
	cases := []struct {
		mode    string
		egress  []hankoshv1alpha1.MeshServiceEgress
		want    string
		wantErr string
	}{
		{"", nil, "bidirectional", ""},
		{"egressOnly", egress, "egressOnly", ""},
		{"ingressOnly", egress, "", "cannot declare caller egress"},
		{"auditOnly", egress, "", "cannot declare caller egress"},
		{"bogus", nil, "", "unsupported enforcement mode"},
	}
	for _, tc := range cases {
		registration := &hankoshv1alpha1.HankoMeshService{}
		registration.Spec.EnforcementMode = tc.mode
		registration.Spec.Egress = tc.egress
		got, err := resolveMeshEnforcementMode(registration)
		if tc.wantErr != "" {
			if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("%q: err = %v, want %q", tc.mode, err, tc.wantErr)
			}
			continue
		}
		if err != nil || got != tc.want {
			t.Fatalf("%q: got %q, %v", tc.mode, got, err)
		}
	}
}

func TestValidateMeshPortFailsClosed(t *testing.T) {
	available := []corev1.ServicePort{{Port: 80}, {Port: 53, Protocol: corev1.ProtocolUDP}}
	seen := map[hankoshv1alpha1.MeshServicePort]struct{}{}
	good := hankoshv1alpha1.MeshServicePort{Port: 80, Protocol: "TCP"}
	if err := validateMeshPort(good, available, seen); err != nil {
		t.Fatalf("default-protocol port rejected: %v", err)
	}
	for name, port := range map[string]hankoshv1alpha1.MeshServicePort{
		"duplicate":   good,
		"invalid":     {Port: 0, Protocol: "TCP"},
		"protocol":    {Port: 80, Protocol: "SCTP"},
		"not exposed": {Port: 81, Protocol: "TCP"},
		"wrong proto": {Port: 53, Protocol: "TCP"},
	} {
		if err := validateMeshPort(port, available, seen); err == nil {
			t.Fatalf("%s port accepted", name)
		}
	}
	if err := validateMeshPort(hankoshv1alpha1.MeshServicePort{Port: 53, Protocol: "UDP"}, available, seen); err != nil {
		t.Fatalf("udp port rejected: %v", err)
	}
}

func TestMeshReceiverNodeName(t *testing.T) {
	ready := func() *corev1.Pod {
		return &corev1.Pod{
			ObjectMeta: metav1.ObjectMeta{Name: "p", UID: "u"},
			Spec:       corev1.PodSpec{ServiceAccountName: "sa", NodeName: "node"},
			Status: corev1.PodStatus{Phase: corev1.PodRunning, Conditions: []corev1.PodCondition{
				{Type: corev1.PodReady, Status: corev1.ConditionTrue},
			}},
		}
	}
	if node, ok, err := meshReceiverNodeName(ready(), "sa"); err != nil || !ok || node != "node" {
		t.Fatalf("ready pod: %q %v %v", node, ok, err)
	}
	mutations := map[string]func(*corev1.Pod){
		"hostNetwork": func(p *corev1.Pod) { p.Spec.HostNetwork = true },
		"account":     func(p *corev1.Pod) { p.Spec.ServiceAccountName = "other" },
		"default":     func(p *corev1.Pod) { p.Spec.ServiceAccountName = "" },
		"uid":         func(p *corev1.Pod) { p.UID = "" },
		"node":        func(p *corev1.Pod) { p.Spec.NodeName = "" },
	}
	for name, mutate := range mutations {
		pod := ready()
		mutate(pod)
		if _, _, err := meshReceiverNodeName(pod, "sa"); err == nil {
			t.Fatalf("%s pod accepted", name)
		}
	}
	skipped := map[string]func(*corev1.Pod){
		"failed":    func(p *corev1.Pod) { p.Status.Phase = corev1.PodFailed; p.Spec.HostNetwork = true },
		"succeeded": func(p *corev1.Pod) { p.Status.Phase = corev1.PodSucceeded },
		"pending":   func(p *corev1.Pod) { p.Status.Phase = corev1.PodPending },
		"deleting":  func(p *corev1.Pod) { now := metav1.Now(); p.DeletionTimestamp = &now },
		"unready":   func(p *corev1.Pod) { p.Status.Conditions = nil },
	}
	for name, mutate := range skipped {
		pod := ready()
		mutate(pod)
		if _, ok, err := meshReceiverNodeName(pod, "sa"); err != nil || ok {
			t.Fatalf("%s pod: ok=%v err=%v", name, ok, err)
		}
	}
}

func TestMeshReceiverNodeNamesLimit(t *testing.T) {
	pods := make([]corev1.Pod, 257)
	for i := range pods {
		pods[i] = corev1.Pod{
			ObjectMeta: metav1.ObjectMeta{UID: "u"},
			Spec:       corev1.PodSpec{ServiceAccountName: "sa", NodeName: string(rune('a'+i%26)) + string(rune('a'+i/26))},
			Status: corev1.PodStatus{Phase: corev1.PodRunning, Conditions: []corev1.PodCondition{
				{Type: corev1.PodReady, Status: corev1.ConditionTrue},
			}},
		}
	}
	if _, err := meshReceiverNodeNames(pods, "sa"); err == nil {
		t.Fatal("more than 256 receiver nodes accepted")
	}
	names, err := meshReceiverNodeNames(pods[:3], "sa")
	if err != nil || len(names) != 3 {
		t.Fatalf("names=%v err=%v", names, err)
	}
}

func TestSortResolvedEgress(t *testing.T) {
	resolved := []hankoshv1alpha1.ResolvedMeshServiceEgress{
		{Namespace: "b", ServiceName: "a"}, {Namespace: "a", ServiceName: "z"}, {Namespace: "a", ServiceName: "b"},
	}
	sortResolvedEgress(resolved)
	if resolved[0].ServiceName != "b" || resolved[1].ServiceName != "z" || resolved[2].Namespace != "b" {
		t.Fatalf("unexpected order %v", resolved)
	}
}
