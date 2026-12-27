package controller

import (
	"errors"
	"fmt"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"sigs.k8s.io/controller-runtime/pkg/client"
)

const (
	credentialReadDenied  = "CredentialReadDenied"
	credentialWriteDenied = "CredentialWriteDenied"
)

// secretAccessDenied reports that Kubernetes, not the IAM provider, refused an
// operation on a credential Secret. Its message is authored here: it names the
// operation and the Secret and never carries the API server response.
type secretAccessDenied struct {
	operation string
	key       client.ObjectKey
	cause     error
}

func (e *secretAccessDenied) Error() string {
	if e.read() {
		return fmt.Sprintf("Kubernetes refused to read Secret %s/%s: check the operator RBAC for that Secret and that its namespace still exists", e.key.Namespace, e.key.Name)
	}
	return fmt.Sprintf("Kubernetes refused to %s Secret %s/%s: check the sensitive-write admission policy and the operator RBAC for that Secret", e.operation, e.key.Namespace, e.key.Name)
}

func (e *secretAccessDenied) Unwrap() error { return e.cause }

// PublicMessage lets the message survive provider error sanitising.
func (e *secretAccessDenied) PublicMessage() string { return e.Error() }

func (e *secretAccessDenied) read() bool { return e.operation == "read" }

func (e *secretAccessDenied) reason() string {
	if e.read() {
		return credentialReadDenied
	}
	return credentialWriteDenied
}

// secretAccessError types an authorization or admission refusal and returns
// every other error unchanged. Admission policies refuse with Forbidden or
// Invalid depending on their declared reason.
func secretAccessError(operation string, key client.ObjectKey, err error) error {
	if apierrors.IsForbidden(err) || operation != "read" && apierrors.IsInvalid(err) {
		return &secretAccessDenied{operation: operation, key: key, cause: err}
	}
	return err
}

func secretWriteError(operation string, secret *corev1.Secret, err error) error {
	return secretAccessError(operation, client.ObjectKeyFromObject(secret), err)
}

func deniedSecretAccess(err error) (*secretAccessDenied, bool) {
	var denied *secretAccessDenied
	ok := errors.As(err, &denied)
	return denied, ok
}

// secretFailureReason names a Kubernetes refusal and keeps the caller's reason
// for every other failure.
func secretFailureReason(err error, fallback string) string {
	if denied, ok := deniedSecretAccess(err); ok {
		return denied.reason()
	}
	return fallback
}
