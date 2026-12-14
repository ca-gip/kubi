package v2alpha1

import metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

// +genclient:nonNamespaced

// +k8s:deepcopy-gen:interfaces=k8s.io/apimachinery/pkg/runtime.Object
// +genclient
type Project struct {
	metav1.TypeMeta `json:",inline"`
	// +optional
	metav1.ObjectMeta `json:"metadata,omitempty"`

	// +optional
	Status ProjectSpecStatus `json:"status,omitempty"`
	// This is where you can define
	// your own custom spec
	Spec ProjectSpec `json:"spec,omitempty"`
}

type ProjectSpec struct {
	Tenant       string        `json:"tenant,omitempty"`
	Environment  string        `json:"environment,omitempty"`
	Project      string        `json:"project,omitempty"`
	SourceEntity string        `json:"sourceEntity,omitempty"`
	Stages       []string      `json:"stages,omitempty"`
	Contact      string        `json:"contact,omitempty"`
	SourceDN     string        `json:"sourceDN,omitempty"`
	Config       ProjectConfig `json:"config,omitempty"`
}

type ProjectConfig struct {
	// Define your project configuration fields here
	ArgoCD ArgoCDConfig `json:"argocd,omitempty"`
}

type ArgoCDConfig struct {
	// Define your ArgoCD configuration fields here
	Rbac []ArgoRbacConfig `json:"rbac,omitempty"`
}

type ArgoRbacConfig struct {
	// Define your RBAC configuration fields here
	GroupName string `json:"groupName,omitempty"`
	Role      string `json:"role,omitempty"`
}

const (
	ProjectStatusCreated = "created"
)

type ProjectSpecStatus struct {
	State string `json:"state,omitempty"` 
}

// +k8s:deepcopy-gen:interfaces=k8s.io/apimachinery/pkg/runtime.Object
// no client needed for list as it's been created in above
type ProjectList struct {
	metav1.TypeMeta `json:",inline"`
	// +optional
	metav1.ListMeta `json:"metadata,omitempty"`

	Items []Project `json:"items"`
}
